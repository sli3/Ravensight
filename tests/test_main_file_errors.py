"""Test friendly file errors without network access or real permission changes."""

import logging
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

import main
from ravensight import analyser, baseline, reporter, wazuh_client

_CONFIG_TEMPLATE = """
[wazuh]
host = "wazuh.example.local"
indexer_host = "indexer.example.local"
indexer_port = 9200
indexer_user = "admin"
indexer_password = "test-password"

[llm]
base_url = "http://llm.example.local:8000/v1"
api_key = "local"
model = "test-model"
max_tokens = 2048
temperature = 0.2

[baseline]
path = "{tmp}/baseline.json"

[reports]
output_dir = "{tmp}/reports"
"""


def _permission_error(*args: Any, **kwargs: Any) -> None:
    """Raise an OS error whose sensitive details must stay out of the message."""
    raise PermissionError("secret-marker")


@pytest.mark.parametrize("debug", [False, True], ids=["default", "debug"])
@pytest.mark.parametrize(
    ("operation", "report_only"),
    [
        ("baseline_read", False),
        ("baseline_read", True),
        ("baseline_save", False),
        ("report_init", False),
        ("report_init", True),
        ("report_generate", False),
        ("report_generate", True),
    ],
)
def test_file_error_exits_with_safe_message(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    operation: str,
    report_only: bool,
    debug: bool,
) -> None:
    """File failures name the path, fail the stage and show tracebacks only at DEBUG."""
    config_path = tmp_path / "config.toml"
    config_path.write_text(_CONFIG_TEMPLATE.format(tmp=tmp_path), encoding="utf-8")
    argv = ["main.py", "--config", str(config_path), "--no-progress"]
    if report_only:
        argv.append("--report-only")
    if debug:
        argv.extend(["--log-level", "DEBUG"])
    monkeypatch.setattr(sys, "argv", argv)
    # Pytest installs logging handlers, so basicConfig in main is a no-op.
    caplog.set_level(logging.DEBUG if debug else logging.INFO)

    progress, handler = main.create_reporter(True)
    stage = Mock(wraps=progress.stage)
    monkeypatch.setattr(progress, "stage", stage)
    monkeypatch.setattr(main, "create_reporter", lambda no_progress: (progress, handler))
    monkeypatch.setattr(wazuh_client.Client, "fetch_alerts", lambda self, **kwargs: [])
    monkeypatch.setattr(
        analyser,
        "analyse",
        lambda *args, **kwargs: {"summary": "s", "findings": [], "recommendations": []},
    )
    monkeypatch.setattr(analyser, "extract_alert_clusters", lambda alerts: [])

    if operation == "baseline_read":
        monkeypatch.setattr(baseline, "Manager", _permission_error)
    elif operation == "baseline_save":
        monkeypatch.setattr(baseline.Manager, "update", _permission_error)
    elif operation == "report_init":
        monkeypatch.setattr(reporter.Reporter, "__init__", _permission_error)
    else:
        monkeypatch.setattr(reporter.Reporter, "generate", _permission_error)

    with pytest.raises(SystemExit) as exc:
        main.main()

    assert exc.value.code == 1
    critical = [record for record in caplog.records if record.levelno == logging.CRITICAL]
    assert len(critical) == 1
    record = critical[0]
    expected_path = tmp_path / ("baseline.json" if operation.startswith("baseline") else "reports")
    assert str(expected_path) in record.getMessage()
    assert "PermissionError" in record.getMessage()
    assert "user Ravensight runs as (in Docker, the container user)" in record.getMessage()
    assert all("secret-marker" not in item.getMessage() for item in caplog.records)
    assert all(bool(item.exc_info) == (debug and item is record) for item in caplog.records)

    if operation == "baseline_read":
        assert "could not be read" in record.getMessage()
        assert "exists and is readable" in record.getMessage()
    else:
        expected_action = "could not be saved" if operation == "baseline_save" else "could not be written"
        assert expected_action in record.getMessage()
        assert "folder exists and is writable" in record.getMessage()

    failed_stages = [call.args for call in stage.call_args_list if call.args[1] == "fail"]
    if operation == "baseline_read" or report_only:
        assert failed_stages == []
    else:
        expected_stage = "Baseline update" if operation == "baseline_save" else "Report"
        assert failed_stages == [(expected_stage, "fail")]
