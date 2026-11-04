"""
Tests for platform-aware alert context reaching the LLM prompt.

These tests do not touch the network, ChromaDB or the LLM. The OpenAI client
is monkeypatched via the ``captured_prompt`` fixture.
"""
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest

from ravensight.analyser import (
    _build_data_summary,
    _build_prompt,
    alert_time_span,
    analyse,
)

HINT_TEXT = "ESP vfat mtime churn is expected and benign"

PLATFORM_CONTEXT = (
    "Platform context:\n"
    f"- Known false positives on FreeBSD: {HINT_TEXT}"
)

LLM_CONFIG = {
    "base_url": "http://llm.invalid/v1",
    "api_key": "local",
    "model": "test-model",
    "max_tokens": 512,
    "temperature": 0.0,
}


class _FakeEmbedder:
    """Embedder stub that returns no similar incidents."""

    def __init__(self) -> None:
        """Set the degraded flag to False."""
        self.degraded = False

    def retrieve_similar(self, query_text: str) -> list[dict[str, Any]]:
        """Return an empty list of similar incidents."""
        return []


def test_build_prompt_includes_platform_context() -> None:
    """A non-empty platform_context string is injected into the prompt."""
    prompt = _build_prompt(
        alerts=[], baseline={}, clusters=[], platform_context=PLATFORM_CONTEXT
    )
    assert PLATFORM_CONTEXT in prompt


def test_build_prompt_omits_empty_platform_context() -> None:
    """An empty platform_context yields the same prompt as the default."""
    empty = _build_prompt(
        alerts=[], baseline={}, clusters=[], platform_context=""
    )
    default = _build_prompt(alerts=[], baseline={}, clusters=[])
    with_context = _build_prompt(
        alerts=[], baseline={}, clusters=[], platform_context=PLATFORM_CONTEXT
    )
    assert empty == default
    assert with_context != empty


def test_analyse_passes_hint_text_to_llm(
    tmp_path: Path, captured_prompt: dict[str, Any]
) -> None:
    """A hints file matching platform and rule puts the hint in the LLM prompt."""
    hints_path = tmp_path / "platform_hints.json"
    hints_path.write_text(
        json.dumps(
            {
                "freebsd": {
                    "description": "FreeBSD host",
                    "rules": {
                        "510": {"paths": ["/boot/efi"], "hint": HINT_TEXT},
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    alert = {
        "_source": {
            "agent": {
                "name": "fbsd-1",
                "os": {"platform": "freebsd", "name": "FreeBSD"},
            },
            "rule": {
                "id": "510",
                "description": "Host-based anomaly detection event (rootcheck).",
                "level": 7,
            },
        }
    }
    analyse(
        alerts=[alert],
        baseline={},
        llm_config=LLM_CONFIG,
        embedder=_FakeEmbedder(),
        mitre_path=None,
        platform_hints_path=str(hints_path),
        asd_path=None,
        lookback_hours=24,
    )
    prompt_text = captured_prompt["messages"][0]["content"]
    assert HINT_TEXT in prompt_text
    assert "/boot/efi" in prompt_text


@pytest.mark.parametrize("with_progress", [False, True])
def test_analyse_httpx2_protocol_error(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    with_progress: bool,
) -> None:
    """Log and re-raise raw transport errors, marking LLM progress as failed."""
    error = httpx2.RemoteProtocolError("server disconnected while reading reply")
    service_calls: list[tuple[str, str, str]] = []

    def fail_create(**kwargs: Any) -> Any:
        """Raise a raw transport error when creating the streamed request."""
        raise error

    class _Progress:
        """Record service updates before the request fails."""

        def stage(self, name: str, state: str) -> None:
            """Accept stage updates without terminal output."""

        def service(self, name: str, state: str, detail: str = "") -> None:
            """Record service status and error details."""
            service_calls.append((name, state, detail))

    client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=fail_create))
    )
    monkeypatch.setattr("ravensight.analyser.OpenAI", lambda **kwargs: client)
    progress: Any = _Progress() if with_progress else None
    caplog.set_level(logging.ERROR, logger="ravensight.analyser")

    with pytest.raises(httpx2.RemoteProtocolError) as exc:
        analyse(
            alerts=[{"_source": {"rule": {"id": "510", "level": 7}}}],
            baseline={},
            llm_config=LLM_CONFIG,
            progress=progress,
        )

    assert exc.value is error
    errors = [rec for rec in caplog.records if rec.levelno == logging.ERROR]
    assert len(errors) == 1
    assert errors[0].message == (
        f"LLM request failed while reading the server's reply: {error}"
    )
    assert service_calls == ([("llm", "fail", str(error))] if with_progress else [])


def test_alert_time_span_uses_utc_instants() -> None:
    """Sort unsorted mixed offsets by instant, keeping fractional seconds and timestamp fallback."""
    alerts = [
        {"_source": {"@timestamp": "2026-11-04T15:00:00+10:30"}},
        {"_source": {"@timestamp": "2026-11-04T05:00:00.123Z"}},
        {"_source": {"timestamp": "2026-11-04T03:00:00+0000"}},
        {"_source": {"@timestamp": "bad"}},
        {"_source": {"@timestamp": "2026-11-04T01:00:00"}},
        {"_source": {"@timestamp": 123}},
        {"_source": None},
        {},
    ]
    assert alert_time_span(alerts) == (
        datetime(2026, 11, 4, 3, tzinfo=timezone.utc),
        datetime(2026, 11, 4, 5, 0, 0, 123000, tzinfo=timezone.utc),
    )


@pytest.mark.parametrize("alerts", [[], [{}], [{"_source": {"@timestamp": "invalid"}}]])
def test_alert_time_span_without_parseable_times(alerts: list[dict[str, Any]]) -> None:
    """No parseable aware timestamps gives two null bounds."""
    assert alert_time_span(alerts) == (None, None)


def test_alert_time_span_single_instant() -> None:
    """One valid timestamp supplies both bounds."""
    moment = datetime(2026, 11, 4, 3, tzinfo=timezone.utc)
    assert alert_time_span([{"_source": {"@timestamp": moment.isoformat()}}]) == (moment, moment)


def test_data_summary_cap_window_and_fallback() -> None:
    """A known capped span replaces requested hours; uncapped or unknown spans keep the old text."""
    clusters = [{"hosts": ["host-1"], "severity": "High"}]
    alerts = [
        {"_source": {"@timestamp": "2026-11-04T05:00:00Z"}},
        {"_source": {"@timestamp": "2026-11-04T13:30:00+10:30"}},
    ]
    prefix = "2 alerts in 1 clusters across 1 host — severity: 1 High, 0 Medium, 0 Low clusters"
    assert _build_data_summary(alerts, clusters, 24) == prefix + " (last 24 h)"
    assert _build_data_summary(alerts, clusters, 24, alert_cap_hit=False) == prefix + " (last 24 h)"
    assert _build_data_summary(alerts, clusters, 24, alert_cap_hit=True) == (
        prefix + " (alerts from 2026-11-04 03:00 to 2026-11-04 05:00 UTC, not the full 24 h)"
    )
    assert _build_data_summary([{}, {}], clusters, 24, alert_cap_hit=True) == prefix + " (last 24 h)"
    assert _build_data_summary(alerts, clusters, None) == prefix


@pytest.mark.parametrize("with_alerts", [False, True])
def test_analyse_alert_cap_warning_is_opt_in(
    with_alerts: bool, captured_prompt: dict[str, Any]
) -> None:
    """Only capped analysis adds the warning, including with no parseable timestamps or no alerts."""
    alerts = [{"_source": {"rule": {"id": "510", "level": 7}}}] if with_alerts else []
    default = analyse(alerts, {}, LLM_CONFIG, lookback_hours=24)
    uncapped = analyse(alerts, {}, LLM_CONFIG, lookback_hours=24, alert_cap_hit=False)
    capped = analyse(alerts, {}, LLM_CONFIG, lookback_hours=24, alert_cap_hit=True)
    assert default == uncapped
    assert "alert_cap_warning" not in default
    warning = capped.pop("alert_cap_warning")
    assert capped == default
    assert warning == (
        "Alert cap hit: the Wazuh Indexer matched more than 10,000 alerts, so only "
        "the newest 10,000 were analysed. Narrow --hours or --agent, or raise --level."
    )
    assert "\n" not in warning


def test_analyse_capped_summary_uses_fetched_span(captured_prompt: dict[str, Any]) -> None:
    """The analysis entry point passes the cap flag through to the data summary."""
    alerts = [{"_source": {"@timestamp": "2026-11-04T05:00:00Z", "rule": {"level": 7}}}]
    result = analyse(alerts, {}, LLM_CONFIG, lookback_hours=24, alert_cap_hit=True)
    assert result["summary"].endswith(
        " (alerts from 2026-11-04 05:00 to 2026-11-04 05:00 UTC, not the full 24 h)"
    )
    assert result["alert_cap_warning"].startswith("Alert cap hit:")
