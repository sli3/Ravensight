"""Check container start-up validation without requiring a container."""

import os
import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="sh is required")

ENTRYPOINT = Path(__file__).resolve().parent.parent / "docker-entrypoint.sh"


def _run_entrypoint(
    arguments: Sequence[str] = (), **variables: str
) -> subprocess.CompletedProcess[str]:
    """Run the entrypoint with only PATH and the variables under test."""
    env = {"PATH": os.environ["PATH"], **variables}
    assert env["PATH"], "PATH must be non-empty so the entrypoint can run id"
    return subprocess.run(
        ["sh", str(ENTRYPOINT), *arguments],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )


@pytest.mark.parametrize(
    "arguments",
    [
        pytest.param(("--report-only",), id="short-form"),
        pytest.param((), id="default-run"),
        pytest.param(
            ("python3", "main.py", "--config", "/app/config.toml"),
            id="full-command",
        ),
        pytest.param(("sync",), id="sync"),
    ],
)
def test_commands_require_ids(arguments: Sequence[str]) -> None:
    """Keep required-variable validation for short, default and explicit commands."""
    result = _run_entrypoint(arguments)

    assert result.returncode == 1
    assert (
        "missing required environment variable(s): RAVENSIGHT_PUID RAVENSIGHT_PGID"
        in result.stderr
    )


def test_short_options_rewritten_before_checks() -> None:
    """Prepend the app command to long options before validating the environment."""
    script = ENTRYPOINT.read_text(encoding="utf-8")
    rewrite = re.search(
        r'case\s+"\$\{1:-\}"\s+in\s+--\*\)\s*'
        r'set\s+--\s+python3\s+main\.py\s+--config\s+/app/config\.toml\s+'
        r'"\$@"\s*;;\s*esac',
        script,
    )
    strict_mode = re.search(r'^\s*set\s+-eu\s*$', script, re.MULTILINE)
    required_check = re.search(r'^\s*required_vars\s*=', script, re.MULTILINE)
    config_check = re.search(r'if\s+\[\s+!\s+-f\s+/app/config\.toml\s+\]', script)

    assert rewrite is not None
    assert strict_mode is not None
    assert required_check is not None
    assert config_check is not None
    assert strict_mode.end() < rewrite.start()
    assert rewrite.end() < required_check.start()
    assert rewrite.end() < config_check.start()


@pytest.mark.parametrize(
    "command", ["sync", "init-attestation", "init-essentials-attestation"]
)
def test_named_commands_still_handled(command: str) -> None:
    """Retain the existing handlers for each named container command."""
    script = ENTRYPOINT.read_text(encoding="utf-8")

    assert re.search(
        r'if\s+\[\s+"\$\{1:-\}"\s+=\s+"' + re.escape(command) + r'"\s+\]\s*;\s*then',
        script,
    )


def test_final_exec_commands_preserved() -> None:
    """Keep both rootless and app-user execution paths forwarding all arguments."""
    script = ENTRYPOINT.read_text(encoding="utf-8")

    assert re.search(r'^\s*exec\s+"\$@"\s*$', script, re.MULTILINE)
    assert re.search(
        r'^\s*exec\s+setpriv\s+--reuid="\$RAVENSIGHT_PUID"\s+'
        r'--regid="\$RAVENSIGHT_PGID"\s+--clear-groups\s+"\$@"\s*$',
        script,
        re.MULTILINE,
    )


def test_both_ids_missing() -> None:
    """Report both required variables when neither is set."""
    result = _run_entrypoint()

    assert result.returncode == 1
    assert (
        "missing required environment variable(s): RAVENSIGHT_PUID RAVENSIGHT_PGID"
        in result.stderr
    )


def test_only_pgid_missing() -> None:
    """Report only PGID when PUID is set."""
    result = _run_entrypoint(RAVENSIGHT_PUID="1000")

    assert result.returncode == 1
    assert "(s): RAVENSIGHT_PGID" in result.stderr
    missing_list = result.stderr.split("missing required environment variable(s):", 1)[
        1
    ].splitlines()[0]
    assert "RAVENSIGHT_PUID" not in missing_list


def test_empty_puid_is_missing() -> None:
    """Treat an empty PUID as a missing required variable."""
    result = _run_entrypoint(RAVENSIGHT_PUID="", RAVENSIGHT_PGID="1000")

    assert result.returncode == 1
    assert "(s): RAVENSIGHT_PUID" in result.stderr


def test_non_numeric_puid() -> None:
    """Reject a PUID containing non-numeric characters."""
    result = _run_entrypoint(RAVENSIGHT_PUID="abc", RAVENSIGHT_PGID="1000")

    assert result.returncode == 1
    assert "must be numbers" in result.stderr


def test_rootless_puid_requires_zero_pgid() -> None:
    """Reject a non-zero PGID when PUID selects rootless mode."""
    result = _run_entrypoint(RAVENSIGHT_PUID="0", RAVENSIGHT_PGID="1000")

    assert result.returncode == 1
    assert "rootless Docker/Podman mode" in result.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root proceeds to /app checks")
def test_non_root_process_rejects_user_override() -> None:
    """Reject direct user overrides before reaching container file checks."""
    result = _run_entrypoint(RAVENSIGHT_PUID="1000", RAVENSIGHT_PGID="1000")

    assert result.returncode == 1
    assert "--user or Compose user:" in result.stderr
