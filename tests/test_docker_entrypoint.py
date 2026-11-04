"""Check container start-up validation without requiring a container."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="sh is required")

ENTRYPOINT = Path(__file__).resolve().parent.parent / "docker-entrypoint.sh"


def _run_entrypoint(**variables: str) -> subprocess.CompletedProcess[str]:
    """Run the entrypoint with only PATH and the variables under test."""
    env = {"PATH": os.environ["PATH"], **variables}
    assert env["PATH"], "PATH must be non-empty so the entrypoint can run id"
    return subprocess.run(
        ["sh", str(ENTRYPOINT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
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
