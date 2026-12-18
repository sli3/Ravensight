"""test_agent_guard.py — the agent guard's agentic library rules.

Loads .claude/hooks/agent_guard.py and checks pm's library rules: Markdown-only
writes, targeted edits, the fixed git forms, the ls limits, and the push block
for every other session. File-tool tests point LIBRARY_PM_DIR at a temporary
folder, so the real library is never touched. A blocked call exits with code 2.
"""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GUARD_PATH = REPO_ROOT / ".claude" / "hooks" / "agent_guard.py"
_spec = importlib.util.spec_from_file_location("agent_guard", GUARD_PATH)
assert _spec is not None and _spec.loader is not None
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

LIB = str(Path.home() / "Repository/agentic-library")


def run_hook(agent: str, command: str) -> subprocess.CompletedProcess[str]:
    """Feed one Bash call to the hook as Claude Code would."""
    payload = {"agent_type": agent, "tool_name": "Bash", "tool_input": {"command": command}}
    return subprocess.run(
        [sys.executable, str(GUARD_PATH)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        cwd=REPO_ROOT,
        env={**os.environ, "CLAUDE_PROJECT_DIR": str(REPO_ROOT)},
    )


@pytest.mark.parametrize("tail", [
    "status --short",
    "pull --ff-only origin main",
    "add -- RavenSight/Sessions/2026-12-18-ravensight33-library-setup.md",
    'commit -m "docs: RavenSight session note"',
    "push origin main",
])
def test_pm_may_run_library_git(tail: str) -> None:
    """pm may run the fixed git forms in the agentic library."""
    result = run_hook("pm", f"git -C {LIB} {tail}")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("tail", [
    "push --force origin main",
    "push origin HEAD:other",
    "add -A",
    "add -- .git/config",
    "add -- notes/secret.txt",
    'commit -m "x $HOME"',
    "pull origin main",
])
def test_pm_library_git_other_forms_blocked(tail: str) -> None:
    """Anything outside the fixed forms is still blocked."""
    assert run_hook("pm", f"git -C {LIB} {tail}").returncode == 2


@pytest.mark.parametrize("agent", ["", "code-writer", "deep-bug-hunter", "plan-reviewer"])
def test_library_push_is_pm_only(agent: str) -> None:
    """No other session may push the library."""
    assert run_hook(agent, f"git -C {LIB} push origin main").returncode == 2


def test_pm_still_may_not_push_ravensight() -> None:
    """The Ravensight repo stays push-blocked for pm."""
    assert run_hook("pm", "git push origin main").returncode == 2


@pytest.mark.parametrize("command", [
    "git -C . push origin main",
    "bash -c 'git push origin main'",
    "git -c alias.p=push p origin main",
    "timeout 5 git push",
])
def test_wrapped_pushes_blocked(command: str) -> None:
    """Pushes through options, wrappers or an inline alias are blocked for every session."""
    assert run_hook("", command).returncode == 2


def test_commit_message_naming_push_allowed() -> None:
    """A commit message that mentions a push is prose, not a push."""
    result = run_hook("pm", 'git commit -m "docs: note why we never git push from agents"')
    assert result.returncode == 0, result.stderr


@pytest.fixture
def library(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A temporary stand-in for the agentic library, with one existing note."""
    monkeypatch.setattr(guard, "LIBRARY_PM_DIR", tmp_path)
    (tmp_path / "existing.md").write_text("first line\nsecond line\n", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    return tmp_path


def pm_file_call(tool: str, tool_input: dict) -> None:
    """Run pm's file-tool rule for one call; raises SystemExit if it is blocked."""
    guard.check_file_tool("pm", tool, tool_input, REPO_ROOT)


def test_pm_may_write_new_library_note(library: Path) -> None:
    """pm may create a new Markdown note in the library with Write."""
    pm_file_call("Write", {"file_path": str(library / "RavenSight" / "new.md"), "content": "x"})


def test_pm_may_edit_library_note_targeted(library: Path) -> None:
    """pm may change an existing library note with a targeted Edit."""
    pm_file_call("Edit", {
        "file_path": str(library / "existing.md"),
        "old_string": "second line",
        "new_string": "changed line",
    })


@pytest.mark.parametrize(
    ("tool", "name", "extra"),
    [
        ("Write", "existing.md", {"content": "x"}),
        ("Write", "notes.txt", {"content": "x"}),
        ("Write", ".git/notes.md", {"content": "x"}),
        ("Write", ".git/config", {"content": "x"}),
        ("Edit", "existing.md", {"old_string": "line", "new_string": "y"}),
        ("Edit", "existing.md", {"old_string": "", "new_string": "y"}),
        ("Edit", "existing.md", {"old_string": "first line", "new_string": "y", "replace_all": True}),
        ("MultiEdit", "existing.md", {"edits": []}),
    ],
)
def test_pm_library_writes_blocked(library: Path, tool: str, name: str, extra: dict) -> None:
    """Overwrites, non-Markdown files, anything in .git/, non-targeted Edits and
    other file tools are refused in the library."""
    with pytest.raises(SystemExit) as err:
        pm_file_call(tool, {"file_path": str(library / name), **extra})
    assert err.value.code == 2


def test_pm_library_symlink_out_blocked(library: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    """A symlink in the library that points outside it cannot be written through."""
    outside = tmp_path_factory.mktemp("outside")
    (library / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(SystemExit) as err:
        pm_file_call("Write", {"file_path": str(library / "link" / "escape.md"), "content": "x"})
    assert err.value.code == 2


def test_code_writer_may_not_write_library(library: Path) -> None:
    """Only pm may write to the library."""
    with pytest.raises(SystemExit) as err:
        guard.check_file_tool(
            "code-writer", "Write", {"file_path": str(library / "RavenSight" / "x.md"), "content": "x"}, REPO_ROOT
        )
    assert err.value.code == 2


def test_pm_may_ls_library(library: Path) -> None:
    """pm may list the library with plain ls and the allowed flags."""
    assert guard.pm_library_ls_ok(["ls", "-l", str(library)])
    guard.check_bash("pm", f"ls -1 {library}")


@pytest.mark.parametrize("args", [["-la"], ["-R"], [".git"]])
def test_pm_library_ls_limits(library: Path, args: list[str]) -> None:
    """Combined or recursive flags, and the library's .git folder, stay refused."""
    words = ["ls"] + [a for a in args if a.startswith("-")]
    words += [str(library / a) for a in args if not a.startswith("-")] or [str(library)]
    assert not guard.pm_library_ls_ok(words)
    with pytest.raises(SystemExit) as err:
        guard.check_bash("pm", " ".join(words))
    assert err.value.code == 2


def test_pm_library_ls_needs_absolute_path(library: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A ~ path into the library is refused: library paths must be absolute."""
    monkeypatch.setenv("HOME", str(library.parent))
    assert not guard.pm_library_ls_ok(["ls", "-t", f"~/{library.name}"])


def test_library_missing_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If the library folder does not exist, nothing counts as inside it and writes are refused."""
    monkeypatch.setattr(guard, "LIBRARY_PM_DIR", tmp_path / "missing")
    assert guard.library_relative(str(tmp_path / "missing" / "note.md")) is None
    with pytest.raises(SystemExit):
        pm_file_call("Write", {"file_path": str(tmp_path / "missing" / "note.md"), "content": "x"})
