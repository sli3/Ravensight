"""
Tests for platform-aware alert context reaching the LLM prompt.

These tests do not touch the network, ChromaDB or the LLM. The OpenAI client
is monkeypatched via the ``captured_prompt`` fixture.
"""
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest

from ravensight.analyser import _build_prompt, analyse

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
