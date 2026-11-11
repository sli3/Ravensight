"""Regression tests for ChromaDB major version warnings."""

import logging

import pytest

import ravensight.embedder as embedder_module


class _VersionClient:
    """Provide a ChromaDB server version without a network connection."""

    def __init__(self, version: str) -> None:
        """Initialise the stub with the server version."""
        self._version = version

    def get_version(self) -> str:
        """Return the server version as a plain string."""
        return self._version


@pytest.mark.parametrize(
    ("server_version", "expected_messages"),
    [
        ("1.0.0", []),
        ("1.5.9", []),
        (
            "0.6.3",
            ["ChromaDB version mismatch: client 1.5.9, server 0.6.3"],
        ),
    ],
)
def test_check_server_version(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    server_version: str,
    expected_messages: list[str],
) -> None:
    """Warn exactly once only when the server and client major versions differ."""
    embedder = object.__new__(embedder_module.Embedder)
    monkeypatch.setattr(
        embedder, "_client", _VersionClient(server_version), raising=False
    )
    monkeypatch.setattr(embedder_module.chromadb, "__version__", "1.5.9")

    with caplog.at_level(logging.WARNING, logger="ravensight.embedder"):
        embedder._check_server_version()

    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.name == "ravensight.embedder"
        and record.levelno == logging.WARNING
    ]
    assert warnings == expected_messages
