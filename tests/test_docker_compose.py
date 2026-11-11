"""Check the optional bundled ChromaDB dependency without running containers."""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _compose_blocks() -> tuple[str, str]:
    """Remove comment lines and split at the two-space Chroma service key."""
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    uncommented = "\n".join(
        line for line in compose.splitlines() if not line.lstrip().startswith("#")
    )
    ravensight, chroma = re.split(r"^  chroma:\s*$", uncommented, maxsplit=1, flags=re.MULTILINE)
    return ravensight, chroma


def test_ravensight_has_optional_chroma_dependency() -> None:
    """Require the ordered optional dependency beneath the Ravensight service."""
    ravensight, _ = _compose_blocks()

    assert re.search(
        r"^    depends_on:[ \t]*\n"
        r"      chroma:[ \t]*\n"
        r"        condition: service_started[ \t]*\n"
        r"        required: false[ \t]*$",
        ravensight,
        re.MULTILINE,
    )


def test_chroma_remains_profile_gated() -> None:
    """Keep the bundled ChromaDB service behind its opt-in profile."""
    _, chroma = _compose_blocks()

    assert re.search(r'^    profiles: \["chroma"\][ \t]*$', chroma, re.MULTILINE)


def test_env_example_has_commented_chroma_profile() -> None:
    """Document the Chroma profile without enabling it by default."""
    example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")

    assert re.search(r"^# COMPOSE_PROFILES=chroma$", example, re.MULTILINE)
