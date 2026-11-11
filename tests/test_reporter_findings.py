"""
Tests for rendering dict findings (clusters) in the report.

No network — reports are built in-memory via Reporter._build_report.
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from ravensight import reporter
from ravensight.evidence import truncate_words
from ravensight.reporter import MAX_FINDING_LABEL_CHARS, REPORT_MAX_CVES, Reporter


def _cluster(**overrides: Any) -> dict[str, Any]:
    """Build a cluster finding dict with sensible defaults."""
    finding: dict[str, Any] = {
        "id": "C3",
        "type": "rule",
        "description": "SSHD brute force attempts",
        "rule_ids": ["5710"],
        "hosts": ["host-1", "host-2"],
        "count": 174,
        "max_level": 12,
        "severity": "High",
        "first_seen": "2026-09-24T08:15:00.000Z",
        "last_seen": "2026-09-24T10:30:00.000Z",
        "cves": [],
        "package": None,
        "narrative": "Repeated password guessing from external addresses.",
        "recommendation": "Enforce key-only authentication.",
    }
    finding.update(overrides)
    return finding


def _make_reporter(tmp_path: Path) -> Reporter:
    """Build a Reporter whose output directory is the given temporary path."""
    return Reporter({"output_dir": str(tmp_path)})


def test_dict_finding_renders_data_fields(tmp_path: Path) -> None:
    """Dict findings render severity, id, count, hosts and trimmed timestamps."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": [_cluster()]})
    assert "- **[C3] High** — SSHD brute force attempts — 174 alerts" in report
    assert "on host-1, host-2 (2026-09-24 08:15 → 2026-09-24 10:30 UTC)" in report
    assert "    - Repeated password guessing from external addresses." in report
    # no Python repr artefacts
    assert "{' '" not in report
    assert '"}' not in report
    assert "'host-1'" not in report


def test_legacy_string_finding_unchanged(tmp_path: Path) -> None:
    """A plain string finding renders as a single "- " bullet, unchanged."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": ["Plain string finding"]})
    assert reporter._format_finding("Plain string finding") == ["- Plain string finding"]
    assert "- Plain string finding" in report


def test_recommendations_derive_from_dict_findings(tmp_path: Path) -> None:
    """Each dictionary finding carries its own recommendation blockquote."""
    rep = _make_reporter(tmp_path)
    data = {
        "summary": "s",
        "findings": [
            _cluster(id="C1"),
            _cluster(id="C2", recommendation="Patch the service."),
        ],
        "recommendations": ["ignored when dict findings present"],
    }
    report = rep._build_report(data)
    first_finding, second_finding = report.split("- **[C2]")
    assert "    > **Recommendation:** Enforce key-only authentication." in first_finding
    assert "    > **Recommendation:** Patch the service." in second_finding
    assert "## Recommendations" not in report
    assert "ignored when dict findings present" not in report


def test_unattached_recommendation_has_no_prefix(tmp_path: Path) -> None:
    """Unattached notes put their description and recommendation in labelled parts."""
    rep = _make_reporter(tmp_path)
    unattached = {
        "type": "unattached",
        "description": "Loose LLM note",
        "count": 0,
        "hosts": [],
        "severity": "",
        "narrative": "",
        "recommendation": "General hygiene advice",
    }
    report = rep._build_report({"summary": "s", "findings": [unattached]})
    assert (
        "- *LLM note, not linked to alert data:*\n"
        "  - **What we found**\n"
        "    - Loose LLM note\n"
        "  - **How to deal with it**\n\n"
        "    > **Recommendation:** General hygiene advice"
    ) in report
    assert "  - **The evidence**" not in report
    assert "[C" not in report
    assert "## Recommendations" not in report
    assert reporter.NO_COMMENTARY_NARRATIVE not in report
    assert reporter.NO_RECOMMENDATION_TEXT not in report


def test_unattached_label_rendered(tmp_path: Path) -> None:
    """Unattached findings use the explicit not-linked label."""
    rep = _make_reporter(tmp_path)
    unattached = _cluster(type="unattached", description="Loose LLM note")
    report = rep._build_report({"summary": "s", "findings": [unattached]})
    assert (
        "- *LLM note, not linked to alert data:*\n"
        "  - **What we found**\n"
        "    - Loose LLM note"
    ) in report


def test_full_report_smoke(tmp_path: Path) -> None:
    """A single dict finding plus recommendations builds a complete report."""
    rep = _make_reporter(tmp_path)
    data = {
        "summary": "2 alerts in 1 clusters across 1 hosts",
        "findings": [_cluster()],
        "recommendations": ["Enforce key-only authentication."],
    }
    report = rep._build_report(data)
    assert "# Security Report" in report
    assert "## Summary" in report
    assert "## Findings" in report
    assert "## Recommendations" not in report
    assert "- **[C3] High**" in report
    assert "    > **Recommendation:** Enforce key-only authentication." in report


def test_alert_cap_warning_is_bold_under_summary(tmp_path: Path) -> None:
    """The cap warning is the only extra markdown when supplied."""
    rep = _make_reporter(tmp_path)
    data = {"summary": "Fetched window summary", "findings": [_cluster()]}
    warning = "Alert cap hit: only the newest 10,000 alerts were analysed."
    with patch("ravensight.reporter.datetime") as clock:
        clock.now.return_value = datetime(2026, 11, 4, 5, tzinfo=timezone.utc)
        original = rep._build_report(data)
        capped = rep._build_report({**data, "alert_cap_warning": warning})
        assert "## Summary\n\nFetched window summary\n\n## Findings" in original
        assert f"Fetched window summary\n\n**{warning}**\n\n## Findings" in capped
        assert capped.replace(f"**{warning}**\n\n", "") == original
        for absent in (None, ""):
            assert rep._build_report({**data, "alert_cap_warning": absent}) == original


def test_no_recommendations_placeholder(tmp_path: Path) -> None:
    """A dictionary finding with no recommendation renders its own placeholder."""
    finding = _cluster(recommendation="")
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": [finding]})
    assert (
        "  - **How to deal with it**\n"
        "    - *No recommendation was generated.*"
    ) in report
    assert "> **Recommendation:**" not in report
    assert "## Recommendations" not in report


@pytest.mark.parametrize("finding_type", ["rule", "vulnerability"])
@pytest.mark.parametrize("blank", ["", " \t\n"])
def test_blank_finding_commentary_and_recommendation(
    finding_type: str, blank: str
) -> None:
    """Blank and whitespace-only commentary and recommendations use the fixed sentences."""
    lines = reporter._format_finding(
        _cluster(type=finding_type, narrative=blank, recommendation=blank)
    )
    assert reporter.NO_COMMENTARY_NARRATIVE == (
        "The model wrote no commentary for this cluster. "
        "The evidence below is the original alert data."
    )
    assert reporter.NO_RECOMMENDATION_TEXT == "No recommendation was generated."
    assert lines[1:] == [
        "  - **What we found**",
        (
            "    - *The model wrote no commentary for this cluster. "
            "The evidence below is the original alert data.*"
        ),
        "  - **How to deal with it**",
        "    - *No recommendation was generated.*",
    ]


@pytest.mark.parametrize("description", ["", " \t\n"])
@pytest.mark.parametrize("recommendation", ["", " \t\n"])
def test_blank_unattached_note_produces_no_bullet(
    description: str, recommendation: str
) -> None:
    """An unattached note with both fields blank renders nothing."""
    assert reporter._format_finding({
        "type": "unattached",
        "description": description,
        "recommendation": recommendation,
    }) == []


@pytest.mark.parametrize("recommendation", ["", " \t\n"])
def test_unattached_note_without_recommendation_has_no_placeholder(
    recommendation: str,
) -> None:
    """An unattached description stands alone when its recommendation is blank."""
    assert reporter._format_finding({
        "type": "unattached",
        "description": "Loose LLM note",
        "recommendation": recommendation,
    }) == [
        "- *LLM note, not linked to alert data:*",
        "  - **What we found**",
        "    - Loose LLM note",
    ]


@pytest.mark.parametrize(
    "findings",
    [
        [_cluster()],
        [{"type": "unattached", "description": "Loose note"}],
        [{"type": "unattached", "description": ""}],
        ["Legacy finding", _cluster()],
    ],
)
def test_dictionary_findings_omit_recommendations_section(
    tmp_path: Path, findings: list[Any]
) -> None:
    """Any dictionary finding suppresses the legacy Recommendations section."""
    report = _make_reporter(tmp_path)._build_report({
        "summary": "s",
        "findings": findings,
        "recommendations": ["Ignored legacy recommendation"],
    })
    assert "## Recommendations" not in report
    assert "Ignored legacy recommendation" not in report


@pytest.mark.parametrize("findings", [["Legacy finding"], []])
@pytest.mark.parametrize("recommendations", [["Legacy action"], []])
def test_legacy_recommendations_immediately_follow_findings(
    tmp_path: Path, findings: list[str], recommendations: list[str]
) -> None:
    """Legacy and empty reports keep recommendations or their placeholder after Findings."""
    report = _make_reporter(tmp_path)._build_report({
        "summary": "s",
        "findings": findings,
        "recommendations": recommendations,
        "similar_incidents": "- Earlier incident",
    })
    findings_text = "- Legacy finding" if findings else "*No findings*"
    recommendations_text = "- Legacy action" if recommendations else "*No recommendations*"
    assert (
        f"## Findings\n\n{findings_text}\n\n"
        f"## Recommendations\n\n{recommendations_text}\n\n"
        "## Similar Past Incidents"
    ) in report


@pytest.mark.parametrize("recommendation", ["", " \t\n", "  Patch the service.  "])
def test_json_finding_recommendation_unchanged(
    tmp_path: Path, recommendation: str
) -> None:
    """Markdown placement and placeholders leave the JSON recommendation value untouched."""
    path = _make_reporter(tmp_path).generate({
        "summary": "s",
        "findings": [_cluster(recommendation=recommendation)],
    })
    payload = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    assert payload["findings"][0]["recommendation"] == recommendation


def test_cve_cap_in_report(tmp_path: Path) -> None:
    """CVE lists cap at REPORT_MAX_CVES with a (+N more) tail."""
    cves = [f"CVE-2026-{1000 + i}" for i in range(15)]
    finding = _cluster(type="vulnerability", cves=cves, package="openssl")
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": [finding]})

    cve_line = next(
        line for line in report.splitlines() if line.strip().startswith("- CVEs:")
    )
    listed = cve_line.count("CVE-2026-")
    assert listed == REPORT_MAX_CVES == 10
    assert "(+5 more)" in cve_line


def test_no_time_clause_when_timestamps_missing() -> None:
    """Clusters with no timestamps omit the time clause entirely."""
    finding = _cluster(first_seen="", last_seen="")
    lines = reporter._format_finding(finding)
    assert "→" not in lines[0]
    assert "( → )" not in lines[0]
    assert "UTC" not in lines[0]


@pytest.mark.parametrize(
    ("first", "last", "clause"),
    [
        ("2026-09-24T08:15:00Z", "2026-09-24T10:30:00Z",
         "(2026-09-24 08:15 → 2026-09-24 10:30 UTC)"),
        ("2026-09-24T08:15:00+0000", "2026-09-24T10:30:00+0000",
         "(2026-09-24 08:15 → 2026-09-24 10:30 UTC)"),
        ("2026-09-24T08:15:00+00:00", "2026-09-24T10:30:00+00:00",
         "(2026-09-24 08:15 → 2026-09-24 10:30 UTC)"),
        ("2026-09-24T08:15:00Z", "2026-09-24T08:15:30Z",
         "(2026-09-24 08:15 UTC)"),
        ("2026-09-24T08:15:00+0000", "2026-09-24T08:15:30+0000",
         "(2026-09-24 08:15 UTC)"),
        ("2026-09-24T08:15:00+00:00", "2026-09-24T08:15:30+00:00",
         "(2026-09-24 08:15 UTC)"),
        ("2026-09-24T08:15:00Z", "", "(2026-09-24 08:15 →  UTC)"),
        ("", "2026-09-24T10:30:00Z", "( → 2026-09-24 10:30 UTC)"),
        ("2026-09-24T08:15:00+1030", "2026-09-24T10:30:00+1030",
         "(2026-09-24 08:15 → 2026-09-24 10:30)"),
        ("2026-09-24T08:15:00", "2026-09-24T10:30:00",
         "(2026-09-24 08:15 → 2026-09-24 10:30)"),
        ("2026-09-24T08:15:00Z", "2026-09-24T10:30:00+1030",
         "(2026-09-24 08:15 → 2026-09-24 10:30)"),
        ("2026-09-24T08:15:00+0000", "2026-09-24T10:30:00",
         "(2026-09-24 08:15 → 2026-09-24 10:30)"),
        ("2026-09-24T08:15:00-0000", "2026-09-24T10:30:00-00:00",
         "(2026-09-24 08:15 → 2026-09-24 10:30)"),
    ],
)
def test_utc_label_only_when_all_timestamps_utc(
    first: str, last: str, clause: str
) -> None:
    """The UTC label appears only when every non-empty raw timestamp is UTC."""
    lines = reporter._format_finding(_cluster(first_seen=first, last_seen=last))
    assert f"on host-1, host-2 {clause}" in lines[0]


def test_no_clause_and_no_utc_when_both_empty() -> None:
    """Both timestamps empty gives no time clause and no UTC label."""
    lines = reporter._format_finding(_cluster(first_seen="", last_seen=""))
    assert lines[0].endswith("on host-1, host-2")
    assert "UTC" not in lines[0]


@pytest.mark.parametrize(("count", "word"), [(1, "alert"), (2, "alerts")])
def test_singular_plural_alert_wording(
    tmp_path: Path, count: int, word: str
) -> None:
    """A count of one renders 'alert'; any other count renders 'alerts'."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": [_cluster(count=count)]})
    assert f"— {count} {word} on host-1, host-2" in report


def test_single_timestamp_rendered_once(tmp_path: Path) -> None:
    """Equal first/last timestamps render once, without the arrow."""
    finding = _cluster(
        first_seen="2026-09-24T08:15:00.000Z",
        last_seen="2026-09-24T08:15:30.000Z",
    )
    lines = reporter._format_finding(finding)
    assert "(2026-09-24 08:15 UTC)" in lines[0]
    assert "→" not in lines[0]


@pytest.mark.parametrize("description", ["", " \t\n"])
def test_empty_unattached_description_keeps_recommendation(
    tmp_path: Path, description: str
) -> None:
    """A blank description keeps the exact prefix-only line and its recommendation."""
    unattached = _cluster(
        type="unattached", description=description, recommendation="Hygiene advice"
    )
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": [unattached]})
    assert reporter._format_finding(unattached) == [
        "- *LLM note, not linked to alert data:*",
        "  - **How to deal with it**",
        "",
        "    > **Recommendation:** Hygiene advice",
    ]
    assert (
        "- *LLM note, not linked to alert data:*\n"
        "  - **How to deal with it**\n\n"
        "    > **Recommendation:** Hygiene advice"
    ) in report
    assert "## Recommendations" not in report


def test_evidence_sub_bullet_renders(tmp_path: Path) -> None:
    """A finding renders one Evidence sub-bullet directly under its evidence label."""
    finding = _cluster(
        evidence={
            "syscheck": {
                "paths": ["/etc/resolv.conf"],
                "events": ["modified"],
                "changed": ["inode", "mtime"],
                "content": "unchanged",
            }
        }
    )
    lines = reporter._format_finding(finding)
    evidence_lines = [line for line in lines if line.strip().startswith("- Evidence:")]
    assert len(evidence_lines) == 1
    assert evidence_lines[0] == (
        "    - Evidence: content unchanged; event modified; "
        "changed inode, mtime; paths /etc/resolv.conf"
    )
    evidence_label_idx = lines.index("  - **The evidence**")
    assert lines.index(evidence_lines[0]) == evidence_label_idx + 1
    assert evidence_label_idx < lines.index("  - **How to deal with it**")


def test_greynoise_line_between_evidence_and_notes(tmp_path: Path) -> None:
    """Outside lookup context has its own uncapped line before the finding notes."""
    entries = [f"198.51.100.{i}: malicious, " + "x" * 95 for i in range(1, 6)]
    finding = _cluster(
        evidence={"firewall": {"sources": ["198.51.100.1"], "greynoise": entries}},
        notes=["Check the firewall policy."],
    )
    lines = reporter._format_finding(finding)
    evidence_idx = next(i for i, line in enumerate(lines) if line.startswith("    - Evidence:"))
    outside_line = "    - GreyNoise (outside lookup): " + "; ".join(entries)
    assert len(outside_line) > 400
    assert lines[evidence_idx + 1] == outside_line
    assert lines[evidence_idx + 2] == "    - Note: Check the firewall policy."
    assert lines.index("  - **The evidence**") < evidence_idx
    assert evidence_idx + 2 < lines.index("  - **How to deal with it**")
    path = _make_reporter(tmp_path).generate({"summary": "s", "findings": [finding]})
    assert outside_line in Path(path).read_text(encoding="utf-8")
    data = json.loads(Path(path).with_suffix(".json").read_text(encoding="utf-8"))
    assert data["findings"][0]["evidence"]["firewall"]["greynoise"] == entries


@pytest.mark.parametrize("value", [None, [], "invalid", [1], ["valid", None]])
def test_greynoise_line_absent_without_nonempty_string_list(value: Any) -> None:
    """Missing, empty or malformed outside context adds no GreyNoise report line."""
    firewall = {"sources": ["198.51.100.1"]}
    original = reporter._format_finding(_cluster(evidence={"firewall": firewall.copy()}))
    if value is not None:
        firewall["greynoise"] = value
    assert reporter._format_finding(_cluster(evidence={"firewall": firewall})) == original


def test_evidence_sub_bullet_before_cves(tmp_path: Path) -> None:
    """Vulnerability evidence and CVEs sit in part two before the recommendation."""
    finding = _cluster(
        type="vulnerability",
        package="openssl",
        cves=["CVE-2026-1234"],
        evidence={"vulnerability": {"statuses": {"Solved": 1}}},
    )
    lines = reporter._format_finding(finding)
    evidence_idx = next(
        i for i, line in enumerate(lines) if line.strip().startswith("- Evidence:")
    )
    cve_idx = next(
        i for i, line in enumerate(lines) if line.strip().startswith("- CVEs:")
    )
    recommendation_idx = lines.index(
        "    > **Recommendation:** Enforce key-only authentication."
    )
    assert lines.index("  - **The evidence**") < evidence_idx < cve_idx
    assert cve_idx < lines.index("  - **How to deal with it**") < recommendation_idx
    assert lines[cve_idx] == "    - CVEs: CVE-2026-1234"
    assert "status Solved×1" in lines[evidence_idx]


def test_evidence_newlines_and_pipes_sanitised(tmp_path: Path) -> None:
    """Newlines collapse to spaces and pipes escape as '\\|' in the Evidence line."""
    finding = _cluster(
        evidence={"generic": {"srcips": ["192.0.2.1\n192.0.2.2 | evil"]}}
    )
    lines = reporter._format_finding(finding)
    evidence_line = next(
        line for line in lines if line.strip().startswith("- Evidence:")
    )
    assert "\n" not in evidence_line
    assert "192.0.2.1 192.0.2.2 \\| evil" in evidence_line


def test_finding_without_evidence_byte_identical(tmp_path: Path) -> None:
    """Missing and empty evidence both keep the headline, narrative and recommendation."""
    assert reporter._format_finding(_cluster()) == reporter._format_finding(
        _cluster(evidence={})
    )
    expected = [
        (
            "- **[C3] High** — SSHD brute force attempts — 174 alerts "
            "on host-1, host-2 (2026-09-24 08:15 → 2026-09-24 10:30 UTC)"
        ),
        "  - **What we found**",
        "    - Repeated password guessing from external addresses.",
        "  - **How to deal with it**",
        "",
        "    > **Recommendation:** Enforce key-only authentication.",
    ]
    assert reporter._format_finding(_cluster()) == expected


@pytest.mark.parametrize("finding_type", ["rule", "vulnerability"])
def test_finding_three_parts_in_order(finding_type: str) -> None:
    """Findings place the three fixed labels in order and indent the recommendation."""
    lines = reporter._format_finding(_cluster(
        type=finding_type,
        evidence={"generic": {"srcips": ["192.0.2.1"]}},
    ))
    assert [line for line in lines if line.startswith("  - **")] == [
        "  - **What we found**",
        "  - **The evidence**",
        "  - **How to deal with it**",
    ]
    assert lines[-3:] == [
        "  - **How to deal with it**",
        "",
        "    > **Recommendation:** Enforce key-only authentication.",
    ]


@pytest.mark.parametrize(
    ("fields", "expected_lines"),
    [
        ({"notes": ["alpha"]}, ["    - Note: alpha"]),
        (
            {"type": "vulnerability", "cves": ["CVE-2026-1234"]},
            ["    - CVEs: CVE-2026-1234"],
        ),
        ({}, []),
        ({"evidence": {}, "notes": [], "cves": []}, []),
    ],
)
def test_evidence_part_only_when_populated(
    fields: dict[str, Any], expected_lines: list[str]
) -> None:
    """Notes or CVEs alone retain part two; an empty part two is omitted."""
    lines = reporter._format_finding(_cluster(**fields))
    if expected_lines:
        start = lines.index("  - **The evidence**") + 1
        end = lines.index("  - **How to deal with it**")
        assert lines[start:end] == expected_lines
    else:
        assert "  - **The evidence**" not in lines


@pytest.mark.parametrize("finding_type", ["rule", "vulnerability", "unattached"])
@pytest.mark.parametrize(
    "recommendation",
    ["Patch the service.", "No action", "  No action is required.  "],
)
def test_markdown_recommendation_text_unchanged(
    finding_type: str, recommendation: str
) -> None:
    """Every non-blank recommendation keeps its exact text in the same blockquote form."""
    lines = reporter._format_finding(_cluster(
        type=finding_type, recommendation=recommendation
    ))
    assert lines[-3:] == [
        "  - **How to deal with it**",
        "",
        f"    > **Recommendation:** {recommendation}",
    ]


def test_finding_with_notes_renders_note_lines() -> None:
    """Notes render as Note sub-bullets after the Evidence line, in order."""
    finding = _cluster(
        notes=["alpha", "beta"],
        evidence={"generic": {"srcips": ["192.0.2.1"]}},
    )
    lines = reporter._format_finding(finding)
    assert "    - Note: alpha" in lines
    assert "    - Note: beta" in lines
    assert lines.index("    - Note: alpha") < lines.index("    - Note: beta")
    evidence_idx = next(
        i for i, line in enumerate(lines) if line.strip().startswith("- Evidence:")
    )
    assert lines.index("    - Note: alpha") > evidence_idx
    assert lines.index("    - Note: beta") < lines.index("  - **How to deal with it**")


def test_finding_without_notes_no_note_lines() -> None:
    """Findings without notes render no Note sub-bullets."""
    lines = reporter._format_finding(_cluster())
    assert all("    - Note:" not in line for line in lines)


def test_finding_with_flags_renders_check_line() -> None:
    """Findings with fidelity flags render one Check sub-bullet in the new wording."""
    finding = _cluster(flags=["T1100", "8443"], notes=["alpha"])
    lines = reporter._format_finding(finding)
    check_line = (
        "    - Check: the summary above mentions T1100, 8443, "
        "which are not in this cluster's evidence"
    )
    assert check_line in lines


def test_check_line_directly_after_narrative_before_evidence_and_note() -> None:
    """Check follows the narrative, with evidence and notes before part three."""
    finding = _cluster(
        flags=["T1100"],
        notes=["alpha"],
        evidence={"generic": {"srcips": ["192.0.2.1"]}},
    )
    lines = reporter._format_finding(finding)
    narrative_idx = lines.index(f"    - {finding['narrative']}")
    check_idx = next(i for i, line in enumerate(lines) if "- Check:" in line)
    recommendation_idx = lines.index(f"    > **Recommendation:** {finding['recommendation']}")
    evidence_idx = next(i for i, line in enumerate(lines) if "- Evidence:" in line)
    note_idx = lines.index("    - Note: alpha")
    assert check_idx == narrative_idx + 1
    assert lines[check_idx + 1] == "  - **The evidence**"
    assert evidence_idx == check_idx + 2
    assert evidence_idx < note_idx < recommendation_idx


def test_check_line_absent_with_empty_flags() -> None:
    """An empty flags list renders no Check line."""
    lines = reporter._format_finding(_cluster(flags=[]))
    assert all("Check:" not in line for line in lines)


def test_check_line_flag_with_punctuation_intact() -> None:
    """A flag containing punctuation is rendered unchanged."""
    lines = reporter._format_finding(_cluster(flags=["T1110.001", "10.0.0.1:8443"]))
    assert (
        "    - Check: the summary above mentions T1110.001, 10.0.0.1:8443, "
        "which are not in this cluster's evidence"
    ) in lines


def test_cluster_note_explains_severity_levels(tmp_path: Path) -> None:
    """The report header note says severity comes from the rule level with thresholds."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": [_cluster()]})
    assert "rule level" in report
    assert "12" in report
    assert "7 to 11" in report


def test_finding_without_flags_no_check_line() -> None:
    """Findings without flags render no Check sub-bullet."""
    lines = reporter._format_finding(_cluster())
    assert all("    - Check:" not in line for line in lines)


def test_blank_line_before_mitre_tags_without_similar_incidents(
    tmp_path: Path,
) -> None:
    """MITRE heading is preceded by a blank line when no similar incidents exist."""
    rep = _make_reporter(tmp_path)
    data = {
        "summary": "s",
        "findings": [_cluster()],
        "mitre_tags": [{"tactic": "Defense Evasion", "description": "foo"}],
    }
    report = rep._build_report(data)
    lines = report.splitlines()
    idx = lines.index("## MITRE ATT&CK Tags")
    assert lines[idx - 1] == ""
    assert lines[idx - 2] == "    > **Recommendation:** Enforce key-only authentication."


# --- ASD/ISM table cell sanitisation ---


def test_ism_table_sanitises_newline_pipe_and_long_description() -> None:
    """ISM table rows are single-line, pipe-escaped and description-capped."""
    description = "Line one\nLine two " + "x" * 200
    control = {
        "id": "ISM-1175",
        "category": "A | B",
        "description": description,
    }
    section = reporter._render_asd_section(
        asd_data={"ism": [control]}, matched_controls=[control]
    )
    row_lines = [
        line for line in section.splitlines() if line.startswith("| ISM-1175")
    ]
    assert len(row_lines) == 1
    row = row_lines[0]
    assert "\n" not in row
    assert "A \\| B" in row
    assert "…" in row
    desc_cell = row.rsplit("|", 2)[1].strip()
    assert len(desc_cell) <= 120


def test_ism_table_description_exactly_120_chars_unchanged() -> None:
    """A description that collapses to exactly 120 chars needs no ellipsis."""
    description = "x" * 120
    control = {
        "id": "ISM-1175",
        "category": "Patching",
        "description": description,
    }
    section = reporter._render_asd_section(
        asd_data={"ism": [control]}, matched_controls=[control]
    )
    row = next(line for line in section.splitlines() if line.startswith("| ISM-1175"))
    desc_cell = row.rsplit("|", 2)[1].strip()
    assert "…" not in desc_cell
    assert len(desc_cell) == 120


def test_truncate_words_hard_cut_when_no_space() -> None:
    """truncate_words hard-cuts at limit-1 chars when no word boundary exists."""
    text = "a" * 130
    result = truncate_words(text, 120)
    assert len(result) == 120
    assert result.endswith("…")
    assert result.startswith("a" * 119)


def test_ism_fallback_table_sanitises_cells() -> None:
    """The no-match fallback ISM table gets the same cell treatment."""
    control = {
        "id": "ISM-0917",
        "category": "A | B",
        "description": "Line one\nLine two " + "word " * 60,
    }
    section = reporter._render_asd_section(asd_data={"ism": [control]})
    row_lines = [
        line for line in section.splitlines() if line.startswith("| ISM-0917")
    ]
    assert len(row_lines) == 1
    row = row_lines[0]
    assert "A \\| B" in row
    desc_cell = row.rsplit("|", 2)[1].strip()
    assert len(desc_cell) <= 120
    assert desc_cell.endswith("word…")


def test_truncate_words_no_space_before_ellipsis() -> None:
    """A word-boundary cut drops the boundary space."""
    assert truncate_words("aaa bbb ccc ddd", 10) == "aaa bbb…"


# --- Essential Eight related-controls table ---


def _make_asd_data() -> dict[str, Any]:
    """Build ASD data with two strategies for reporter tests."""
    return {
        "essential_eight": [
            {
                "strategy": "Patch applications",
                "controls": [
                    {"id": "ISM-1690", "levels": [1, 2, 3], "description": "Patch apps"},
                    {"id": "ISM-1691", "levels": [1, 2], "description": "Patch apps ml2"},
                ],
            },
            {
                "strategy": "Patch operating systems",
                "controls": [
                    {"id": "ISM-1873", "levels": [2], "description": "OS patch ml2"},
                ],
            },
        ],
        "ism": [
            {"id": "ISM-1175", "category": "Patching", "description": "A patching control."}
        ],
    }


def _make_e8_scores() -> dict[str, Any]:
    """Build E8 scores with one related finding and multiple controls."""
    return {
        "Patch applications": {
            "status": "Not assessed",
            "related_findings": ["C1", "C2"],
            "related_controls": [
                {"id": "ISM-1690", "levels": [1, 2, 3]},
                {"id": "ISM-1691", "levels": [1, 2]},
            ],
        },
        "Patch operating systems": {
            "status": "Not assessed",
            "related_findings": ["C3"],
            "related_controls": [
                {"id": "ISM-1873", "levels": [2]},
            ],
        },
    }


def test_e8_table_renders_not_assessed() -> None:
    """The E8 table renders with Not assessed status and no ticks."""
    section = reporter._render_asd_section(_make_asd_data(), e8_scores=_make_e8_scores())
    assert "### Essential Eight" in section
    assert "Not assessed" in section
    assert "✓" not in section
    assert "ML4" not in section


def test_e8_table_level_range_and_single_level() -> None:
    """Level ranges use an en dash; single levels render without a range."""
    section = reporter._render_asd_section(_make_asd_data(), e8_scores=_make_e8_scores())
    assert "ISM-1690 (ML1–ML3)" in section
    assert "ISM-1873 (ML2)" in section


def test_e8_table_em_dash_when_nothing_relates() -> None:
    """Empty related cells render an em dash."""
    section = reporter._render_asd_section(_make_asd_data(), e8_scores={})
    # Two strategies, each with empty findings and controls cells.
    assert section.count("—") >= 4


def test_e8_table_pipe_in_description_escaped() -> None:
    """A pipe in a strategy name or control id is escaped in markdown."""
    asd_data: dict[str, Any] = {
        "essential_eight": [
            {
                "strategy": "Patch | applications",
                "controls": [
                    {"id": "ISM-1690", "levels": [1], "description": "x"},
                ],
            }
        ],
        "ism": [],
    }
    section = reporter._render_asd_section(asd_data, e8_scores={})
    assert "Patch \\| applications" in section


def test_e8_table_missing_when_essential_eight_empty() -> None:
    """When essential_eight is missing, the ISM table still renders."""
    section = reporter._render_asd_section({"ism": _make_asd_data()["ism"]})
    assert "### Essential Eight" not in section
    assert "### Relevant ISM Controls" in section
    assert "ISM-1175" in section


def test_e8_table_related_findings_rendered() -> None:
    """Related findings appear comma-separated in the table."""
    section = reporter._render_asd_section(_make_asd_data(), e8_scores=_make_e8_scores())
    assert "| Patch applications | Not assessed | C1, C2 |" in section


def test_e8_row_uses_scorer_status_with_fallback() -> None:
    """The status cell comes from the scorer and falls back to Not assessed."""
    scores = {
        "Patch applications": {
            "status": "Custom",
            "related_findings": ["C1"],
            "related_controls": [],
        }
    }
    section = reporter._render_asd_section(_make_asd_data(), e8_scores=scores)
    assert "| Patch applications | Custom |" in section
    assert "| Patch operating systems | Not assessed |" in section


def test_e8_unmapped_row_labelled() -> None:
    """The Unmapped strategy renders with an explanatory label and Not assessed."""
    asd_data = _make_asd_data()
    asd_data["essential_eight"].append(
        {
            "strategy": "Unmapped",
            "controls": [{"id": "ISM-9999", "levels": [1], "description": "x"}],
        }
    )
    section = reporter._render_asd_section(asd_data, e8_scores={})
    assert (
        "| Unmapped (not an Essential Eight strategy) | Not assessed |" in section
    )


def test_e8_unmapped_sentence_only_with_unmapped_entry() -> None:
    """The Unmapped sentence appears only when an Unmapped entry exists."""
    sentence = "The \"Unmapped\" row lists controls outside the Essential Eight strategies."
    without = reporter._render_asd_section(_make_asd_data(), e8_scores={})
    assert sentence not in without
    assert "pointers for review, not gaps." in without

    asd_data = _make_asd_data()
    asd_data["essential_eight"].append(
        {
            "strategy": "Unmapped",
            "controls": [{"id": "ISM-9999", "levels": [1], "description": "x"}],
        }
    )
    with_unmapped = reporter._render_asd_section(asd_data, e8_scores={})
    assert sentence in with_unmapped


def test_build_report_empty_asd_data_notes_missing_file(tmp_path: Path) -> None:
    """An empty asd_data dict renders a note pointing at asd_sync.py."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": []}, asd_data={})
    assert "## ASD Framework" in report
    assert "asd_sync.py" in report


# --- Per-finding pointer table (report clarity Phase 1) ---


def _pointer(
    finding_id: str,
    ism: list[dict[str, Any]] | None = None,
    e8: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build one per-finding pointer entry."""
    return {"id": finding_id, "ism": ism or [], "e8": e8 or []}


_GATEWAY = {"id": "ISM-0634", "category": "Gateway event logging", "shared": ["firewall", "logged"]}
_PATCH = {"strategy": "Patch operating systems", "shared": ["dpkg", "patch"]}


def _pointer_section(findings: list[dict[str, Any]], pointers: list[dict[str, Any]]) -> str:
    """Render the ASD section with E8 scores empty and the given pointers."""
    return reporter._render_asd_section(
        _make_asd_data(), e8_scores={}, finding_pointers=pointers, findings=findings
    )


def test_pointer_table_shows_finding_controls_and_matched_words() -> None:
    """Each pointer row names the finding, strategy, ISM control and shared words."""
    findings = [_cluster(id="C1", description="Firewall blocks")]
    section = _pointer_section(findings, [_pointer("C1", ism=[_GATEWAY], e8=[_PATCH])])
    assert "### Findings and related controls" in section
    assert "| Finding | Essential Eight | ISM controls | Matched on |" in section
    assert (
        "| C1 Firewall blocks | Patch operating systems | "
        "ISM-0634 (Gateway event logging) | dpkg, firewall, logged, patch |"
    ) in section


def test_pointer_table_shows_typical_rule_description_whole() -> None:
    """A 68-character Wazuh rule description is not cut in the Finding cell."""
    title = "Listened ports status (netstat) changed (new port opened or closed)."
    assert len(title) == 68
    section = _pointer_section(
        [_cluster(id="C1", description=title)], [_pointer("C1", ism=[_GATEWAY])]
    )
    row = next(line for line in section.splitlines() if line.startswith("| C1 "))
    assert f"| C1 {title} |" in row
    assert "…" not in row


def test_pointer_table_long_title_cut_at_word_boundary() -> None:
    """A title over the limit is cut at a word boundary within the limit."""
    title = "word " * (MAX_FINDING_LABEL_CHARS // 2)
    section = _pointer_section(
        [_cluster(id="C1", description=title)], [_pointer("C1", ism=[_GATEWAY])]
    )
    row = next(line for line in section.splitlines() if line.startswith("| C1 "))
    cell = row.split("|")[1].strip()
    assert cell.endswith("word…")
    assert len(cell.removeprefix("C1 ")) <= MAX_FINDING_LABEL_CHARS
    assert len(cell.removeprefix("C1 ")) > 60


def test_pointer_rows_in_natural_finding_id_order() -> None:
    """C2 is listed before C10."""
    findings = [_cluster(id="C10"), _cluster(id="C2")]
    section = _pointer_section(
        findings, [_pointer("C10", ism=[_GATEWAY]), _pointer("C2", ism=[_GATEWAY])]
    )
    assert section.index("| C2 ") < section.index("| C10 ")


def test_pointer_rows_capped_by_severity_with_hidden_line() -> None:
    """Over the cap, the highest severities stay and a line counts the rest."""
    findings = [_cluster(id=f"C{n}", severity="Low") for n in range(1, 17)]
    findings[15] = _cluster(id="C16", severity="High")
    pointers = [_pointer(f"C{n}", ism=[_GATEWAY]) for n in range(1, 17)]
    section = _pointer_section(findings, pointers)
    finding_rows = [line for line in section.splitlines() if re.match(r"\| C\d+ ", line)]
    assert len(finding_rows) == reporter.MAX_POINTER_ROWS
    assert "| C16 " in section
    assert "| C15 " not in section
    assert "1 more finding with pointers not shown (highest severity first)." in section


def test_pointer_line_names_findings_without_pointers() -> None:
    """Findings with no pointers are named in one line, not as empty rows."""
    findings = [_cluster(id="C1"), _cluster(id="C3"), _cluster(id="C2")]
    section = _pointer_section(
        findings, [_pointer("C1", ism=[_GATEWAY]), _pointer("C3"), _pointer("C2")]
    )
    assert "No pointers for: C2, C3." in section
    assert "| C3 " not in section


def test_pointer_message_when_nothing_matched() -> None:
    """When no finding has a pointer, one line says so."""
    section = _pointer_section([_cluster(id="C1")], [_pointer("C1")])
    assert "No Essential Eight or ISM pointers matched the 1 findings in this run." in section
    assert "| Finding |" not in section


def test_pointer_table_excludes_unmapped_strategy() -> None:
    """The Unmapped pseudo-strategy is not shown as an Essential Eight pointer."""
    section = _pointer_section(
        [_cluster(id="C1")],
        [_pointer("C1", e8=[{"strategy": "Unmapped", "shared": ["x"]}])],
    )
    assert "| C1 " not in section


def test_pointer_table_sanitises_cells() -> None:
    """Pipes and newlines in a description cannot break the table row."""
    findings = [_cluster(id="C1", description="A | B\nsecond line")]
    section = _pointer_section(findings, [_pointer("C1", ism=[_GATEWAY])])
    row = next(line for line in section.splitlines() if line.startswith("| C1 "))
    assert "A \\| B second line" in row


def test_how_to_read_note_shown_once_and_replaces_e8_note() -> None:
    """The new layout shows one how-to-read note instead of the E8 caveat."""
    section = _pointer_section([_cluster(id="C1")], [_pointer("C1", ism=[_GATEWAY])])
    assert section.count("How to read this") == 1
    assert "pointers for review, not gaps." not in section


def test_e8_table_collapses_when_no_strategy_matched() -> None:
    """With scores but no related findings or controls, the E8 table is one line."""
    scores = {
        "Patch applications": {"status": "Not assessed", "related_findings": [], "related_controls": []},
        "Patch operating systems": {"status": "Not assessed", "related_findings": [], "related_controls": []},
    }
    section = reporter._render_asd_section(
        _make_asd_data(), e8_scores=scores, finding_pointers=[], findings=[]
    )
    assert "No Essential Eight strategy matched a finding. All strategies: Not assessed." in section
    assert "| Strategy |" not in section


def test_e8_table_kept_when_a_strategy_matched() -> None:
    """The full E8 table stays when at least one strategy has a pointer."""
    section = reporter._render_asd_section(
        _make_asd_data(), e8_scores=_make_e8_scores(), finding_pointers=[], findings=[]
    )
    assert "| Strategy | Status | Related findings | Related controls |" in section


def test_empty_ism_match_list_shows_no_match_line_not_every_control() -> None:
    """An empty matched list says nothing matched; it does not dump the whole ISM table."""
    section = reporter._render_asd_section(_make_asd_data(), e8_scores={}, matched_controls=[])
    assert "> No ISM controls matched findings from this scan." in section
    assert "ISM-1175" not in section


# --- Plain wording and tidy-up (report clarity Phase 2) ---


def test_ism_category_shown_once_for_controls_that_share_it() -> None:
    """Controls with the same category list their IDs together, then the category once."""
    patch_1 = {"id": "ISM-0298", "category": "Patch management", "shared": ["patch"]}
    patch_2 = {"id": "ISM-1143", "category": "Patch management", "shared": ["patch"]}
    section = _pointer_section(
        [_cluster(id="C1")], [_pointer("C1", ism=[_GATEWAY, patch_1, patch_2])]
    )
    assert (
        "ISM-0634 (Gateway event logging); ISM-0298, ISM-1143 (Patch management)"
    ) in section
    assert section.count("Patch management") == 1


def test_flat_ism_list_removed_in_new_layout_but_kept_in_old() -> None:
    """The per-finding table replaces the flat ISM list; old callers still get it."""
    control = {"id": "ISM-1175", "category": "Patching", "description": "A patching control."}
    new = reporter._render_asd_section(
        _make_asd_data(), e8_scores={}, matched_controls=[control],
        finding_pointers=[], findings=[],
    )
    old = reporter._render_asd_section(_make_asd_data(), e8_scores={}, matched_controls=[control])
    assert "### Relevant ISM Controls" not in new
    assert "### Relevant ISM Controls" in old


def test_how_to_read_note_spells_out_terms_and_run_to_run_variation() -> None:
    """The note expands ASD and ISM and warns that pointers can vary between runs."""
    section = _pointer_section([_cluster(id="C1")], [_pointer("C1", ism=[_GATEWAY])])
    assert "Australian Signals Directorate (ASD)" in section
    assert "Information Security Manual (ISM)" in section
    assert "can vary a little between runs" in section


def test_e8_section_explains_ml_in_new_layout() -> None:
    """The Essential Eight section says what ML means when the table is shown."""
    section = reporter._render_asd_section(
        _make_asd_data(), e8_scores=_make_e8_scores(), finding_pointers=[], findings=[]
    )
    assert "ML means maturity level, from ML1 to ML3." in section


def test_cluster_note_explains_c_numbers_and_utc(tmp_path: Path) -> None:
    """With findings, a note under the title explains clusters, UTC and the local Generated time."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": [_cluster()]})
    lines = report.splitlines()
    assert lines[0] == "# Security Report"
    assert "clusters (C1, C2…)" in report
    assert "Coordinated Universal Time" in report
    assert report.index("clusters (C1, C2…)") < report.index("## Summary")


def test_cluster_note_retains_text_and_appends_reading_order() -> None:
    """The existing cluster note gains exactly the agreed reading-order sentence."""
    original = (
        "> Findings are grouped into clusters (C1, C2…): alerts that share the same rule. "
        "The numbers apply to this report only. Severity comes from the Wazuh rule "
        "level: High is level 12 or above, Medium is 7 to 11, Low is 6 or below. "
        "Finding times are in UTC (Coordinated "
        "Universal Time); the Generated time above is local."
    )
    addition = (
        " Read the Summary, then each finding with its recommendation; the sections "
        "after the findings give context and reference, and the Glossary at the end "
        "explains terms when it has entries."
    )
    assert reporter.CLUSTER_NOTE == original + addition


def test_cluster_note_absent_without_findings(tmp_path: Path) -> None:
    """A report with no findings has no cluster note."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": []})
    assert "clusters (C1, C2…)" not in report


def test_glossary_lists_only_terms_used_in_the_report(tmp_path: Path) -> None:
    """The glossary is at the end and holds only terms that appear in this report."""
    rep = _make_reporter(tmp_path)
    finding = _cluster(
        id="C1",
        type="vulnerability",
        cves=["CVE-2020-0001"],
        first_seen="2026-09-24T08:15:00.000Z",
        last_seen="2026-09-24T10:30:00.000Z",
    )
    report = rep._build_report({"summary": "s", "findings": [finding]})
    glossary = report.split("## Glossary")[1]
    assert report.index("## Glossary") > report.index("## Findings")
    assert report.rsplit("\n## ", 1)[-1].startswith("Glossary\n")
    assert glossary.strip().splitlines() == [
        "- **CVE**: Common Vulnerabilities and Exposures, a public ID for a known software flaw.",
    ]
    assert "**Cluster (C1, C2…)**" not in glossary
    assert "**UTC**" not in glossary
    assert "**CVE**" in glossary
    assert "**ASD**" not in glossary
    assert "**ML**" not in glossary
    assert "**dpkg**" not in glossary


def test_no_glossary_when_intro_explains_all_matching_terms(tmp_path: Path) -> None:
    """A cluster-only report needs no glossary once its intro explains both terms."""
    finding = _cluster(
        id="C1",
        type="rule",
        description="Repeated login failures",
        hosts=["host-1"],
        first_seen="2026-09-24T08:15:00.000Z",
        last_seen="2026-09-24T10:30:00.000Z",
        cves=[],
        package=None,
        narrative="Repeated password guessing.",
        recommendation="Review authentication settings.",
        evidence={},
        notes=[],
        flags=[],
    )
    report = _make_reporter(tmp_path)._build_report({
        "summary": "Repeated login failures",
        "findings": [finding],
    })
    assert reporter.CLUSTER_NOTE in report
    assert "**[C1] High**" in report
    assert "10:30 UTC" in report
    assert "## Glossary" not in report


def test_glossary_includes_cluster_and_utc_without_intro() -> None:
    """Direct rendering retains both explanations when the intro is absent."""
    text = "- **[C1] High** — Login failures (2026-09-24 10:30 UTC)"
    assert reporter.CLUSTER_NOTE not in text
    assert reporter._render_glossary(text) == [
        "",
        "## Glossary",
        "",
        (
            "- **Cluster (C1, C2…)**: Alerts that share the same rule, grouped into one "
            "finding. Numbers apply to this report only."
        ),
        "- **UTC**: Coordinated Universal Time, the time zone Wazuh uses for alert times.",
    ]


def test_glossary_data_retains_cluster_and_utc_meanings() -> None:
    """The shared glossary data retains both original meanings for the viewer."""
    meanings = {term: meaning for term, meaning, _ in reporter._GLOSSARY}
    assert meanings["Cluster (C1, C2…)"] == (
        "Alerts that share the same rule, grouped into one finding. "
        "Numbers apply to this report only."
    )
    assert meanings["UTC"] == (
        "Coordinated Universal Time, the time zone Wazuh uses for alert times."
    )


def test_glossary_includes_asd_terms_when_asd_section_present(tmp_path: Path) -> None:
    """ASD, ISM, Essential Eight and ML appear once the ASD section shows them."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report(
        {"summary": "s", "findings": [_cluster(id="C1", description="Firewall blocks")]},
        asd_data=_make_asd_data(),
        e8_scores=_make_e8_scores(),
        finding_pointers=[_pointer("C1", ism=[_GATEWAY], e8=[_PATCH])],
    )
    glossary = report.split("## Glossary")[1]
    for term in ("**ASD**", "**ISM**", "**Essential Eight**", "**ML**"):
        assert term in glossary


def test_no_glossary_when_nothing_to_explain(tmp_path: Path) -> None:
    """With no findings and no ASD section there is no glossary."""
    rep = _make_reporter(tmp_path)
    assert "## Glossary" not in rep._build_report({"summary": "s", "findings": []})


def test_past_incident_dates_shown_as_plain_dates(tmp_path: Path) -> None:
    """Similar past incident timestamps lose the time and microseconds."""
    rep = _make_reporter(tmp_path)
    similar = (
        "- 2026-09-29T22:11:23.259933 (Medium): New dpkg installed.: 5 alerts\n"
        "- 2026-09-30T19:07:48.465717: Other thing: 2 alerts"
    )
    report = rep._build_report({"summary": "s", "findings": [], "similar_incidents": similar})
    assert "- 2026-09-29 (Medium): New dpkg installed.: 5 alerts" in report
    assert "- 2026-09-30: Other thing: 2 alerts" in report
    assert "22:11:23" not in report


def test_report_evidence_uses_spelled_out_firewall_labels(tmp_path: Path) -> None:
    """The report spells out src, dst, dport and the other firewall field names."""
    rep = _make_reporter(tmp_path)
    finding = _cluster(
        id="C1",
        evidence={
            "firewall": {
                "actions": ["block"],
                "directions": ["in"],
                "interfaces": ["vtnet0"],
                "protocols": ["tcp"],
                "ipversions": ["ipv4"],
                "sources": ["1.2.3.4"],
                "destinations": ["5.6.7.8"],
                "dstports": ["443"],
            }
        },
    )
    report = rep._build_report({"summary": "s", "findings": [finding]})
    evidence_line = next(line for line in report.splitlines() if "Evidence:" in line)
    for label in ("direction in", "interface vtnet0", "protocol tcp", "IP versions ipv4",
                  "source 1.2.3.4", "destination 5.6.7.8", "destination port 443"):
        assert label in evidence_line
    for short in ("dir ", "iface ", "proto ", "src ", "dst ", "dport "):
        assert short not in evidence_line


def test_asd_section_without_pointers_keeps_old_layout() -> None:
    """Callers that pass no finding_pointers see the previous layout."""
    section = reporter._render_asd_section(_make_asd_data(), e8_scores={})
    assert "How to read this" not in section
    assert "### Findings and related controls" not in section
    assert "pointers for review, not gaps." in section


def test_build_report_passes_pointers_to_asd_section(tmp_path: Path) -> None:
    """_build_report threads finding_pointers and findings into the ASD section."""
    rep = _make_reporter(tmp_path)
    data = {"summary": "s", "findings": [_cluster(id="C1", description="Firewall blocks")]}
    report = rep._build_report(
        data,
        asd_data=_make_asd_data(),
        e8_scores={},
        finding_pointers=[_pointer("C1", ism=[_GATEWAY])],
    )
    assert "| C1 Firewall blocks | — | ISM-0634 (Gateway event logging) |" in report


def test_build_report_none_asd_data_renders_nothing(tmp_path: Path) -> None:
    """A None asd_data renders no ASD section."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report({"summary": "s", "findings": []}, asd_data=None)
    assert "## ASD Framework" not in report


# --- Operator E8 attestation (roadmap section 15, session 2) ---


def _att(status: str, level: int | None = None, reason: str = "") -> dict[str, Any]:
    """Build one attestation entry."""
    return {"status": status, "level": level, "reason": reason}


def _attested_section(attestation: dict[str, Any] | None, e8_scores: dict[str, Any] | None = None) -> str:
    """Render the pointer-layout ASD section with the given attestation."""
    return reporter._render_asd_section(
        _make_asd_data(),
        e8_scores=_make_e8_scores() if e8_scores is None else e8_scores,
        finding_pointers=[],
        findings=[],
        attestation=attestation,
    )


def _e8_row(section: str, strategy: str) -> str:
    """Return the E8 table row for a strategy."""
    rows = [line for line in section.splitlines() if line.startswith(f"| {strategy} |")]
    assert len(rows) == 1
    return rows[0]


def test_attested_row_shows_level_and_reason() -> None:
    """An Attested strategy shows its level and reason."""
    section = _attested_section({"Patch applications": _att("Attested", 2, "Patched monthly")})
    assert "| Patch applications | Attested at ML2 — Patched monthly |" in section


def test_attested_without_level_falls_back_to_plain() -> None:
    """Attested with no level shows plain Attested plus reason."""
    section = _attested_section({"Patch applications": _att("Attested", None, "Done")})
    assert "| Patch applications | Attested — Done |" in section
    assert "Attested at" not in section


def test_not_applicable_row_shows_reason() -> None:
    """A Not applicable strategy shows its reason."""
    section = _attested_section({"Patch applications": _att("Not applicable", None, "No apps")})
    assert "| Patch applications | Not applicable — No apps |" in section


def test_not_applicable_without_reason_has_no_dash() -> None:
    """An empty reason adds no separator."""
    section = _attested_section({"Patch applications": _att("Not applicable")})
    assert "| Patch applications | Not applicable |" in section


def test_strategy_without_entry_stays_not_assessed() -> None:
    """A strategy absent from the attestation keeps Not assessed."""
    section = _attested_section({"Patch applications": _att("Attested", 1)})
    assert "| Patch operating systems | Not assessed |" in section


def test_unmapped_row_ignores_attestation() -> None:
    """The Unmapped row keeps its label and Not assessed status."""
    asd = _make_asd_data()
    asd["essential_eight"].append({"strategy": reporter.UNMAPPED_STRATEGY, "controls": []})
    section = reporter._render_asd_section(
        asd,
        e8_scores=_make_e8_scores(),
        finding_pointers=[],
        findings=[],
        attestation={reporter.UNMAPPED_STRATEGY: _att("Attested", 3, "x")},
    )
    assert "| Unmapped (not an Essential Eight strategy) | Not assessed |" in section
    assert "Attested" not in section


def test_attestation_reason_is_sanitised() -> None:
    """A pipe and newline in the reason do not break the table row."""
    plain = _attested_section({"Patch applications": _att("Attested", 1, "ok")})
    nasty = _attested_section({"Patch applications": _att("Attested", 1, "a | b\nc")})
    row = _e8_row(nasty, "Patch applications")
    assert "\n" not in row
    assert "a \\| b c" in row
    cells = re.split(r"(?<!\\)\|", row.strip())
    assert len(cells) == len(re.split(r"(?<!\\)\|", _e8_row(plain, "Patch applications").strip()))


def test_attested_strategy_keeps_findings_and_controls() -> None:
    """Related findings and controls stay listed under an Attested strategy."""
    section = _attested_section({"Patch applications": _att("Attested", 2, "ok")})
    row = _e8_row(section, "Patch applications")
    assert "C1, C2" in row
    assert "ISM-1690 (ML1–ML3)" in row


def test_collapsed_line_skipped_when_declared() -> None:
    """A declared strategy keeps the table instead of the collapsed line."""
    empty_scores = {"Patch applications": {"status": "Not assessed", "related_findings": [], "related_controls": []}}
    declared = _attested_section({"Patch applications": _att("Attested", 1)}, e8_scores=empty_scores)
    assert "No Essential Eight strategy matched" not in declared
    assert "| Patch applications | Attested at ML1 |" in declared


def test_collapsed_line_used_when_only_not_assessed() -> None:
    """An attestation of only Not assessed entries still collapses."""
    empty_scores = {"Patch applications": {"status": "Not assessed", "related_findings": [], "related_controls": []}}
    section = _attested_section({"Patch applications": _att("Not assessed")}, e8_scores=empty_scores)
    assert "No Essential Eight strategy matched" in section


def test_how_to_read_note_default_equals_constant() -> None:
    """Without a declared attestation the note equals HOW_TO_READ_NOTE."""
    section = _attested_section(None)
    assert reporter.HOW_TO_READ_NOTE in section
    assert reporter.HOW_TO_READ_NOTE.endswith("Essential Eight strategies are always Not assessed.")


def test_how_to_read_note_changes_when_declared() -> None:
    """With a declared attestation the closing sentence changes."""
    section = _attested_section({"Patch applications": _att("Not applicable", None, "n/a")})
    assert (
        "Attested and Not applicable statuses come from your own attestation file, not from "
        "Wazuh or Ravensight, and are not checked. Strategies with no entry are Not assessed."
    ) in section
    assert "always Not assessed" not in section
    assert reporter.HOW_TO_READ_NOTE[:-len("Essential Eight strategies are always Not assessed.")] in section


@pytest.mark.parametrize(
    "empty",
    [None, {}, {"Patch applications": {"status": "Not assessed", "level": None, "reason": ""}}],
)
def test_empty_attestation_output_unchanged(empty: dict[str, Any] | None) -> None:
    """None, empty and all Not assessed attestations match the call without it."""
    base = reporter._render_asd_section(
        _make_asd_data(), e8_scores=_make_e8_scores(), finding_pointers=[], findings=[]
    )
    assert _attested_section(empty) == base
    legacy = reporter._render_asd_section(_make_asd_data(), e8_scores=_make_e8_scores())
    assert reporter._render_asd_section(_make_asd_data(), e8_scores=_make_e8_scores(), attestation=empty) == legacy


def test_build_report_forwards_attestation(tmp_path: Path) -> None:
    """The attestation reaches the ASD section through _build_report."""
    rep = _make_reporter(tmp_path)
    report = rep._build_report(
        {"summary": "s", "findings": []},
        asd_data=_make_asd_data(),
        e8_scores=_make_e8_scores(),
        attestation={"Patch applications": _att("Attested", 3, "Audited")},
    )
    assert "| Patch applications | Attested at ML3 — Audited |" in report


def test_generate_forwards_attestation(tmp_path: Path) -> None:
    """The attestation reaches the written report through generate."""
    rep = _make_reporter(tmp_path)
    path = rep.generate(
        {"summary": "s", "findings": []},
        asd_data=_make_asd_data(),
        e8_scores=_make_e8_scores(),
        attestation={"Patch applications": _att("Attested", 3, "Audited")},
    )
    assert "Attested at ML3 — Audited" in path.read_text()


def test_glossary_lists_sigma_only_when_report_uses_it(tmp_path: Path) -> None:
    """The sigma entry appears when the report text contains σ, and not otherwise."""
    rep = _make_reporter(tmp_path)
    plain = rep._build_report({"summary": "s", "findings": [_cluster(id="C1")]})
    assert "**σ (sigma)**" not in plain
    with_sigma = rep._build_report(
        {"summary": "s", "findings": [_cluster(id="C1")]},
        trends="### Anomalies\n\n- x (+2.4σ)",
    )
    assert "**σ (sigma)**" in with_sigma.split("## Glossary")[1]


_DATA = {"summary": "s", "findings": []}


def test_generate_default_writes_dated_folder(tmp_path: Path) -> None:
    """Default mode writes security_report_<time>.md inside a date folder."""
    path = _make_reporter(tmp_path).generate(_DATA)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", path.parent.name)
    assert path.parent.parent == tmp_path
    assert re.fullmatch(r"security_report_\d{2}-\d{2}-\d{2}\.md", path.name)
    assert path.read_text()


def test_generate_overwrite_uses_flat_name(tmp_path: Path) -> None:
    """Overwrite mode keeps the flat dated file name and makes no sub-folder."""
    path = Reporter({"output_dir": str(tmp_path), "overwrite": True}).generate(_DATA)
    assert path.parent == tmp_path
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}_security_report\.md", path.name)
    assert [p for p in tmp_path.iterdir() if p.is_dir()] == []


def test_generate_default_reruns_keep_both(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two same-day default runs at different seconds leave two files."""
    from datetime import datetime, timezone

    # Each generate() calls now() twice: once in _build_report, once for the file name.
    times = iter(
        [
            datetime(2026, 10, 15, 9, 0, sec, tzinfo=timezone.utc)
            for sec in (1, 1, 2, 2)
        ]
    )

    class _FakeDatetime:
        """Stand-in for the datetime class whose now() yields preset times."""

        @staticmethod
        def now(tz: Any = None) -> datetime:
            """Return the next preset time, ignoring the timezone argument."""
            return next(times)

    monkeypatch.setattr(reporter, "datetime", _FakeDatetime)
    rep = _make_reporter(tmp_path)
    first = rep.generate(_DATA)
    second = rep.generate(_DATA)
    assert first != second
    assert first.exists() and second.exists()
    assert len(list(tmp_path.rglob("security_report_*.md"))) == 2


def test_generate_overwrite_twice_leaves_one_file(tmp_path: Path) -> None:
    """Overwrite mode run twice leaves one report and no temp file."""
    rep = Reporter({"output_dir": str(tmp_path), "overwrite": True})
    rep.generate(_DATA)
    rep.generate(_DATA)
    assert len(list(tmp_path.glob("*_security_report.md"))) == 1
    assert list(tmp_path.rglob("*.tmp")) == []


def test_generate_default_leaves_no_tmp(tmp_path: Path) -> None:
    """A successful default run leaves no temp file behind."""
    _make_reporter(tmp_path).generate(_DATA)
    assert list(tmp_path.rglob("*.tmp")) == []


@pytest.mark.parametrize("bad", ["yes", 1])
def test_non_bool_overwrite_rejected(tmp_path: Path, bad: Any) -> None:
    """A non-bool overwrite value raises ValueError."""
    with pytest.raises(ValueError, match="overwrite must be true or false"):
        Reporter({"output_dir": str(tmp_path), "overwrite": bad})
