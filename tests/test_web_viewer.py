"""Static checks for web/index.html, the single-file report viewer.

LIMITS: these tests only read the HTML file as text. They cannot execute the
JavaScript, so they cannot prove that a path is read correctly, only that every
declared read exists in the schema 3 and 4 samples (or in a small inline payload for
shapes the sample lacks) and that every literal read is declared. A render bug,
a ReferenceError or a layout defect is not caught here. Prin's browser check and
roadmap section 23 Session 3 cover that.

Further limits:
- The model's output (for example the display text built from a map-valued field)
  cannot be checked without running JavaScript. Only the READS paths are resolved,
  against the sample and EXTRA_PAYLOAD, which follows the real shapes in
  ravensight/evidence.py.
- An rd( literal is matched to READS by its trailing segments (leaf names), so a
  literal can be covered by a different READS entry that ends the same way.
- Keys that come from data are read through the array form of rd( (for example
  rd(shape, [key])); those reads are not individual literals. The RD_ARGS rule
  rejects an rd( call whose path is a bare identifier, apart from the names in
  RD_BARE_PATH_ALLOWED (currently none).
- The `.href =` and `.className =` check finds the enclosing function by the nearest
  preceding top-level `function name(` line, so it assumes helpers sit at column 0.
- The section, navigation and fixed-wording checks only look for text and ids in the
  file. They do not show that a section draws the right content from a real report.
"""

import colorsys
import json
import re
from pathlib import Path
from typing import Any

import pytest

from ravensight.reporter import _GLOSSARY

ROOT = Path(__file__).resolve().parent.parent
VIEWER = ROOT / "web" / "index.html"
FIXTURE = ROOT / "tests" / "fixtures" / "report-schema3-sample.json"
FIXTURE4 = ROOT / "tests" / "fixtures" / "report-schema4-sample.json"
DATASET = ROOT / "data" / "defaults" / "essentials_enterprise_it.json"

MIN_READS = 40
ALERT_CAP_READS = ["run.alert_cap_hit", "run.alerts_from", "run.alerts_to"]

# Paths the viewer reads that the sample fixture does not hold. Each one must be absent
# from the fixture and present in EXTRA_PAYLOAD below, so none goes unchecked.
OPTIONAL_PATHS: dict[str, str] = {
    "findings[].text": "legacy findings only; the sample has a rule finding",
    "findings[].evidence.*.more.*": "overflow counts; the sample syscheck has no 'more'",
    "findings[].evidence.*.*.*": (
        "map-valued fields (vulnerability, firewall) are absent from the sample"
    ),
    "findings[].evidence.per_host.*.*.*.*": "per-host evidence is absent from the sample",
    "findings[].evidence.per_host.*": "per-host evidence is absent from the sample",
    "findings[].evidence.per_host.*.*": "per-host evidence is absent from the sample",
    "findings[].evidence.per_host.*.*.*": "per-host evidence is absent from the sample",
    "findings[].evidence.per_host.*.*.more.*": "per-host evidence is absent from the sample",
    "essentials.finding_actions[].actions[].reasons[].ism_id": "sample reason is a MITRE one",
    "essentials.finding_actions[].actions[].reasons[].field": "sample reason is a MITRE one",
    "essentials.finding_actions[].actions[].reasons[].shared": "sample reason is a MITRE one",
}

# Shapes the sample lacks: a legacy finding, evidence shapes, per-host evidence, the
# overflow counts, and the ISM and keyword reasons. The evidence shapes follow the real
# projections in ravensight/evidence.py: vulnerability.statuses is a map of status to
# count; firewall has sources_total, sources_by_version (map of version to count) and
# direction_scopes (map of direction to a list of [source scope, destination scope]).
EXTRA_PAYLOAD: dict[str, Any] = {
    "findings": [
        {"type": "legacy", "text": "Plain text finding."},
        {
            "type": "rule",
            "evidence": {
                "firewall": {
                    "actions": ["block"],
                    "protocols": ["tcp"],
                    "sources": ["192.0.2.1", "192.0.2.2"],
                    "sources_total": 3,
                    "sources_by_version": {"ipv4": 2, "ipv6": 1},
                    "src_scopes": ["external"],
                    "dst_scopes": ["internal"],
                    "direction_scopes": {"in": [["external", "internal"]]},
                    "more": {"sources": 1},
                },
                "dpkg": {"packages": ["example 1.0: installed"]},
                "netstat": {"added": ["tcp 0.0.0.0:22 (sshd)"], "removed": []},
                "docker": {"containers": ["web"], "actions": ["start"]},
                "vulnerability": {"statuses": {"Active": 2}, "severities": ["High"]},
                "generic": {"srcips": ["192.0.2.1"]},
                "syscheck": {"content": "changed", "events": ["modified"], "paths": ["/x"]},
                "per_host": {
                    "host-b": {
                        "syscheck": {"events": ["modified"], "paths": ["/y"], "more": {"paths": 2}},
                        "vulnerability": {"statuses": {"Active": 1}},
                    }
                },
            },
        },
    ],
    "essentials": {
        "finding_actions": [
            {
                "actions": [
                    {"reasons": [{"route": "ism", "ism_id": "ISM-0000", "field": "e8_ism"}]},
                    {"reasons": [{"route": "keyword", "shared": ["patch"]}]},
                ]
            }
        ]
    },
}

BANNED_SINKS: list[tuple[str, str]] = [
    ("innerHTML", r"innerHTML"),
    ("outerHTML", r"outerHTML"),
    ("insertAdjacentHTML", r"insertAdjacentHTML"),
    ("document.write", r"document\s*\.\s*write"),
    ("eval(", r"\beval\s*\("),
    ("new Function", r"new\s+Function\b"),
    ("DOMParser", r"DOMParser"),
    ("createContextualFragment", r"createContextualFragment"),
    ("setAttribute on...", r"setAttribute\s*\(\s*[\"']\s*on"),
    ("srcdoc", r"srcdoc"),
    ("javascript: URL", r"javascript\s*:"),
    ("handler assignment", r"\.on[a-z]+\s*=(?!=)"),
]

BANNED_NETWORK: list[tuple[str, str]] = [
    ("fetch(", r"\bfetch\s*\("),
    ("XMLHttpRequest", r"XMLHttpRequest"),
    ("WebSocket", r"WebSocket"),
    ("sendBeacon", r"sendBeacon"),
    ("import(", r"\bimport\s*\("),
    ("importScripts", r"importScripts"),
    ("EventSource", r"EventSource"),
]

BANNED_TERMS = [
    "kamaji",
    "yubaba",
    "opnsense",
    "192.168",
    "ornith",
    "logo",
    "coat of arms",
    "coat-of-arms",
    "acsc",
]

BANNED_WORDS = re.compile(
    r"\b(pass|passed|fail|failed|compliant|compliance|score|grade|graded|percentage|rated)\b",
    re.IGNORECASE,
)

# The https address may appear only on this exact line (the constant's definition).
URL_DEFINITION_LINE = 'const SAFE_LINK_PREFIX = "https://";'

# Assignments that must stay inside named helpers: pattern -> allowed function names.
GUARDED_ASSIGNMENTS: dict[str, tuple[str, ...]] = {
    r"\.href\s*=(?!=)": ("safeLink",),
    r"\.className\s*=(?!=)": ("el", "showMessage"),
    r"createElementNS\s*\(": ("svgEl",),
}

# A bare identifier may be the path argument of rd( only for these internal uses.
RD_BARE_PATH_ALLOWED: frozenset[str] = frozenset()

RD_CALL = re.compile(r"(?<!function )(?<![\w$.])rd\(")
RD_ARGS = re.compile(
    r"(?<!function )(?<![\w$.])rd\(\s*[A-Za-z_$][\w$]*\s*,\s*"
    r"(\"(?:[^\"\\]|\\.)*\"|\[|[A-Za-z_$][\w$]*)"
)


def _text() -> str:
    """Return the viewer source as UTF-8 text."""
    return VIEWER.read_text(encoding="utf-8")


def _html_only(text: str) -> str:
    """Return the page with the contents of its script block removed."""
    return re.sub(r"<script>.*?</script>", "<script></script>", text, flags=re.DOTALL)


def _extract_array(name: str, text: str) -> list[Any]:
    """Read a top-level `const NAME = [...]` JSON array from the script by regex."""
    match = re.search(rf"const {name} = (\[.*?\n\]);", text, flags=re.DOTALL)
    assert match, f"{name} array not found in web/index.html"
    return json.loads(match.group(1))


def _resolve(node: Any, tokens: list[str]) -> bool:
    """Return True when the path tokens exist in node ([] is any list item, * any key)."""
    if not tokens:
        return True
    head, rest = tokens[0], tokens[1:]
    is_list = head.endswith("[]")
    key = head[:-2] if is_list else head
    if key == "*":
        children = list(node.values()) if isinstance(node, dict) else []
    elif isinstance(node, dict) and key in node:
        children = [node[key]]
    else:
        children = []
    if is_list:
        children = [item for child in children if isinstance(child, list) for item in child]
    return any(_resolve(child, rest) for child in children)


def _exists(node: Any, path: str) -> bool:
    """Return True when a dotted READS path exists in node."""
    return _resolve(node, path.split("."))


def _covers(literal: str, entry: str) -> bool:
    """Return True when an rd() literal names the trailing segments of a READS entry."""
    wanted, full = literal.split("."), entry.split(".")
    return len(wanted) <= len(full) and full[-len(wanted):] == wanted


def _rd_calls(text: str) -> tuple[int, list[str]]:
    """Return (number of rd( calls, the string literals passed to them)."""
    total = len(RD_CALL.findall(text))
    literals = []
    for match in RD_ARGS.finditer(text):
        if match.group(1).startswith('"'):
            literals.append(json.loads(match.group(1)))
    return total, literals


def _bare_path_args(text: str) -> list[str]:
    """Return the bare identifiers used as the path argument of rd( calls."""
    found = []
    for match in RD_ARGS.finditer(text):
        arg = match.group(1)
        if not arg.startswith(('"', "[")):
            found.append(arg)
    return found


def _assignment_sites(text: str, pattern: str) -> list[tuple[int, str]]:
    """Return (line number, enclosing top-level function) for each match of pattern."""
    sites = []
    current = ""
    for number, line in enumerate(text.splitlines(), start=1):
        header = re.match(r"function\s+([\w$]+)\s*\(", line)
        if header:
            current = header.group(1)
        if re.search(pattern, line):
            sites.append((number, current))
    return sites


def _hits(text: str, patterns: list[tuple[str, str]]) -> list[str]:
    """Return the names of the banned patterns found in text."""
    return [name for name, pattern in patterns if re.search(pattern, text)]


def _load_json(path: Path) -> Any:
    """Load a JSON file."""
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# (a) READS against the sample, and the rd() convention
# ---------------------------------------------------------------------------


def test_reads_is_present_and_not_tiny() -> None:
    """READS must be a real list: not empty, not tiny, no duplicates, all strings."""
    reads = _extract_array("READS", _text())
    assert len(reads) >= MIN_READS
    assert len(reads) == len(set(reads))
    assert all(isinstance(entry, str) and entry for entry in reads)


def test_resolver_self_test() -> None:
    """The resolver finds real paths and rejects invented ones, so the check is not trivial."""
    sample = {"a": [{"b": {"c": 1}}], "m": {"x": {"y": 2}}, "empty": []}
    assert _exists(sample, "a[].b.c")
    assert _exists(sample, "m.*.y")
    assert not _exists(sample, "a[].b.nope")
    assert not _exists(sample, "empty[].b")
    assert not _exists(sample, "m.*.nope")
    assert not _exists(sample, "a.b")


def test_every_read_exists_in_the_sample_or_extra_payload() -> None:
    """Every READS entry resolves in the sample fixture, or is listed and found in the extras."""
    reads = _extract_array("READS", _text())
    fixture = _load_json(FIXTURE)
    fixture4 = _load_json(FIXTURE4)
    missing = []
    for entry in reads:
        if _exists(fixture, entry):
            continue
        if (entry == "trends" or entry.startswith("trends.")) and _exists(fixture4, entry):
            continue
        if entry in ALERT_CAP_READS and _exists(fixture4, entry):
            continue
        if entry in OPTIONAL_PATHS and _exists(EXTRA_PAYLOAD, entry):
            continue
        missing.append(entry)
    assert missing == []


def test_optional_paths_are_honest() -> None:
    """Each OPTIONAL_PATHS entry is in READS, absent from the sample and in the extras."""
    reads = _extract_array("READS", _text())
    fixture = _load_json(FIXTURE)
    for path in OPTIONAL_PATHS:
        assert path in reads, f"{path} is not in READS"
        assert not _exists(fixture, path), f"{path} is in the sample, so it is not optional"
        assert _exists(EXTRA_PAYLOAD, path), f"{path} is not in EXTRA_PAYLOAD"


def test_rd_calls_use_a_simple_first_argument() -> None:
    """Every rd( call has a plain identifier first and a double-quoted, array or name path."""
    total, literals = _rd_calls(_text())
    matched = len(RD_ARGS.findall(_text()))
    assert total > 20
    assert literals
    assert matched == total, "an rd( call has an unusual first or second argument"


def test_every_rd_literal_is_declared_in_reads() -> None:
    """Every string literal passed to rd( names the end of a READS entry."""
    text = _text()
    reads = _extract_array("READS", text)
    _, literals = _rd_calls(text)
    undeclared = sorted({lit for lit in literals if not any(_covers(lit, e) for e in reads)})
    assert undeclared == []


def test_every_reads_entry_is_used_by_an_rd_literal() -> None:
    """Every READS entry is covered by at least one literal rd( call."""
    text = _text()
    reads = _extract_array("READS", text)
    _, literals = _rd_calls(text)
    unused = [entry for entry in reads if not any(_covers(lit, entry) for lit in literals)]
    assert unused == []


def test_rd_path_is_never_a_bare_identifier() -> None:
    """A bare-identifier path in rd( is allowed only for the named internal uses."""
    used = set(_bare_path_args(_text()))
    assert used <= RD_BARE_PATH_ALLOWED, f"rd( called with a bare path: {sorted(used)}"


def test_bare_path_self_test() -> None:
    """The bare-path scan catches a planted identifier path and ignores literals and arrays."""
    assert _bare_path_args("const a = rd(obj, path, 1);") == ["path"]
    assert _bare_path_args('rd(obj, "a.b"); rd(obj, [key]);') == []


def test_covers_self_test() -> None:
    """Literal matching follows whole trailing segments only."""
    assert _covers("status", "e8_status.*.status")
    assert _covers("more.*", "findings[].evidence.*.more.*")
    assert _covers("run.hours", "run.hours")
    assert not _covers("tatus", "e8_status.*.status")
    assert not _covers("hours", "run.hours.extra")
    assert not _covers("a.b.c", "b.c")


# ---------------------------------------------------------------------------
# (b) The fixed ASD domain names
# ---------------------------------------------------------------------------


def test_asd_domains_match_the_dataset_in_order() -> None:
    """The ASD_DOMAINS constant equals the dataset's domains[].name list, in order."""
    domains = _extract_array("ASD_DOMAINS", _text())
    expected = [entry["name"] for entry in _load_json(DATASET)["domains"]]
    assert len(expected) == 8
    assert [entry["name"] for entry in domains] == expected
    assert [entry["kind"] for entry in domains] == ["capability"] * 2 + ["technical"] * 6


def test_sample_domain_names_are_asd_domains() -> None:
    """Every domain name in the sample is an ASD_DOMAINS name, so the map shows a dot."""
    known = {entry["name"] for entry in _extract_array("ASD_DOMAINS", _text())}
    ess = _load_json(FIXTURE)["essentials"]
    names = [
        domain["name"]
        for finding in ess["finding_actions"]
        for action in finding["actions"]
        for domain in action["domains"]
    ]
    for entry in ess["attestation"].values():
        names.extend(entry["domains"])
    assert names, "the sample holds no domain names"
    assert set(names) <= known


# ---------------------------------------------------------------------------
# (c) No network, no external references
# ---------------------------------------------------------------------------


def test_no_external_references_in_markup_or_css() -> None:
    """No script src, link, img, import, font face, url(), iframe or form action."""
    text = _text()
    html = _html_only(text)
    assert not re.search(r"<script[^>]*\bsrc\s*=", text, re.IGNORECASE)
    assert not re.search(r"<link\b", text, re.IGNORECASE)
    assert not re.search(r"<iframe\b", text, re.IGNORECASE)
    assert not re.search(r"<form\b", text, re.IGNORECASE)
    assert not re.search(r"\baction\s*=", html, re.IGNORECASE)
    assert not re.search(r"@import", text, re.IGNORECASE)
    assert not re.search(r"@font-face", text, re.IGNORECASE)
    assert not re.search(r"(?<![A-Za-z])url\s*\(", text, re.IGNORECASE)


def test_href_and_src_values_are_fragments_or_data() -> None:
    """Only href="#..." and data: values appear in markup attributes."""
    html = _html_only(_text())
    for value in re.findall(r"\bhref\s*=\s*[\"']([^\"']*)[\"']", html, re.IGNORECASE):
        assert value.startswith("#"), f"href {value!r} is not an in-page fragment"
    for value in re.findall(r"\bsrc\s*=\s*[\"']([^\"']*)[\"']", html, re.IGNORECASE):
        assert value.startswith("data:"), f"src {value!r} is not a data: value"
    assert not re.search(r"\b(src|href|action)\s*=\s*[\"']\s*//", html, re.IGNORECASE)


def test_no_http_url_outside_whitelisted_constants() -> None:
    """No http:// address at all, and https:// only on the exact constant definition line."""
    text = _text()
    assert "http://" not in text.lower()
    assert text.count(URL_DEFINITION_LINE) == 1
    for number, line in enumerate(text.splitlines(), start=1):
        if "https://" in line.lower():
            assert line.strip() == URL_DEFINITION_LINE, (
                f"line {number} holds an https address outside the constant definition"
            )


def test_guarded_assignments_stay_in_their_helpers() -> None:
    """`.href =` only in safeLink, and `.className =` only in el and showMessage."""
    text = _text()
    for pattern, allowed in GUARDED_ASSIGNMENTS.items():
        sites = _assignment_sites(text, pattern)
        assert sites, f"no assignment found for {pattern}, so the check is not testing anything"
        outside = [(line, func) for line, func in sites if func not in allowed]
        assert outside == [], f"{pattern} used outside {allowed}: {outside}"


def test_guarded_assignment_self_test() -> None:
    """The assignment scan catches a planted violation and attributes sites to functions."""
    planted = (
        "function safeLink(h) {\n  a.href = h;\n}\n"
        "function render(x) {\n  a.href = x;\n  n.className = 'c';\n}\n"
    )
    assert _assignment_sites(planted, r"\.href\s*=(?!=)") == [(2, "safeLink"), (5, "render")]
    assert _assignment_sites(planted, r"\.className\s*=(?!=)") == [(6, "render")]
    assert _assignment_sites("if (a.href == b) {}", r"\.href\s*=(?!=)") == []


def test_no_network_apis() -> None:
    """None of the network APIs appears anywhere, comments included."""
    assert _hits(_text(), BANNED_NETWORK) == []


def test_network_scan_self_test() -> None:
    """The network scan reports known bad strings, so an empty result means something."""
    assert _hits("x = fetch (u)", BANNED_NETWORK) == ["fetch("]
    assert _hits("new XMLHttpRequest()", BANNED_NETWORK) == ["XMLHttpRequest"]
    assert _hits("const s = new EventSource(u)", BANNED_NETWORK) == ["EventSource"]
    assert _hits("prefetching text", BANNED_NETWORK) == []


# ---------------------------------------------------------------------------
# (d) No HTML sinks
# ---------------------------------------------------------------------------


def test_no_html_sinks() -> None:
    """None of the banned DOM sinks appears anywhere, comments included."""
    assert _hits(_text(), BANNED_SINKS) == []


def test_no_inline_event_attributes() -> None:
    """No inline on...= attribute in the markup."""
    html = _html_only(_text())
    assert not re.search(r"<[^>]*\son[a-z]+\s*=", html, re.IGNORECASE)


def test_sink_scan_self_test() -> None:
    """The sink scan reports known bad strings, so an empty result means something."""
    assert _hits("el.innerHTML = x", BANNED_SINKS) == ["innerHTML"]
    assert "handler assignment" in _hits("btn.onclick = go", BANNED_SINKS)
    assert "eval(" in _hits("eval (code)", BANNED_SINKS)
    assert "new Function" in _hits("new Function('x')", BANNED_SINKS)
    assert "setAttribute on..." in _hits("a.setAttribute('onclick', x)", BANNED_SINKS)
    assert _hits("retrieval and addEventListener", BANNED_SINKS) == []
    assert re.search(r"<[^>]*\son[a-z]+\s*=", '<a onclick="x">', re.IGNORECASE)


# ---------------------------------------------------------------------------
# (e) Banned names and words
# ---------------------------------------------------------------------------


def test_no_banned_terms() -> None:
    """None of the banned names, hosts or logo terms appears, in any case."""
    lowered = _text().lower()
    found = [term for term in BANNED_TERMS if term in lowered]
    assert found == []


def test_no_images() -> None:
    """The page has no img tag and no url( reference."""
    text = _text()
    assert not re.search(r"<img\b", text, re.IGNORECASE)
    assert "url(" not in text.lower()


def test_no_banned_whole_words() -> None:
    """Rating words (pass, fail, compliance, score, grade, percentage, rated) never appear."""
    assert BANNED_WORDS.findall(_text()) == []


def test_banned_word_scan_self_test() -> None:
    """The whole-word scan catches known bad words and leaves allowed ones alone."""
    assert BANNED_WORDS.findall("A Pass, a FAILED run, compliance and score") == [
        "Pass",
        "FAILED",
        "compliance",
        "score",
    ]
    assert BANNED_WORDS.findall("rating, ratings, declared ratings, score_base, bypass") == []
    assert BANNED_WORDS.findall("A grade, graded, Percentage and rated") == [
        "grade",
        "graded",
        "Percentage",
        "rated",
    ]
    assert BANNED_WORDS.findall("clampPercent, MIN_BAR_PERCENT, generated_at, upgrades") == []
    lowered = "the Kamaji host and ACSC".lower()
    assert [term for term in BANNED_TERMS if term in lowered] == ["kamaji", "acsc"]


# ---------------------------------------------------------------------------
# (f) Required pieces
# ---------------------------------------------------------------------------


def test_required_pieces_are_present() -> None:
    """The file declares the schema constant, the version message, a try/catch and the CSP."""
    text = _text()
    assert "SUPPORTED_SCHEMA" in text
    assert "schema version" in text
    assert re.search(r"\btry\s*\{", text)
    assert re.search(r"\bcatch\s*\(", text)
    assert text.lstrip().lower().startswith("<!doctype html>")
    assert '<html lang="en">' in text
    assert '<meta charset="utf-8">' in text
    assert 'name="viewport"' in text


def test_csp_meta_tag_is_exact() -> None:
    """The Content-Security-Policy meta tag carries the agreed policy."""
    policy = (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "img-src data:; base-uri 'none'; form-action 'none'"
    )
    assert f'<meta http-equiv="Content-Security-Policy" content="{policy}">' in _text()


@pytest.mark.parametrize("name", ["READS", "ASD_DOMAINS", "TERMS"])
def test_constant_arrays_are_valid_json(name: str) -> None:
    """READS, ASD_DOMAINS and TERMS parse as JSON, so the tests can read them."""
    assert isinstance(_extract_array(name, _text()), list)


# ---------------------------------------------------------------------------
# (g) Sections, navigation, fixed wording and the README
# ---------------------------------------------------------------------------

SECTION_IDS = ["howto", "overview", "timeline", "findings", "trends", "asd", "essentials", "e8", "terms"]
NAV_TARGETS = ["overview", "findings", "trends", "asd", "terms"]

# Wording the page must carry as written (statements, empty states and labels).
REQUIRED_PHRASES = [
    "How to read this report",
    "Ravensight groups alerts that share a Wazuh rule into findings, labelled C1, C2 and so on.",
    "Start with the run summary, then read each finding: what the model found, the evidence behind it and what it recommends.",
    "Trends come next, then pointers to ASD frameworks for reference, then a list of terms.",
    "Terms used on this page",
    "Show the terms",
    "Not assessed",
    "Operator: ",
    "What we found",
    "What the log showed, in plain words",
    "The evidence",
    "The data behind the finding",
    "How to deal with it",
    "What to do next",
    "No commentary",
    "Check",
    "implementation order",
    "Read-only view of the JSON report.",
    "This report has no ASD Essentials data. Report-only runs never include it, and a full run leaves it out when the [essentials] dataset is not set or could not be loaded.",
    "This report has no ASD Essentials data. It came from a report-only run, which never includes it.",
    "This report has no ASD Essentials data. This run left it out because the [essentials] dataset was not set or could not be loaded.",
    "ASD Essentials for enterprise IT",
    "Attribution and licence",
    "Declared ratings",
    "No ratings declared.",
    "Table view",
    "No trend data",
    "Select a row's button to show or hide its line.",
    "No findings selected.",
    "Text version",
    "The chart could not be drawn.",
    "time not available",
    "All phases",
    "No recommendation was generated.",
    "The model wrote no commentary for this cluster.",
    "Ravensight reads alerts, not system settings, so it never rates or assesses.",
    "Kept alongside the Essentials while ASD transitions",
    "No finding has a pointer in these domains.",
]


def test_section_ids_exist_once_each() -> None:
    """Each section is present once, with a body except for the ASD wrapper."""
    html = _html_only(_text())
    for name in SECTION_IDS:
        assert len(re.findall(rf'<section id="{name}"', html)) == 1, name
        if name != "asd":
            assert html.count(f'id="{name}-body"') == 1, name


def test_section_markup_and_reset_ids_follow_the_reading_order() -> None:
    """The markup and reset list put the intro first, trends before pointers and terms last."""
    text = _text()
    assert re.findall(r'<section\b[^>]*\bid="([^"]+)"', _html_only(text)) == SECTION_IDS
    ids = re.search(r"const SECTION_IDS = (\[[^\]]*\]);", text)
    assert ids is not None
    assert json.loads(ids.group(1)) == SECTION_IDS


def test_nav_anchors_line_up_with_element_ids() -> None:
    """Every nav href="#x" points at an element with id x, and all five links are there."""
    html = _html_only(_text())
    nav = re.search(r"<nav\b.*?</nav>", html, flags=re.DOTALL)
    assert nav, "no nav element"
    targets = re.findall(r'href="#([^"]+)"', nav.group(0))
    assert targets == NAV_TARGETS
    for target in targets:
        assert html.count(f'id="{target}"') == 1, f"nav target {target} has no single element"


def test_nav_order_matches_the_linked_sections_in_page_order() -> None:
    """Navigation follows linked sections and omits the intro, timeline and ASD blocks."""
    html = _html_only(_text())
    nav = re.search(r"<nav\b.*?</nav>", html, flags=re.DOTALL)
    assert nav is not None
    targets = re.findall(r'href="#([^"]+)"', nav.group(0))
    sections = re.findall(r'<section\b[^>]*\bid="([^"]+)"', html)
    assert targets == [
        name for name in sections if name not in ("howto", "timeline", "essentials", "e8")
    ]
    assert re.findall(r'<a\b[^>]*>([^<]+)</a>', nav.group(0)) == [
        "Overview", "Findings", "Trends", "ASD", "Terms"
    ]


def test_asd_wrapper_contains_both_blocks_in_order() -> None:
    """The ASD wrapper contains Essentials before the separate Essential Eight block."""
    html = _html_only(_text())
    wrapper_start = html.index('<section id="asd"')
    terms_start = html.index('<section id="terms"')
    wrapper = html[wrapper_start:terms_start]
    tags = re.findall(r"</?section\b[^>]*>", wrapper)
    assert len(tags) == 6
    assert 'id="asd"' in tags[0]
    assert 'id="essentials"' in tags[1]
    assert tags[2] == "</section>"
    assert 'id="e8"' in tags[3]
    assert tags[4:] == ["</section>", "</section>"]
    assert '<h2 id="asd-h">ASD frameworks</h2>' in wrapper
    assert 'id="asd-body"' not in html


def test_asd_grid_uses_wide_columns_and_stacks_for_print() -> None:
    """ASD blocks use two thirds and one third above 900px and stack for print."""
    css = _text().split("<style>", 1)[1].split("</style>", 1)[0]
    wide = re.search(r"@media \(min-width: 900px\) \{(.*?)\n\}", css, re.DOTALL)
    assert wide is not None
    selector = r"\.panel\.panel-asd > \.asd-grid \{([^{}]*)\}"
    wide_grid = re.search(selector, wide.group(1))
    assert wide_grid is not None
    assert "grid-template-columns: minmax(0, 2fr) minmax(0, 1fr);" in wide_grid.group(1)
    base_grid = re.search(selector, css[:wide.start()])
    assert base_grid is not None
    assert "display: grid;" in base_grid.group(1)
    assert "grid-template-columns: minmax(0, 1fr);" in base_grid.group(1)
    assert "align-items: start;" in base_grid.group(1)
    print_start = css.index("@media print")
    assert print_start > wide.end()
    print_grid = re.search(selector, css[print_start:])
    assert print_grid is not None
    assert "grid-template-columns: minmax(0, 1fr);" in print_grid.group(1)


def test_asd_navigation_has_one_combined_link() -> None:
    """The nav links once to ASD and never directly to either inner block."""
    nav = re.search(r"<nav\b.*?</nav>", _html_only(_text()), re.DOTALL)
    assert nav is not None
    assert nav.group(0).count('href="#asd"') == 1
    assert 'href="#essentials"' not in nav.group(0)
    assert 'href="#e8"' not in nav.group(0)


def test_e8_keeps_its_own_render_function_and_block_class() -> None:
    """Essential Eight retains its own render function and removable block class."""
    text = _text()
    assert "function renderE8(" in text
    assert re.search(r'<section id="e8"[^>]*class="asd-block asd-block-e8"', text)


def test_lone_asd_block_spans_the_grid() -> None:
    """A remaining ASD block fills both columns when its sibling is removed."""
    assert re.search(
        r"\.asd-grid > \.asd-block:only-child\s*\{\s*grid-column: 1 / -1;\s*\}",
        _text(),
    )


def _function_body(name: str, text: str) -> str:
    """Return a top-level viewer function, excluding its closing brace."""
    start = text.index(f"function {name}(")
    return text[start : text.index("\n}\n", start)]


def _assert_details_open_only_for_print(text: str) -> None:
    """Details start closed and only the print handlers change their open property."""
    assert not re.search(r"<details\b[^>]*\sopen\b", _html_only(text), re.IGNORECASE)
    assert not re.search(r"setAttribute\s*\(\s*[\"']open[\"']", text)
    sites = _assignment_sites(text, r"\.open\s*=(?!=)")
    assert [name for _, name in sites] == ["beforePrint", "afterPrint"]
    assert "details.open = true;" in _function_body("beforePrint", text)
    assert "details.open = false;" in _function_body("afterPrint", text)


def test_render_report_follows_the_reading_order() -> None:
    """The header precedes the intro, and section render calls follow page order."""
    body = _function_body("renderReport", _text())
    assert re.findall(r"\b(render\w+)\(", body)[1:] == [
        "renderHeader", "renderHowTo", "renderOverview", "renderTimeline",
        "renderFindings", "renderTrends", "renderEssentials", "renderE8", "renderTerms"
    ]
    assert body.index("indexEssentials(") < body.index("renderHeader(")
    assert body.index("renderTerms(") < body.index('showSection("nav")')


def test_terms_have_exactly_the_twelve_names_in_order() -> None:
    """The fixed terms cover the agreed twelve concepts in reading order."""
    terms = _extract_array("TERMS", _text())
    assert all(isinstance(pair, list) and len(pair) == 2 for pair in terms)
    assert all(isinstance(value, str) and value for pair in terms for value in pair)
    assert [term for term, _ in terms] == [
        "Cluster (C1, C2…)", "UTC", "ASD", "ISM", "Essential Eight", "ASD Essentials",
        "Principle and action", "Priority phase", "CVE", "MITRE ATT&CK", "Anomaly", "Check"
    ]


def test_shared_terms_match_the_reporter_glossary_by_name() -> None:
    """Each of the ten shared meanings matches the markdown Glossary word for word."""
    terms = dict(_extract_array("TERMS", _text()))
    glossary = {term: meaning for term, meaning, _ in _GLOSSARY}
    shared = set(terms) - {"Anomaly", "Check"}
    assert len(shared) == 10
    for term in shared:
        assert terms[term] == glossary[term], term


def test_viewer_specific_terms_keep_the_agreed_meanings() -> None:
    """Anomaly and Check explain their origins and limits in the agreed wording."""
    terms = dict(_extract_array("TERMS", _text()))
    assert terms["Anomaly"] == (
        "A finding in the Trends table whose latest daily count is unusually high compared with its earlier days. "
        "It comes from Ravensight's trend calculation, not from a judgement about your systems."
    )
    assert terms["Check"] == (
        "A note on a finding saying its narrative or recommendation mentions details, such as IDs, file paths, "
        "ports, addresses or counts, that are not in that cluster's alert evidence, so read it with care."
    )


def test_pointer_map_and_table_view_start_inside_closed_details() -> None:
    """The map and its Table view share a section opened only for printing."""
    text = _text()
    body = _function_body("buildPointerMap", text)
    assert 'const details = el("details", "", "pointer-map-details");' in body
    assert 'details.appendChild(el("summary", "Show the pointer map"));' in body
    assert (
        'add(details, [add(el("div", "", "map-scroll"), [table]), '
        'buildTableView(entries, hitsBy)]);'
    ) in body
    assert "box.appendChild(details);" in body
    empty_at = body.index('"This report has no cluster findings to map."')
    assert empty_at < body.index("return box;") < body.index("const details =")
    _assert_details_open_only_for_print(text)


def test_pointer_map_without_pointers_returns_before_building_details() -> None:
    """A map with no pointers keeps its note and omits the toggle and grid."""
    body = _function_body("buildPointerMap", _text())
    summary_at = body.index('box.appendChild(el("p", anyDot ? summary.join(" · ")')
    guard = re.search(r"if \(!anyDot\)\s*\{\s*return box;\s*\}", body)
    assert guard is not None
    assert summary_at < guard.start() < guard.end() < body.index('el("details"')


def test_pointer_map_summary_names_only_domains_with_hits_in_fixed_order() -> None:
    """The visible text summary lists pointed-at domains and one empty fallback."""
    body = _function_body("buildPointerMap", _text())
    assert "entries.map(function (entry) { return domainHits(entry.f); })" in body
    assert "ASD_DOMAINS.filter(function (d) { return hitsBy[i].has(d.name); })" in body
    assert '.map(function (d) { return d.name; })' in body
    assert 'if (domains.length > 0) {' in body
    assert 'summary.push(idLabel(entry.f) + PAIR_ARROW + domains.join(", "));' in body
    assert (
        'box.appendChild(el("p", anyDot ? summary.join(" · ") : '
        '"No finding has a pointer in these domains.", "note"));'
    ) in body
    assert body.count("No finding has a pointer in these domains.") == 1
    assert body.index('summary.join(" · ")') < body.index('el("details"')


def test_pointer_map_heading_and_explanation_stay_above_details() -> None:
    """The heading and the pointer interpretation remain visible when closed."""
    body = _function_body("buildPointerMap", _text())
    details_at = body.index('el("details"')
    assert body.index('el("h3", "Pointer map")') < details_at
    assert body.index("An empty cell is not a gap, and a dot is not a rating.") < details_at
    assert body.index("add(box, [") < details_at


def test_smooth_scrolling_only_applies_without_reduced_motion() -> None:
    """Only the no-preference media query enables smooth scrolling on html."""
    text = _text()
    css = text[text.index("<style>") + len("<style>") : text.index("</style>")]
    motion = re.search(
        r"@media\s*\(prefers-reduced-motion:\s*no-preference\)\s*\{"
        r"\s*html\s*\{\s*scroll-behavior:\s*smooth;\s*\}\s*\}",
        css,
    )
    assert motion is not None
    assert "scroll-behavior" not in css[: motion.start()] + css[motion.end() :]
    assert motion.end() < css.index("@media print")


def test_terms_use_a_closed_details_element_and_definition_list() -> None:
    """The terms use text helpers and a details element opened only for printing."""
    text = _text()
    body = _function_body("renderTerms", text)
    assert 'el("details", "", "table-view")' in body
    assert 'el("summary", "Show the terms")' in body
    assert 'el("dl", "", "terms-list")' in body
    assert 'el("dt", term)' in body
    assert 'el("dd", meaning)' in body
    assert "of TERMS" in body
    assert "body.appendChild(details)" in body
    _assert_details_open_only_for_print(text)


def test_howto_is_outside_details_and_renders_a_plain_paragraph() -> None:
    """The intro is visible on load and cannot be folded into a details element."""
    text = _text()
    depth = 0
    for tag in re.findall(r"</?(?:details|section)\b[^>]*>", _html_only(text)):
        if tag.startswith("<details"):
            depth += 1
        elif tag.startswith("</details"):
            depth -= 1
        elif 'id="howto"' in tag:
            assert depth == 0
    body = _function_body("renderHowTo", text)
    assert 'body.appendChild(el("p", sentences.join(" "), "note"))' in body
    assert not re.search(r"el\(\s*[\"']details[\"']", body)


def test_intro_and_terms_use_allowed_wording() -> None:
    """The new fixed wording obeys the same word and name guards as the page."""
    text = _text()
    wording = _function_body("renderHowTo", text) + _function_body("renderTerms", text)
    wording += " ".join(value for pair in _extract_array("TERMS", text) for value in pair)
    assert BANNED_WORDS.findall(wording) == []
    assert not any(term in wording.lower() for term in BANNED_TERMS)


def test_required_phrases_are_present() -> None:
    """The fixed statements, labels and empty-state lines appear in the file."""
    text = _text()
    missing = [phrase for phrase in REQUIRED_PHRASES if phrase not in text]
    assert missing == []


def test_old_essentials_wording_is_absent() -> None:
    """The old Essentials empty-state wording is absent from the file."""
    text = _text()
    assert "Report-only runs do not include it" not in text


def test_essentials_run_mode_requires_schema4_and_explicit_run_shape() -> None:
    """Only schema 4 with an explicit null or object run identifies the cause."""
    text = _text()
    assert "run" in _extract_array("READS", text)
    body = _function_body("runMode", text)
    assert re.search(
        r'if \(rd\(report, "schema_version"\) !== 4\)\s*\{\s*return "unknown";',
        body,
    )
    assert re.search(
        r'if \(Object\.prototype\.hasOwnProperty\.call\(report, "run"\) && '
        r'report\.run === null\)\s*\{\s*return "report-only";',
        body,
    )
    assert re.search(
        r'if \(isObj\(rd\(report, "run"\)\)\)\s*\{\s*return "full";', body,
    )
    assert body.index('"schema_version"') < body.index('hasOwnProperty')
    assert body.rstrip().endswith('return "unknown";')
    assert "runMode: runMode(report)" in _function_body("buildModel", text)


def test_essentials_missing_notice_uses_run_mode_and_text_only() -> None:
    """The empty notice selects the specific cause or keeps the unknown wording."""
    body = _function_body("renderEssentials", _text())
    assert re.search(
        r'if \(!ess\)\s*\{\s*const text = model\.runMode === "report-only" '
        r'\? NO_ESSENTIALS_REPORT_ONLY_TEXT :\s*model\.runMode === "full" '
        r'\? NO_ESSENTIALS_FULL_TEXT : NO_ESSENTIALS_TEXT;',
        body,
    )
    assert 'body.appendChild(el("p", text, "empty"))' in body


def test_every_literal_id_lookup_has_one_element() -> None:
    """Each literal getElementById("x") or querySelector("#x") matches exactly one id="x"."""
    text = _text()
    html = _html_only(text)
    wanted = set(re.findall(r"getElementById\(\s*\"([^\"]+)\"\s*\)", text))
    wanted |= set(re.findall(r"querySelector(?:All)?\(\s*\"#([\w-]+)\"\s*\)", text))
    assert "report-file" in wanted and "message" in wanted and "nav" in wanted
    for name in sorted(wanted):
        assert html.count(f'id="{name}"') == 1, f"id {name!r} is not in the markup exactly once"


def test_cluster_types_include_rule_vulnerability_and_cluster() -> None:
    """CLUSTER_TYPES lists rule, vulnerability and the cluster fallback."""
    match = re.search(r"const CLUSTER_TYPES = (\[[^\]]*\]);", _text())
    assert match, "CLUSTER_TYPES not found"
    assert set(json.loads(match.group(1))) == {"rule", "vulnerability", "cluster"}


def test_e8_status_needs_attested_before_a_level() -> None:
    """e8StatusText tests the declared status "Attested" before it shows a level."""
    text = _text()
    start = text.index("function e8StatusText(")
    body = text[start : text.index("\n}\n", start)]
    assert 'declaredStatus === "Attested"' in body
    assert body.index('declaredStatus === "Attested"') < body.index("Attested at ML")


def test_e8_cards_require_a_declaration_findings_or_controls() -> None:
    """Only the two declared statuses, findings or controls keep a strategy card."""
    body = _function_body("renderE8", _text())
    assert (
        'row.declaredStatus === "Attested" || row.declaredStatus === "Not applicable" ||'
        "\n        row.relatedFindings.length > 0 || row.controls.length > 0"
    ) in body
    assert "carded.push(row)" in body
    assert "folded.push(row.name)" in body
    assert "if (row.isUnmapped) {\n      continue;" in body
    assert 'row.declaredStatus !== NOT_ASSESSED' not in body
    assert '.concat(model.e8.rows.filter(function (r) { return r.isUnmapped; }))' in body


def test_e8_folded_line_uses_fixed_wording_and_text_only_names() -> None:
    """The folded note lists names with no count, percentage or rating wording."""
    text = _text()
    match = re.search(r'const E8_FOLDED_PREFIX = "([^"]*)";', text)
    assert match is not None
    wording = match.group(1)
    assert wording == "Not assessed, no related findings: "
    body = _function_body("renderE8", text)
    assert 'el("p", E8_FOLDED_PREFIX + folded.join(", ") + ".", "note")' in body
    assert text.count("Not assessed, no related findings: ") == 1
    line = next(line for line in body.splitlines() if "E8_FOLDED_PREFIX" in line)
    assert not re.search(r"\b(count|percentage|rating|score)\b|%", wording + line)
    assert not re.search(r"\d", wording)
    assert "folded.length" not in line
    assert "String(" not in line


def test_e8_only_builds_a_grid_when_cards_exist() -> None:
    """Folded-only rows get a note without an empty grid or the zero-row message."""
    body = _function_body("renderE8", _text())
    assert 'body.appendChild(el("p", E8_NOTE, "note"))' in body
    assert "if (model.e8.rows.length === 0) {" in body
    assert 'This report has no Essential Eight data.' in body
    assert (
        'else if (rows.length > 0) {\n'
        '    body.appendChild(add(el("div", "", "cards"), rows.map(buildE8Card)));'
    ) in body
    assert "if (folded.length > 0) {" in body
    assert body.index('"cards"') < body.index("E8_FOLDED_PREFIX")


def test_e8_cards_do_not_stretch_or_space_the_status_away() -> None:
    """Cards align at the top and keep their status directly below the title."""
    text = _text()
    cards = re.search(r"^\.cards \{([^{}]*)\}", text, re.MULTILINE)
    card = re.search(r"^\.card \{([^{}]*)\}", text, re.MULTILINE)
    assert cards is not None and card is not None
    assert "align-items: start" in cards.group(1)
    assert "justify-content: space-between" not in card.group(1)


def test_page_has_no_img_and_no_external_url() -> None:
    """No img tag, no http address, and no protocol-relative address in the whole file."""
    text = _text()
    assert not re.search(r"<img\b", text, re.IGNORECASE)
    assert "http://" not in text.lower()
    assert not re.search(r"(?<![:\w])//[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
    others = [
        line
        for line in text.splitlines()
        if "https://" in line.lower() and line.strip() != URL_DEFINITION_LINE
    ]
    assert others == []


def test_every_section_is_filled_by_a_render_function() -> None:
    """Each section body is looked up by a render function, which calls showSection."""
    text = _text()
    functions = [
        "renderHowTo", "renderOverview", "renderTimeline", "renderFindings",
        "renderTrends", "renderEssentials", "renderE8", "renderTerms"
    ]
    body_sections = [name for name in SECTION_IDS if name != "asd"]
    for name, function in zip(body_sections, functions, strict=True):
        body = _function_body(function, text)
        assert f'getElementById("{name}-body")' in body, f"no render for {name}"
        assert f'showSection("{name}")' in body, f"{name} is never shown"
    report_body = _function_body("renderReport", text)
    assert report_body.index("renderE8(model)") < report_body.index('showSection("asd")')
    assert report_body.index('showSection("asd")') < report_body.index("renderTerms()")


def test_readme_describes_the_viewer() -> None:
    """The README names the viewer file, the schema version it reads and that it is read-only."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Report viewer" in readme
    assert "web/index.html" in readme
    assert "schema versions 3 and 4" in readme
    assert "read-only" in readme


def test_text_width_caps() -> None:
    """No prose or note has a length cap, and no older ch cap is left."""
    text = _text()
    assert "68ch" not in text
    assert "72ch" not in text
    assert "100ch" not in text
    assert re.findall(r"max-width:\s*\d+ch", text) == []
    plain_note = re.search(r"^\.note \{([^}]*)\}", text, re.MULTILINE)
    assert plain_note is not None
    assert "max-width" not in plain_note.group(1)
    assert not re.search(r"\.detail \.note \{[^}]*max-width", text)
    assert not re.search(r"\.prose \{[^}]*max-width", text)


def test_finding_cards_do_not_shrink() -> None:
    """Finding cards retain their height when the findings list overflows."""
    text = _text()
    rule = re.search(r"^\.item \{([^{}]*)\}", text, re.MULTILINE)
    assert rule is not None
    assert "flex-shrink: 0" in rule.group(1)


def test_detail_parts_stack_and_keep_the_evidence_container() -> None:
    """Parts stack while evidence keeps its own narrow-container layout."""
    text = _text()
    assert "detail-cols" not in text
    assert "@container detail (min-width: 900px)" not in text
    assert "container-name: detail" not in text
    assert "@container (max-width: 446px)" in text
    evidence = re.search(r"^\.evidence \{([^}]*)\}", text, re.MULTILINE)
    assert evidence and "container-type: inline-size" in evidence.group(1)


def test_cluster_detail_has_three_parts_in_reading_order() -> None:
    """The fixed titles and subtitles frame narrative, evidence and next steps in order."""
    text = _text()
    body = _function_body("renderClusterDetail", text)
    labels = [
        "What we found", "What the log showed, in plain words",
        "The evidence", "The data behind the finding",
        "How to deal with it", "What to do next",
    ]
    positions = [body.index(f'"{label}"') for label in labels]
    assert positions == sorted(positions)
    assert body.index("f.narrative") < body.index("checkSentence(f.flags)")
    assert body.index("checkSentence(f.flags)") < body.index('"Hosts"') < positions[0]
    assert positions[1] < body.index("renderEvidence(f.evidence)") < positions[2]
    assert body.index('titled("Notes"') < body.index('titled("CVEs"') < positions[2]
    assert positions[3] < body.index('titled("Recommendation"') < positions[4]
    assert "detail-meta" not in body
    for label in ("Hosts", "First alert", "Last alert", "Alerts in cluster"):
        assert f'"{label}"' in body
    assert "timeText(f.firstMs)" in body
    assert "timeText(f.lastMs)" in body


def test_finding_parts_have_accessible_headings_and_badges() -> None:
    """Each part is a labelled section with an h4 and a decorative number badge."""
    body = _function_body("findingPart", _text())
    assert 'el("section"' in body
    assert 'el("h4", title, "part-title")' in body
    assert 'section.setAttribute("id", id)' in body
    assert 'section.setAttribute("aria-labelledby", id + "-title")' in body
    assert 'heading.setAttribute("id", id + "-title")' in body
    assert 'badge.setAttribute("aria-hidden", "true")' in body


def test_finding_part_palette_and_neutral_check() -> None:
    """Both themes use the agreed blue, violet and teal tokens; Check stays neutral."""
    text = _text()
    expected = {
        "light": [
            "#1c5cab", "#eef4fc", "#8db4e6", "#6232b4", "#f3eefc",
            "#bba3e6", "#0b6355", "#e8f5f2", "#8cc9bd",
        ],
        "dark": [
            "#8cc2ff", "#16202c", "#2f5f96", "#c9b0ff", "#211a30",
            "#5b3f94", "#6fdcc6", "#132622", "#2a7566",
        ],
    }
    names = [f"c{n}{suffix}" for n in (1, 2, 3) for suffix in ("", "-bg", "-bd")]
    for theme, block in _theme_blocks(text).items():
        tokens = dict(re.findall(r"--(c[123](?:-bg|-bd)?):\s*(#[0-9a-f]{6});", block))
        assert tokens == dict(zip(names, expected[theme], strict=True))
    for selector in ("tag-check", "check"):
        rule = re.search(rf"^\.{selector} \{{([^}}]*)\}}", text, re.MULTILINE)
        assert rule and "--sev-" not in rule.group(1)
    assert ".detail .part-title" in text
    rules = text[text.index(".part-1 {") : text.index(".check {")]
    assert "--sev-" not in rules
    assert re.findall(r"#[0-9a-fA-F]{3,8}\b", rules) == []


def test_finding_pointers_are_conditional_closed_boxes_in_part_three() -> None:
    """Only held pointers appear, with no E8 status and with the Essentials notices."""
    text = _text()
    reads = _extract_array("READS", text)
    for path in (
        "finding_pointers[].ism", "finding_pointers[].ism[].id",
        "finding_pointers[].ism[].category",
    ):
        assert path in reads
    model = _function_body("buildE8", text)
    assert 'rd(p, "ism")' in model
    assert 'rd(c, "id")' in model and 'rd(c, "category")' in model
    frameworks = _function_body("buildFrameworkPointers", text)
    assert "pointer.id === f.id" in frameworks
    assert "strategiesFor(f)" in frameworks
    assert "strategies.length === 0 && controls.length === 0" in frameworks
    assert "status" not in frameworks.lower()
    essentials = _function_body("buildPointers", text)
    assert "view.pointers.get(f.id)" in essentials
    assert "!entry || (entry.actions.length === 0 && entry.omitted <= 0)" in essentials
    assert "buildActionCard(action)" in essentials
    assert "OMITTED_SUFFIX" in essentials
    assert "noticesBlock(ess)" in essentials
    assert "No principles were pointed at for this cluster." not in text
    for body in (frameworks, essentials):
        assert 'el("details", "", "pointers")' in body
        assert 'el("summary",' in body
        assert not re.search(r'\.open\s*=|setAttribute\("open"', body)
    _assert_details_open_only_for_print(text)
    detail = _function_body("renderClusterDetail", text)
    recommendation = detail.index('titled("Recommendation"')
    frameworks_at = detail.index("buildFrameworkPointers(f)")
    essentials_at = detail.index("buildPointers(f)")
    assert recommendation < frameworks_at < essentials_at < detail.index("findingPart(3,")
    assert 'statusChip("Operator: " + operatorStatus(' in text


def test_unattached_note_has_only_parts_one_and_three() -> None:
    """Only unattached notes gain parts; legacy and unknown recommendations stay plain."""
    body = _function_body("renderOtherDetail", _text())
    branch = body[body.index('if (f.type === "unattached")') :]
    assert re.findall(r"findingPart\((\d)", branch) == ["1", "3"]
    assert 'el("p", f.description, "prose prose-main")' in branch
    assert "NO_RECOMMENDATION_TEXT" in branch
    assert '} else if (!isBlank(f.recommendation)) {' in branch


# ---------------------------------------------------------------------------
# (h) Schema 4 trends chart
# ---------------------------------------------------------------------------

TRENDS_READS = [
    "trends",
    "trends.window_days",
    "trends.days",
    "trends.hidden",
    "trends.rows",
    "trends.rows[].label",
    "trends.rows[].counts",
    "trends.rows[].latest",
    "trends.rows[].avg",
    "trends.rows[].direction",
    "trends.rows[].anomaly",
]


def test_supported_schemas_and_message() -> None:
    """The viewer accepts schema versions 3 and 4 and says so in its message."""
    text = _text()
    assert "const SUPPORTED_SCHEMAS = [3, 4];" in text
    assert "This viewer reads schema versions " in text


def test_trends_reads_are_schema4_only() -> None:
    """The trends reads are exactly the agreed eleven, absent from schema 3, present in schema 4."""
    reads = _extract_array("READS", _text())
    trends = [entry for entry in reads if entry == "trends" or entry.startswith("trends.")]
    assert sorted(trends) == sorted(TRENDS_READS)
    schema3 = _load_json(FIXTURE)
    schema4 = _load_json(FIXTURE4)
    for entry in trends:
        assert not _exists(schema3, entry), f"{entry} is in the schema 3 sample"
        assert _exists(schema4, entry), f"{entry} is not in the schema 4 sample"


def test_text_version_is_a_closed_details_element() -> None:
    """The trends text sits in a details element opened only for printing."""
    text = _text()
    assert 'el("summary", "Text version")' in text
    assert 'el("details"' in text
    _assert_details_open_only_for_print(text)


def test_text_version_details_only_wraps_when_the_chart_was_drawn() -> None:
    """The details wrapper depends on the drawn flag, and an empty model is not drawn."""
    text = _text()
    assert "if (drawn) {" in text
    assert "This report's trends table has no findings to draw.\", \"empty\"));\n    return false;" in text


def test_trend_columns_are_the_five_headers_in_order() -> None:
    """TREND_COLUMNS holds the five table headers, in order."""
    assert _extract_array("TREND_COLUMNS", _text()) == [
        "Finding",
        "Avg/day",
        "Latest",
        "Direction",
        "Daily counts",
    ]


def test_avg_is_read_in_schema4_only() -> None:
    """avg is in READS, in the schema 4 sample and not in the schema 3 sample."""
    reads = _extract_array("READS", _text())
    schema3 = _load_json(FIXTURE)
    schema4 = _load_json(FIXTURE4)
    for entry in ("trends.rows[].avg",):
        assert entry in reads
        assert _exists(schema4, entry)
        assert not _exists(schema3, entry)
    assert "trends.rows[].days_seen" not in reads


def test_days_seen_and_state_words_are_gone_and_more_findings_wording_is_present() -> None:
    """The page has no days_seen column or Shown and Hidden words, and groups the rest."""
    text = _text()
    for old in ("days_seen", "daysSeen", '"Shown"', '"Hidden"'):
        assert old not in text, old
    assert " more findings" in text
    assert "1 more finding" in text


def test_alert_cap_reads_are_additive_schema4_fields() -> None:
    """The cap fields are declared reads in schema 4; the schema 3 sample stays unchanged."""
    reads = _extract_array("READS", _text())
    schema3 = _load_json(FIXTURE)
    schema4 = _load_json(FIXTURE4)
    for path in ALERT_CAP_READS:
        assert path in reads
        assert _exists(schema4, path)
        assert not _exists(schema3, path)
    assert schema4["run"]["alert_cap_hit"] is False


def test_alert_cap_header_requires_true_flag_and_ordered_parseable_bounds() -> None:
    """Only a true cap flag and ordered valid bounds replace the requested window."""
    body = _function_body("summarise", _text())
    assert 'const hours = rd(report, "run.hours");' in body
    assert 'const alertsFrom = parseTime(rd(report, "run.alerts_from"));' in body
    assert 'const alertsTo = parseTime(rd(report, "run.alerts_to"));' in body
    assert 'const capHit = rd(report, "run.alert_cap_hit") === true;' in body
    assert "const capped = capHit && Number.isFinite(alertsFrom) && Number.isFinite(alertsTo) &&" in body
    assert "alertsFrom <= alertsTo;" in body
    assert "capped ? {startMs: alertsFrom, endMs: alertsTo} : windowOf(generatedMs, hours)" in body
    fallback = _function_body("windowOf", _text())
    assert "!Number.isFinite(generatedMs) || !isNum(hours) || hours <= 0" in fallback
    assert "startMs: generatedMs - hours * MS_PER_HOUR, endMs: generatedMs" in fallback


def test_alert_cap_warning_is_neutral_text_and_cleared_on_reset() -> None:
    """The warning explains partial coverage as text and is cleared when changing reports."""
    text = _text()
    body = _function_body("summarise", text)
    assert 'const capWarning = capHit ? "Alert cap hit:' in body
    assert 'only the newest alerts fetched"' in body
    assert '(capped ? ", from " +' in body
    assert 'formatUtc(alertsFrom) + " to " + formatUtc(alertsTo)' in body
    assert ': "") + ", not the full "' in body
    assert 'hours + " h"' in body
    assert '"requested window") + "." : ""' in body
    assert '<p id="alert-cap-warning" class="note" hidden></p>' in text
    header = _function_body("renderHeader", text)
    assert 'document.getElementById("alert-cap-warning")' in header
    assert "capWarning.textContent = summary.capWarning;" in header
    assert "capWarning.hidden = !summary.capWarning;" in header
    reset = _function_body("resetView", text)
    assert 'capWarning.textContent = "";' in reset
    assert "capWarning.hidden = true;" in reset


def test_finding_metadata_has_only_between_value_separators() -> None:
    """Metadata starts with its first value even when it wraps beneath the severity."""
    body = _function_body("buildItem", _text())
    assert 'el("span", meta.join(" · "), "item-meta")' in body
    assert '"· " + meta.join' not in body


def test_parse_time_normalises_fraction_before_parsing_and_keeps_zone_handling() -> None:
    """Fractional seconds are truncated or padded to milliseconds before parsing."""
    body = _function_body("parseTime", _text())
    assert r'text.replace(/\.(\d+)/, function (_, fraction)' in body
    assert 'fraction.slice(0, 3).padEnd(3, "0")' in body
    assert body.index("!TIME_SHAPE.test(text)") < body.index("const normalised")
    assert body.index("fraction.slice") < body.index("Date.parse(normalised.replace(")
    assert r'normalised.replace(/([+-]\d{2})(\d{2})$/, "$1:$2")' in body


def test_timeline_ticks_include_year_and_fit_the_plot_width() -> None:
    """Timeline ticks include the year and thin out according to the measured plot."""
    text = _text()
    tick_format = text[text.index("const TICK_FORMAT =") : text.index("function formatTick(")]
    assert 'year: "numeric"' in tick_format
    body = _function_body("redrawTimeline", text)
    assert 'tickRow.getBoundingClientRect().width' in body
    assert "Math.max(2, Math.min(TICK_COUNT, Math.floor(plotWidth / 160)))" in body
    assert "tickPositions(axis, tickCount)" in body
    assert 'cls += " tl-tick-first"' in body
    assert 'cls += " tl-tick-last"' in body
    assert ".tl-tick-first { transform: none; }" in text
    assert ".tl-tick-last { transform: translateX(-100%); text-align: right; }" in text
    narrow = re.search(r"@container \(max-width: 480px\) \{(.*?)\n\}", text, re.DOTALL)
    assert narrow is not None
    assert ".tl { min-width: 0; }" in narrow.group(1)
    assert ".tl-spacer, .lane-label { flex-basis: 80px; }" in narrow.group(1)
    assert ".tl-lines { left: 80px; top: 40px; }" in narrow.group(1)
    assert ".tl-axis { height: 40px; }" in narrow.group(1)
    assert "width: 90px; white-space: normal;" in narrow.group(1)


def test_timeline_resize_redraws_only_the_axis() -> None:
    """The debounced resize redraw keeps existing finding buttons and selection."""
    text = _text()
    resize = text[text.index('window.addEventListener("resize",'):]
    assert resize.index("setTimeout(function () {") < resize.index("redrawTimeline();")
    assert "redrawTrend();" in resize
    render = _function_body("renderTimeline", text)
    assert render.rindex('showSection("timeline")') < render.index("redrawTimeline();")
    redraw = _function_body("redrawTimeline", text)
    assert "clear(tickRow);" in redraw and "clear(lines);" in redraw
    assert "clear(body)" not in redraw
    assert "buildLane(" not in redraw
    assert "view.selected =" not in redraw


def test_reversed_finding_range_keeps_endpoint_dots_without_a_bar() -> None:
    """Reversed times retain both original endpoints and receive a plain explanation."""
    text = _text()
    position = _function_body("barPosition", text)
    assert "reversed: lastMs < firstMs" in position
    body = _function_body("buildLane", text)
    reversed_lane = body[body.index("if (bar && bar.reversed)") : body.index("} else if (bar)")]
    assert "for (const ms of [f.firstMs, f.lastMs])" in reversed_lane
    assert "(ms - axis.startMs) / (axis.endMs - axis.startMs) * 100" in reversed_lane
    assert '"lane-dot"' in reversed_lane
    assert '"lane-bar"' not in reversed_lane
    assert "The report's first and last times are in reverse order." in reversed_lane
    assert "alert time" not in reversed_lane.lower()
    ordered_lane = body[body.index("} else if (bar)"):]
    assert ordered_lane.count('"lane-bar"') == 1
    assert "if (!bar.widened)" in ordered_lane


def test_blank_notices_are_omitted_and_supplied_text_is_preserved() -> None:
    """Whitespace-only notices produce no box and callers append only a real box."""
    text = _text()
    body = _function_body("noticesBlock", text)
    assert "[ess.attribution, ess.licence, ess.licenceUrl, ess.changes, ess.notice]" in body
    assert ".some(function (t) { return !isBlank(t); })" in body
    assert "if (!hasText) {\n    return null;\n  }" in body
    assert body.index("return null;") < body.index('el("div", "", "notices")')
    assert 'return text.trim() === "";' in _function_body("isBlank", text)
    for field in ("attribution", "licence", "changes", "notice"):
        assert f'el("span", ess.{field})' in body
    assert "safeLink(ess.licenceUrl, ess.licenceUrl.trim())" in body
    for caller, parent in (("buildPointers", "content"), ("renderEssentials", "body")):
        caller_body = _function_body(caller, text)
        assert "const notices = noticesBlock(ess);" in caller_body
        assert f"if (notices) {{\n    {parent}.appendChild(notices);\n  }}" in caller_body


def test_print_handlers_restore_only_details_they_opened() -> None:
    """Printing records closed details, opens them, then restores and clears that record."""
    text = _text()
    _assert_details_open_only_for_print(text)
    assert "const printOpenedDetails = new Set();" in text
    before = _function_body("beforePrint", text)
    assert 'document.querySelectorAll("details")' in before
    assert "if (!details.open) {\n      printOpenedDetails.add(details);\n      details.open = true;" in before
    after = _function_body("afterPrint", text)
    assert "for (const details of printOpenedDetails)" in after
    assert after.index("details.open = false;") < after.index("printOpenedDetails.clear();")
    assert 'window.addEventListener("beforeprint", beforePrint);' in text
    assert 'window.addEventListener("afterprint", afterPrint);' in text
    assert re.findall(r"\bdetails\.\w+\s*=(?!=)", before + after) == [
        "details.open =", "details.open ="
    ]


def test_finding_titles_wrap_without_line_clamping() -> None:
    """The complete finding title remains visible as it wraps."""
    rule = re.search(r"^\.item-title \{([^}]*)\}", _text(), re.MULTILINE)
    assert rule is not None
    assert "overflow-wrap: anywhere;" in rule.group(1)
    assert "line-clamp" not in rule.group(1)
    assert "overflow: hidden" not in rule.group(1)


def test_old_chip_list_is_gone() -> None:
    """The old trends chip list and its wording are absent (other chips still exist)."""
    text = _text()
    for old in ("tr-chip", "trendChip", "Select a chip"):
        assert old not in text, old


def test_no_string_timers_and_one_svg_creator() -> None:
    """setTimeout never takes a string, and createElementNS appears once, in svgEl."""
    text = _text()
    assert 'setTimeout("' not in text
    assert "setTimeout('" not in text
    assert len(re.findall(r"createElementNS", text)) == 1
    assert [func for _, func in _assignment_sites(text, r"createElementNS")] == ["svgEl"]


def test_svg_elements_come_only_from_svgel() -> None:
    """createElementNS appears once, inside svgEl, and the namespace is read from the page."""
    text = _text()
    assert len(re.findall(r"createElementNS\s*\(", text)) == 1
    sites = _assignment_sites(text, r"createElementNS\s*\(")
    assert [func for _, func in sites] == ["svgEl"]
    assert re.search(r"const SVG_NS = [^;]*\.namespaceURI;", text)
    assert "w3.org" not in text.lower()


def _luminance(colour: str) -> float:
    """Return the WCAG relative luminance of a #rrggbb colour."""
    channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(first: str, second: str) -> float:
    """Return the WCAG contrast ratio of two #rrggbb colours."""
    hi, lo = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _hue_saturation(colour: str) -> tuple[float, float]:
    """Return (hue in degrees, HSL saturation) of a #rrggbb colour."""
    r, g, b = (int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5))
    hue, _light, sat = colorsys.rgb_to_hls(r, g, b)
    return hue * 360, sat


def _theme_blocks(text: str) -> dict[str, str]:
    """Return the light (root) and dark (media query) custom-property blocks."""
    light = re.search(r"^:root \{(.*?)^\}", text, flags=re.DOTALL | re.MULTILINE)
    dark = re.search(
        r"@media \(prefers-color-scheme: dark\) \{\s*:root \{(.*?)\n  \}", text, flags=re.DOTALL
    )
    assert light and dark, "theme blocks not found"
    return {"light": light.group(1), "dark": dark.group(1)}


def test_chart_palette_is_defined_in_both_themes_and_readable() -> None:
    """Each --chart-N token has 3:1 contrast with --surface-1 and avoids status hues."""
    blocks = _theme_blocks(_text())
    forbidden = [(345, 360), (0, 20), (20, 70), (70, 170), (250, 300)]
    for theme, block in blocks.items():
        surface = re.search(r"--surface-1:\s*(#[0-9a-fA-F]{6});", block)
        assert surface, f"no --surface-1 in the {theme} theme"
        tokens = dict(re.findall(r"--(chart-\d):\s*(#[0-9a-fA-F]{6});", block))
        assert sorted(tokens) == [f"chart-{n}" for n in range(1, 9)], theme
        for name, colour in tokens.items():
            assert _contrast(colour, surface.group(1)) >= 3, f"{theme} {name} {colour}"
            hue, sat = _hue_saturation(colour)
            if sat < 0.15:
                continue
            assert not any(lo <= hue < hi for lo, hi in forbidden), f"{theme} {name} hue {hue}"
