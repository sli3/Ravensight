"""GreyNoise enrichment uses mocked HTTP and temporary caches only."""

import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

import pytest
import requests

from ravensight import greynoise
from ravensight.evidence import render_evidence

_NOW = 1_800_000_000.0
_IP = "198.51.100.1"
_SECOND_IP = "203.0.113.2"
_THIRD_IP = "192.0.2.3"
_KEY = "secret-greynoise-test-key"


@pytest.fixture(autouse=True)
def http_get(monkeypatch: pytest.MonkeyPatch) -> Mock:
    """Prevent real network access and expose the mocked lookup."""
    mock = Mock(side_effect=AssertionError("Unexpected HTTP request"))
    monkeypatch.setattr(greynoise.requests, "get", mock)
    return mock


@pytest.fixture
def config(tmp_path: Path) -> dict[str, Any]:
    """Use enabled options with a cache confined to the temporary directory."""
    return {
        "enabled": True,
        "api_key": _KEY,
        "cache_path": str(tmp_path / "cache" / "greynoise.json"),
    }


def _finding(*sources: Any, **fields: Any) -> dict[str, Any]:
    """Build projected firewall evidence without needing alert input."""
    return {
        "severity": "High",
        "evidence": {"firewall": {"sources": list(sources), **fields}},
    }


def _entries(finding: dict[str, Any]) -> list[str]:
    """Return only the enrichment strings from a finding."""
    return finding["evidence"]["firewall"].get("greynoise", [])


def _response(status: int = 200, **payload: Any) -> Mock:
    """Create an HTTP response without contacting GreyNoise."""
    return Mock(status_code=status, json=Mock(return_value=payload))


def _seed_cache(config: dict[str, Any], entries: dict[str, Any]) -> Path:
    """Write a temporary cache and return its path."""
    path = Path(config["cache_path"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entries), encoding="utf-8")
    return path


@pytest.mark.parametrize("table", [None, {}, {"enabled": False}])
def test_disabled_does_not_touch_http_or_cache(
    table: dict[str, Any] | None, http_get: Mock, caplog: pytest.LogCaptureFixture,
) -> None:
    """Missing and disabled tables return before any cache or network operation."""
    caplog.set_level(logging.INFO, logger=greynoise.__name__)
    finding = _finding(_IP)
    with patch.object(greynoise, "_read_cache") as read_cache, patch.object(
        greynoise, "_write_cache"
    ) as write_cache:
        greynoise.enrich_findings([finding], table)
    http_get.assert_not_called()
    read_cache.assert_not_called()
    write_cache.assert_not_called()
    assert _entries(finding) == []
    assert caplog.records == []


@pytest.mark.parametrize("enabled", ["false", "true", 1, 0, None, [], {}])
def test_enabled_requires_true_exactly(
    enabled: Any, config: dict[str, Any], http_get: Mock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Truthy strings and integers never opt the operator into an outside lookup."""
    caplog.set_level(logging.INFO, logger=greynoise.__name__)
    config["enabled"] = enabled
    greynoise.enrich_findings([_finding(_IP)], config)
    http_get.assert_not_called()
    assert not Path(config["cache_path"]).exists()
    assert len(caplog.records) == 1
    assert "[greynoise] enabled" in caplog.text


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("api_key", None), ("api_key", ""), ("api_key", "  "),
        ("api_key", 123), ("max_lookups", True), ("max_lookups", -1),
        ("max_lookups", 1.5), ("max_lookups", "10"),
        ("cache_path", None), ("cache_path", ""), ("cache_path", 1),
        ("timeout_seconds", True), ("timeout_seconds", 0),
        ("timeout_seconds", -1), ("timeout_seconds", "5"),
        ("timeout_seconds", float("inf")), ("timeout_seconds", float("nan")),
    ],
)
def test_invalid_options_warn_with_key_only(
    key: str, value: Any, config: dict[str, Any], http_get: Mock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Invalid options stop enrichment and name only the offending config key."""
    caplog.set_level(logging.INFO, logger=greynoise.__name__)
    config[key] = value
    greynoise.enrich_findings([_finding(_IP)], config)
    http_get.assert_not_called()
    assert len(caplog.records) == 1
    assert caplog.records[0].message == f"GreyNoise disabled: invalid [greynoise] {key}"
    assert _KEY not in caplog.text


def test_only_projected_external_firewall_sources(
    config: dict[str, Any], http_get: Mock,
) -> None:
    """Internal sources, destinations, per-host values and other shapes stay local."""
    finding = _finding(
        "10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1",
        "169.254.1.1", "fc00::1", "fe80::1", "::1", "invalid", None,
        _IP, "2001:db8::1", destinations=[_SECOND_IP],
    )
    finding["evidence"]["per_host"] = {
        "router": {"firewall": {"sources": [_THIRD_IP]}},
    }
    other_findings = [
        {"evidence": {"generic": {"srcips": [_THIRD_IP]}}},
        {"evidence": {"per_host": {"router": {"firewall": {"sources": [_THIRD_IP]}}}}},
        {"evidence": None}, {"evidence": {"firewall": {"sources": _THIRD_IP}}},
        "legacy finding",
    ]
    http_get.side_effect = None
    http_get.return_value = _response(classification="malicious")
    greynoise.enrich_findings([finding, *other_findings], config)
    assert [call.args[0] for call in http_get.call_args_list] == [
        greynoise._ENDPOINT + _IP, greynoise._ENDPOINT + "2001:db8::1",
    ]
    assert _entries(finding) == [f"{_IP}: malicious", "2001:db8::1: malicious"]
    assert finding["severity"] == "High"


@pytest.mark.parametrize("fallback", [_SECOND_IP, None, 123, {}])
def test_external_sources_preferred_without_valid_shown_sources(
    fallback: Any, config: dict[str, Any], http_get: Mock,
) -> None:
    """The external list is usable even if shown sources are missing or malformed."""
    finding = _finding(
        external_sources=[_SECOND_IP, "10.0.0.1", _IP, _SECOND_IP, "invalid", None],
    )
    firewall = finding["evidence"]["firewall"]
    if fallback is None:
        firewall.pop("sources")
    else:
        firewall["sources"] = fallback
    http_get.side_effect = None
    http_get.return_value = _response(404)
    greynoise.enrich_findings([finding], config)
    assert [call.args[0] for call in http_get.call_args_list] == [
        greynoise._ENDPOINT + _SECOND_IP, greynoise._ENDPOINT + _IP,
    ]
    assert _entries(finding) == [f"{_SECOND_IP}: not observed", f"{_IP}: not observed"]


def test_external_sources_preferred_over_shown_source_list(
    config: dict[str, Any], http_get: Mock,
) -> None:
    """Shown public sources are ignored when the separate external list exists."""
    finding = _finding(_THIRD_IP, external_sources=[_SECOND_IP, _IP])
    finding["evidence"]["per_host"] = {
        "router": {"firewall": {"external_sources": [_THIRD_IP]}},
    }
    http_get.side_effect = None
    http_get.return_value = _response(404)
    greynoise.enrich_findings([finding], config)
    assert [call.args[0] for call in http_get.call_args_list] == [
        greynoise._ENDPOINT + _SECOND_IP, greynoise._ENDPOINT + _IP,
    ]
    assert _entries(finding) == [f"{_SECOND_IP}: not observed", f"{_IP}: not observed"]


@pytest.mark.parametrize("external", [None, _SECOND_IP, {}, 123])
def test_malformed_external_sources_fall_back_to_shown_sources(
    external: Any, config: dict[str, Any], http_get: Mock,
) -> None:
    """A non-list external value preserves the legacy source selection."""
    finding = _finding(_IP, external_sources=external)
    http_get.side_effect = None
    http_get.return_value = _response(404)
    greynoise.enrich_findings([finding], config)
    http_get.assert_called_once()
    assert http_get.call_args.args[0] == greynoise._ENDPOINT + _IP
    assert _entries(finding) == [f"{_IP}: not observed"]


@pytest.mark.parametrize(
    "findings",
    [
        [],
        [{"evidence": {"generic": {"srcips": [_IP]}}}],
        [{"evidence": {"per_host": {"fw": {"firewall": {"external_sources": [_IP]}}}}}],
        [_finding("10.0.0.1", "fc00::1")],
        [_finding(_IP, external_sources=[])],
    ],
)
def test_quiet_enabled_run_logs_zero_counts(
    findings: list[Any], config: dict[str, Any], http_get: Mock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Enabled runs log once even without firewall evidence or public sources."""
    with caplog.at_level(logging.INFO, logger=greynoise.__name__):
        greynoise.enrich_findings(findings, config)
    http_get.assert_not_called()
    assert len(caplog.records) == 1
    assert caplog.records[0].levelno == logging.INFO
    assert caplog.records[0].message == (
        "GreyNoise: 0 public source(s) considered (up to 10 per finding), "
        "0 looked up, 0 from cache"
    )


@pytest.mark.parametrize("cap", [0, 1, 10])
@pytest.mark.parametrize("status", [404, 400, 429])
def test_run_log_counts_distinct_sources_lookups_and_cache_hits(
    cap: int, status: int, config: dict[str, Any], http_get: Mock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Counts include capped and stopped sources while shared cache hits count once."""
    config["max_lookups"] = cap
    _seed_cache(config, {_IP: {"answer": "", "timestamp": _NOW}})
    first = _finding("10.0.0.1", _IP, _SECOND_IP, _IP, _THIRD_IP)
    second = _finding(_THIRD_IP, _SECOND_IP, _IP)
    http_get.side_effect = None
    http_get.return_value = _response(status)
    with caplog.at_level(logging.INFO, logger=greynoise.__name__), patch.object(
        greynoise.time, "time", return_value=_NOW,
    ):
        greynoise.enrich_findings([first, second], config)
    lookups = min(cap, 1 if status == 429 else 2)
    assert http_get.call_count == lookups
    info = [record for record in caplog.records if record.levelno == logging.INFO]
    assert len(info) == 1
    assert info[0].message == (
        "GreyNoise: 3 public source(s) considered (up to 10 per finding), "
        f"{lookups} looked up, 1 from cache"
    )
    for record in caplog.records:
        assert all(ip not in record.getMessage() for ip in (_IP, _SECOND_IP, _THIRD_IP, "10.0.0.1"))
        assert _KEY not in record.getMessage()


def test_each_enabled_run_logs_its_own_counts(
    config: dict[str, Any], http_get: Mock, caplog: pytest.LogCaptureFixture,
) -> None:
    """A rerun reports cached answers rather than counting shared IPs as new lookups."""
    http_get.side_effect = None
    http_get.return_value = _response(404)
    with caplog.at_level(logging.INFO, logger=greynoise.__name__):
        greynoise.enrich_findings([_finding(_IP, _SECOND_IP)], config)
        greynoise.enrich_findings([_finding(_SECOND_IP, _IP, _IP)], config)
    assert http_get.call_count == 2
    assert [record.message for record in caplog.records] == [
        (
            "GreyNoise: 2 public source(s) considered (up to 10 per finding), "
            "2 looked up, 0 from cache"
        ),
        (
            "GreyNoise: 2 public source(s) considered (up to 10 per finding), "
            "0 looked up, 2 from cache"
        ),
    ]


def test_deduplication_and_source_order(config: dict[str, Any], http_get: Mock) -> None:
    """Shared source IPs are requested once while each finding retains its order."""
    first = _finding(_IP, _SECOND_IP, _IP)
    second = _finding(_SECOND_IP, _IP)
    http_get.side_effect = None
    http_get.return_value = _response(classification="benign", name="Scanner")
    greynoise.enrich_findings([first, second], config)
    assert http_get.call_count == 2
    assert _entries(first) == [f"{_IP}: benign, Scanner", f"{_SECOND_IP}: benign, Scanner"]
    assert _entries(second) == list(reversed(_entries(first)))


@pytest.mark.parametrize("cap", [0, 1])
def test_lookup_cap_does_not_count_or_hide_cache_hits(
    cap: int, config: dict[str, Any], http_get: Mock,
) -> None:
    """Cached answers remain available before and after the network cap is reached."""
    config["max_lookups"] = cap
    _seed_cache(config, {
        ip: {"answer": "benign, Cached", "timestamp": _NOW}
        for ip in (_THIRD_IP, _SECOND_IP)
    })
    finding = _finding(_THIRD_IP, _IP, _SECOND_IP, "192.0.2.4")
    http_get.side_effect = None
    http_get.return_value = _response(classification="malicious")
    with patch.object(greynoise.time, "time", return_value=_NOW):
        greynoise.enrich_findings([finding], config)
    assert http_get.call_count == cap
    expected = [f"{_IP}: malicious"] if cap else []
    assert _entries(finding) == [
        f"{_THIRD_IP}: benign, Cached", *expected, f"{_SECOND_IP}: benign, Cached",
    ]


def test_default_cap_and_timeout(config: dict[str, Any], http_get: Mock) -> None:
    """Omitted optional limits use ten requests and a five-second timeout."""
    http_get.side_effect = None
    http_get.return_value = _response(404)
    finding = _finding(*(f"198.51.100.{i}" for i in range(1, 13)))
    greynoise.enrich_findings([finding], config)
    assert http_get.call_count == 10
    assert len(_entries(finding)) == 10
    assert all(call.kwargs["timeout"] == 5 for call in http_get.call_args_list)


def test_default_cache_path(config: dict[str, Any], http_get: Mock) -> None:
    """An omitted cache path uses the documented location without touching it here."""
    del config["cache_path"]
    http_get.side_effect = None
    http_get.return_value = _response(404)
    with patch.object(greynoise, "_read_cache", return_value={}) as read_cache, patch.object(
        greynoise, "_write_cache"
    ) as write_cache:
        greynoise.enrich_findings([_finding(_IP)], config)
    assert read_cache.call_args.args[0] == Path("data/greynoise_cache.json")
    assert write_cache.call_args.args[0] == Path("data/greynoise_cache.json")


@pytest.mark.parametrize("age,requests_made", [(0, 0), (86399, 0), (86400, 1), (86401, 1)])
def test_cache_reused_for_exactly_24_hours(
    age: int, requests_made: int, config: dict[str, Any], http_get: Mock,
) -> None:
    """Fresh entries avoid HTTP and entries at least 24 hours old are refreshed."""
    _seed_cache(config, {_IP: {"answer": "benign, Cached", "timestamp": _NOW - age}})
    finding = _finding(_IP)
    http_get.side_effect = None
    http_get.return_value = _response(404)
    with patch.object(greynoise.time, "time", return_value=_NOW):
        greynoise.enrich_findings([finding], config)
    assert http_get.call_count == requests_made
    answer = "not observed" if requests_made else "benign, Cached"
    assert _entries(finding) == [f"{_IP}: {answer}"]


@pytest.mark.parametrize("contents", ["broken JSON", "[]", '{"ip": null}', '{"ip": {}}'])
def test_corrupt_cache_is_ignored(
    contents: str, config: dict[str, Any], http_get: Mock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A malformed cache warns once and the lookup can still populate a new cache."""
    path = _seed_cache(config, {})
    path.write_text(contents, encoding="utf-8")
    http_get.side_effect = None
    http_get.return_value = _response(404)
    finding = _finding(_IP)
    greynoise.enrich_findings([finding], config)
    assert _entries(finding) == [f"{_IP}: not observed"]
    assert len(caplog.records) == 1
    assert "cache ignored" in caplog.text
    assert _IP in json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("operation", ["read_text", "write_text"])
def test_cache_io_failure_is_advisory(
    operation: str, config: dict[str, Any], http_get: Mock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Unreadable or unwritable caches warn once without losing an available answer."""
    http_get.side_effect = None
    http_get.return_value = _response(classification="benign")
    finding = _finding(_IP)
    with patch.object(Path, operation, side_effect=OSError(_KEY)):
        greynoise.enrich_findings([finding], config)
    assert _entries(finding) == [f"{_IP}: benign"]
    assert len(caplog.records) == 1
    assert "OSError" in caplog.text
    assert _KEY not in caplog.text


@pytest.mark.parametrize(
    ("payload", "answer"),
    [
        ({"classification": "malicious", "name": "Scanner"}, "malicious, Scanner"),
        ({"classification": "benign"}, "benign"),
        ({"name": "Known service"}, "Known service"),
        ({"noise": True, "riot": False}, ""),
        ({"classification": None, "name": 123}, ""),
    ],
)
def test_200_uses_only_present_text_labels(
    payload: dict[str, Any], answer: str, config: dict[str, Any], http_get: Mock,
) -> None:
    """Partial successful responses never invent a classification or service name."""
    http_get.side_effect = None
    http_get.return_value = _response(**payload)
    finding = _finding(_IP)
    greynoise.enrich_findings([finding], config)
    assert _entries(finding) == [f"{_IP}: {answer}" if answer else _IP]


def test_404_is_cached_as_not_observed(config: dict[str, Any], http_get: Mock) -> None:
    """Not-observed answers are explicit and cached just like successful labels."""
    http_get.side_effect = None
    http_get.return_value = _response(404, noise=False, riot=False)
    first, second = _finding(_IP), _finding(_IP)
    greynoise.enrich_findings([first], config)
    greynoise.enrich_findings([second], config)
    assert http_get.call_count == 1
    assert _entries(first) == _entries(second) == [f"{_IP}: not observed"]


def test_400_skips_only_affected_ips_with_one_warning(
    config: dict[str, Any], http_get: Mock, caplog: pytest.LogCaptureFixture,
) -> None:
    """Unsupported sources do not prevent another source being looked up."""
    http_get.side_effect = [_response(400), _response(400), _response(classification="benign")]
    finding = _finding(_IP, _SECOND_IP, _THIRD_IP, _IP)
    greynoise.enrich_findings([finding], config)
    assert http_get.call_count == 3
    assert _entries(finding) == [f"{_THIRD_IP}: benign"]
    assert len(caplog.records) == 1


@pytest.mark.parametrize("status,warning", [(401, "[greynoise] api_key"), (429, "rate limit")])
def test_auth_and_rate_limit_stop_network_but_allow_cached_answers(
    status: int, warning: str, config: dict[str, Any], http_get: Mock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A key or quota failure stops the run's HTTP calls with a single warning."""
    _seed_cache(config, {_THIRD_IP: {"answer": "benign", "timestamp": _NOW}})
    http_get.side_effect = None
    http_get.return_value = _response(status)
    finding = _finding(_IP, _SECOND_IP, _THIRD_IP)
    with patch.object(greynoise.time, "time", return_value=_NOW):
        greynoise.enrich_findings([finding], config)
    http_get.assert_called_once()
    assert _entries(finding) == [f"{_THIRD_IP}: benign"]
    assert len(caplog.records) == 1
    assert warning in caplog.text


@pytest.mark.parametrize("status", [403, 500, 503, 302])
def test_other_http_errors_stop_run(
    status: int, config: dict[str, Any], http_get: Mock, caplog: pytest.LogCaptureFixture,
) -> None:
    """Unexpected status codes never produce fabricated lookup labels."""
    http_get.side_effect = None
    http_get.return_value = _response(status)
    finding = _finding(_IP, _SECOND_IP)
    greynoise.enrich_findings([finding], config)
    http_get.assert_called_once()
    assert _entries(finding) == []
    assert len(caplog.records) == 1


@pytest.mark.parametrize("error", [requests.exceptions.Timeout, requests.exceptions.ConnectionError])
def test_network_errors_stop_without_disclosing_exception_text(
    error: type[requests.exceptions.RequestException], config: dict[str, Any],
    http_get: Mock, caplog: pytest.LogCaptureFixture,
) -> None:
    """Network failures warn by exception type only and stop subsequent lookups."""
    http_get.side_effect = error(f"key={_KEY}")
    finding = _finding(_IP, _SECOND_IP)
    greynoise.enrich_findings([finding], config)
    http_get.assert_called_once()
    assert _entries(finding) == []
    assert len(caplog.records) == 1
    assert error.__name__ in caplog.text
    assert _KEY not in caplog.text
    assert not Path(config["cache_path"]).exists()


def test_malformed_success_stops_run(
    config: dict[str, Any], http_get: Mock, caplog: pytest.LogCaptureFixture,
) -> None:
    """A broken JSON success body stops outside lookups while reporting can proceed."""
    response = _response()
    response.json.side_effect = ValueError(_KEY)
    http_get.side_effect = None
    http_get.return_value = response
    greynoise.enrich_findings([_finding(_IP, _SECOND_IP)], config)
    http_get.assert_called_once()
    assert len(caplog.records) == 1
    assert _KEY not in caplog.text


def test_key_only_in_header_and_configured_timeout(
    config: dict[str, Any], http_get: Mock, caplog: pytest.LogCaptureFixture,
) -> None:
    """The API key is absent from URLs, cache content, evidence and diagnostics."""
    config["timeout_seconds"] = 1.25
    http_get.side_effect = None
    http_get.return_value = _response(classification="malicious", name="Scanner")
    finding = _finding(_IP)
    with caplog.at_level(logging.DEBUG, logger=greynoise.__name__):
        greynoise.enrich_findings([finding], config)
    http_get.assert_called_once_with(
        "https://api.greynoise.io/v3/community/" + _IP,
        headers={"key": _KEY}, timeout=1.25, allow_redirects=False,
    )
    assert _KEY not in http_get.call_args.args[0]
    assert _KEY not in Path(config["cache_path"]).read_text(encoding="utf-8")
    assert _KEY not in json.dumps(finding)
    assert _KEY not in caplog.text


def test_hostile_name_is_bounded_and_plain_text(
    config: dict[str, Any], http_get: Mock,
) -> None:
    """Outside strings have no raw HTML, newlines or unescaped pipes and are capped."""
    http_get.side_effect = None
    http_get.return_value = _response(
        classification="benign", name="<script>evil</script>|\nScanner " + "x" * 1000,
    )
    finding = _finding(_IP)
    greynoise.enrich_findings([finding], config)
    entry = _entries(finding)[0]
    assert "\\| Scanner" in entry
    assert "\n" not in entry
    assert "<" not in entry and ">" not in entry
    assert "&lt;script&gt;" in entry
    assert entry.endswith("…")
    assert len(entry) < 200


@pytest.mark.parametrize("plain_labels", [False, True])
def test_enrichment_does_not_change_render_evidence(
    plain_labels: bool, config: dict[str, Any], http_get: Mock,
) -> None:
    """The existing prompt and report evidence renderer ignores the outside field."""
    finding = _finding(_IP, actions=["block"], directions=["in"])
    original = render_evidence(finding["evidence"], plain_labels=plain_labels)
    http_get.side_effect = None
    http_get.return_value = _response(classification="malicious")
    greynoise.enrich_findings([finding], config)
    assert _entries(finding)
    assert render_evidence(finding["evidence"], plain_labels=plain_labels) == original


def test_main_helper_passes_only_findings_and_greynoise_config() -> None:
    """The orchestration helper passes the intended findings and opt-in table."""
    import main

    findings = [_finding(_IP)]
    table = {"enabled": True, "api_key": _KEY}
    with patch.object(main.greynoise, "enrich_findings") as enrich:
        main._enrich_greynoise({"greynoise": table}, {"findings": findings})
        enrich.assert_called_once_with(findings, table)
        enrich.reset_mock()
        main._enrich_greynoise({}, {})
        enrich.assert_called_once_with([], None)
