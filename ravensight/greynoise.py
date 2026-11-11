"""Optional GreyNoise Community context for projected firewall source IPs."""

import html
import json
import logging
import math
import time
from pathlib import Path
from typing import Any

import requests

from ravensight.evidence import _classify_ip_scope, _clean, sanitise_cell

logger = logging.getLogger(__name__)

_ENDPOINT = "https://api.greynoise.io/v3/community/"
_CACHE_SECONDS = 24 * 60 * 60


def _options(config: dict[str, Any]) -> dict[str, Any] | None:
    """Validate enabled options without disclosing their values."""
    options = {
        "api_key": config.get("api_key"),
        "max_lookups": config.get("max_lookups", 10),
        "cache_path": config.get("cache_path", "data/greynoise_cache.json"),
        "timeout_seconds": config.get("timeout_seconds", 5),
    }
    for key, value in options.items():
        if key in ("api_key", "cache_path"):
            valid = isinstance(value, str) and bool(value.strip())
        elif key == "max_lookups":
            valid = type(value) is int and value >= 0
        else:
            valid = (
                type(value) in (int, float)
                and value > 0
                and (not isinstance(value, float) or math.isfinite(value))
            )
        if not valid:
            logger.warning("GreyNoise disabled: invalid [greynoise] %s", key)
            return None
    return options


def _read_cache(path: Path, now: float) -> dict[str, dict[str, Any]]:
    """Load valid answers younger than 24 hours, ignoring unusable caches."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError
        cache = {}
        for ip, entry in data.items():
            if not isinstance(entry, dict):
                raise TypeError
            timestamp = entry.get("timestamp")
            if (
                not isinstance(entry.get("answer"), str)
                or not isinstance(timestamp, (int, float))
                or isinstance(timestamp, bool)
                or (isinstance(timestamp, float) and not math.isfinite(timestamp))
            ):
                raise ValueError
            if now - _CACHE_SECONDS < timestamp <= now:
                cache[ip] = entry
        return cache
    except FileNotFoundError:
        return {}
    except (OSError, TypeError, ValueError, UnicodeError) as exc:
        logger.warning("GreyNoise cache ignored (%s)", type(exc).__name__)
        return {}


def _write_cache(path: Path, cache: dict[str, dict[str, Any]]) -> None:
    """Persist answers without allowing a cache failure to interrupt reporting."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
    except (OSError, ValueError, UnicodeError) as exc:
        logger.warning("GreyNoise cache not written (%s)", type(exc).__name__)


def _answer(data: Any) -> str:
    """Render only supplied labels as bounded plain text safe for Markdown."""
    if not isinstance(data, dict):
        raise TypeError
    parts = []
    for key in ("classification", "name"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(html.escape(sanitise_cell(_clean(value)), quote=False))
    return ", ".join(parts)


def _lookup(ip: str, options: dict[str, Any]) -> tuple[str | None, bool]:
    """Fetch one answer and indicate whether further network lookups must stop."""
    try:
        response = requests.get(
            _ENDPOINT + ip,
            headers={"key": options["api_key"]},
            timeout=options["timeout_seconds"],
            allow_redirects=False,
        )
        if response.status_code == 200:
            return _answer(response.json()), False
        if response.status_code == 404:
            return "not observed", False
        if response.status_code == 400:
            return None, False
        if response.status_code == 401:
            logger.warning("GreyNoise stopped: check [greynoise] api_key")
        elif response.status_code == 429:
            logger.warning("GreyNoise stopped: rate limit reached")
        else:
            logger.warning("GreyNoise stopped: HTTP %s", response.status_code)
    except (requests.exceptions.RequestException, TypeError, ValueError) as exc:
        logger.warning("GreyNoise stopped (%s)", type(exc).__name__)
    return None, True


def enrich_findings(findings: list[Any], config: dict[str, Any] | None) -> None:
    """Append outside context to firewall evidence without changing any finding."""
    if config is None:
        return
    if not isinstance(config, dict):
        logger.warning("GreyNoise disabled: invalid [greynoise] table")
        return
    enabled = config.get("enabled", False)
    if enabled is not True:
        if enabled is not False:
            logger.warning("GreyNoise disabled: invalid [greynoise] enabled")
        return
    options = _options(config)
    if options is None:
        return

    firewalls = []
    for finding in findings:
        evidence = finding.get("evidence") if isinstance(finding, dict) else None
        firewall = evidence.get("firewall") if isinstance(evidence, dict) else None
        if isinstance(firewall, dict):
            sources = firewall.get("external_sources")
            if not isinstance(sources, list):
                sources = firewall.get("sources")
            if isinstance(sources, list):
                firewalls.append((firewall, sources))
    if not firewalls:
        logger.info(
            "GreyNoise: %d public source(s) considered (up to 10 per finding), "
            "%d looked up, %d from cache", 0, 0, 0,
        )
        return

    path = Path(options["cache_path"])
    now = time.time()
    cache = _read_cache(path, now)
    answers: dict[str, str | None] = {}
    lookups = 0
    cache_hits = 0
    stopped = False
    warned_invalid_ip = False
    dirty = False
    for firewall, sources in firewalls:
        entries = []
        for ip in sources:
            if not isinstance(ip, str) or _classify_ip_scope(ip) != "external":
                continue
            if ip not in answers:
                if ip in cache:
                    answers[ip] = cache[ip]["answer"]
                    cache_hits += 1
                elif stopped or lookups >= options["max_lookups"]:
                    answers[ip] = None
                else:
                    lookups += 1
                    answer, stopped = _lookup(ip, options)
                    answers[ip] = answer
                    if answer is not None:
                        cache[ip] = {"answer": answer, "timestamp": time.time()}
                        dirty = True
                    elif not stopped and not warned_invalid_ip:
                        logger.warning("GreyNoise skipped an unsupported or unroutable source IP")
                        warned_invalid_ip = True
            answer = answers[ip]
            if answer is not None:
                entry = f"{ip}: {answer}" if answer else ip
                if entry not in entries:
                    entries.append(entry)
        if entries:
            firewall["greynoise"] = entries
    if dirty:
        _write_cache(path, cache)
    logger.info(
        "GreyNoise: %d public source(s) considered (up to 10 per finding), "
        "%d looked up, %d from cache", len(answers), lookups, cache_hits,
    )
