"""Opt-in Threat Intelligence lookups (AbuseIPDB / VirusTotal) with local TTL cache.

Opsec rules enforced here:
- Zero network calls unless the caller explicitly invokes a lookup function.
- Query strings and fragments are stripped from URLs before lookup so tokens
  and tracking parameters never leave your machine.
- Hash-only for attachments (never uploads file bytes).
- Local JSON TTL cache avoids burning free-tier rate limits.
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "tetti" / "intel.json"
DEFAULT_CACHE_PATH = Path.home() / ".cache" / "tetti" / "intel_cache.json"
DEFAULT_TTL_SECONDS = 24 * 60 * 60  # 24 hours
_HTTP_TIMEOUT = 15


def _load_api_keys(config_path: Path = DEFAULT_CONFIG_PATH) -> tuple[str, str]:
    """Return (abuseipdb_key, vt_key), checking env vars first, then ~/.config/tetti/intel.json."""
    file_cfg: dict[str, Any] = {}
    try:
        if config_path.is_file():
            loaded = json.loads(config_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                file_cfg = loaded
    except Exception:
        file_cfg = {}

    abuse_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip() or str(
        file_cfg.get("abuseipdb_api_key", "")
    ).strip()
    vt_key = os.environ.get("VT_API_KEY", "").strip() or str(
        file_cfg.get("vt_api_key", "")
    ).strip()
    return abuse_key, vt_key


@dataclass(frozen=True)
class IntelResult:
    indicator: str
    provider: str
    status: str  # "ok", "cached", "no_key", "not_found", "error"
    summary: str


def strip_url_for_lookup(url: str) -> str:
    """Strip query string and fragment so secrets/tokens are never sent externally."""
    parsed = urllib.parse.urlsplit(url.strip())
    if not parsed.scheme or not parsed.netloc:
        return url.strip()
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _load_cache(cache_path: Path) -> dict[str, dict[str, Any]]:
    if not cache_path.is_file():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_cache(cache_path: Path, data: dict[str, dict[str, Any]]) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass


def _cache_get(
    cache_path: Path, key: str, ttl_seconds: int = DEFAULT_TTL_SECONDS
) -> dict[str, Any] | None:
    data = _load_cache(cache_path)
    entry = data.get(key)
    if not isinstance(entry, dict):
        return None
    ts = float(entry.get("ts", 0))
    if time.time() - ts > ttl_seconds:
        return None
    return entry


def _cache_put(cache_path: Path, key: str, summary: str) -> None:
    data = _load_cache(cache_path)
    data[key] = {"ts": time.time(), "summary": summary}
    _save_cache(cache_path, data)


def _http_get_json(url: str, headers: dict[str, str]) -> dict[str, Any]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_ip(
    ip: str,
    cache_path: Path = DEFAULT_CACHE_PATH,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    config_path: Path = DEFAULT_CONFIG_PATH,
    *,
    use_cache: bool = True,
) -> list[IntelResult]:
    """Query AbuseIPDB and/or VirusTotal for a public IP address (opt-in)."""
    results: list[IntelResult] = []
    abuse_key, vt_key = _load_api_keys(config_path)

    if not abuse_key and not vt_key:
        return [
            IntelResult(
                indicator=ip,
                provider="intel",
                status="no_key",
                summary="Set ABUSEIPDB_API_KEY / VT_API_KEY or ~/.config/tetti/intel.json to enable IP lookups.",
            )
        ]

    if abuse_key:
        key = f"abuseipdb:ip:{ip}"
        cached = _cache_get(cache_path, key, ttl_seconds) if use_cache else None
        if cached:
            results.append(IntelResult(ip, "AbuseIPDB", "cached", f"{cached['summary']} [cached]"))
        else:
            try:
                qs = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": "90"})
                payload = _http_get_json(
                    f"https://api.abuseipdb.com/api/v2/check?{qs}",
                    headers={"Key": abuse_key, "Accept": "application/json"},
                )
                d = payload.get("data") or {}
                score = d.get("abuseConfidenceScore", "?")
                reports = d.get("totalReports", "?")
                country = d.get("countryCode", "?")
                summary = f"score={score}/100, reports={reports}, country={country}"
                _cache_put(cache_path, key, summary)
                results.append(IntelResult(ip, "AbuseIPDB", "ok", summary))
            except urllib.error.HTTPError as exc:
                results.append(IntelResult(ip, "AbuseIPDB", "error", f"HTTP {exc.code}"))
            except Exception as exc:
                results.append(IntelResult(ip, "AbuseIPDB", "error", str(exc)))

    if vt_key:
        key = f"vt:ip:{ip}"
        cached = _cache_get(cache_path, key, ttl_seconds) if use_cache else None
        if cached:
            results.append(IntelResult(ip, "VirusTotal", "cached", f"{cached['summary']} [cached]"))
        else:
            try:
                payload = _http_get_json(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip)}",
                    headers={"x-apikey": vt_key, "Accept": "application/json"},
                )
                stats = ((payload.get("data") or {}).get("attributes") or {}).get(
                    "last_analysis_stats"
                ) or {}
                mal = stats.get("malicious", 0)
                susp = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)
                summary = f"malicious={mal}, suspicious={susp}, harmless={harmless}"
                _cache_put(cache_path, key, summary)
                results.append(IntelResult(ip, "VirusTotal", "ok", summary))
            except urllib.error.HTTPError as exc:
                status = "not_found" if exc.code == 404 else "error"
                results.append(IntelResult(ip, "VirusTotal", status, f"HTTP {exc.code}"))
            except Exception as exc:
                results.append(IntelResult(ip, "VirusTotal", "error", str(exc)))

    return results


def check_url(
    url: str,
    cache_path: Path = DEFAULT_CACHE_PATH,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    config_path: Path = DEFAULT_CONFIG_PATH,
    *,
    use_cache: bool = True,
) -> IntelResult:
    """Query VirusTotal for a URL with query string & fragment stripped first."""
    safe_url = strip_url_for_lookup(url)
    _, vt_key = _load_api_keys(config_path)
    if not vt_key:
        return IntelResult(
            indicator=safe_url,
            provider="VirusTotal",
            status="no_key",
            summary="Set VT_API_KEY or ~/.config/tetti/intel.json to enable URL lookups.",
        )

    key = f"vt:url:{safe_url}"
    cached = _cache_get(cache_path, key, ttl_seconds) if use_cache else None
    if cached:
        return IntelResult(safe_url, "VirusTotal", "cached", f"{cached['summary']} [cached]")

    url_id = base64.urlsafe_b64encode(safe_url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        payload = _http_get_json(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": vt_key, "Accept": "application/json"},
        )
        stats = ((payload.get("data") or {}).get("attributes") or {}).get(
            "last_analysis_stats"
        ) or {}
        mal = stats.get("malicious", 0)
        susp = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        summary = f"malicious={mal}, suspicious={susp}, harmless={harmless}"
        _cache_put(cache_path, key, summary)
        return IntelResult(safe_url, "VirusTotal", "ok", summary)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return IntelResult(safe_url, "VirusTotal", "not_found", "No VT report yet (NOT confirmed safe)")
        return IntelResult(safe_url, "VirusTotal", "error", f"HTTP {exc.code}")
    except Exception as exc:
        return IntelResult(safe_url, "VirusTotal", "error", str(exc))


def check_hash(
    sha256_hex: str,
    cache_path: Path = DEFAULT_CACHE_PATH,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    config_path: Path = DEFAULT_CONFIG_PATH,
    *,
    use_cache: bool = True,
) -> IntelResult:
    """Query VirusTotal by SHA256 hash only (never uploads attachment bytes)."""
    digest = sha256_hex.strip().lower()
    _, vt_key = _load_api_keys(config_path)
    if not vt_key:
        return IntelResult(
            indicator=digest,
            provider="VirusTotal",
            status="no_key",
            summary="Set VT_API_KEY or ~/.config/tetti/intel.json to enable hash lookups.",
        )

    key = f"vt:hash:{digest}"
    cached = _cache_get(cache_path, key, ttl_seconds) if use_cache else None
    if cached:
        return IntelResult(digest, "VirusTotal", "cached", f"{cached['summary']} [cached]")

    try:
        payload = _http_get_json(
            f"https://www.virustotal.com/api/v3/files/{digest}",
            headers={"x-apikey": vt_key, "Accept": "application/json"},
        )
        stats = ((payload.get("data") or {}).get("attributes") or {}).get(
            "last_analysis_stats"
        ) or {}
        mal = stats.get("malicious", 0)
        susp = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        summary = f"malicious={mal}, suspicious={susp}, harmless={harmless}"
        _cache_put(cache_path, key, summary)
        return IntelResult(digest, "VirusTotal", "ok", summary)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return IntelResult(digest, "VirusTotal", "not_found", "Hash not on VT yet (NOT confirmed safe; file NOT uploaded)")
        return IntelResult(digest, "VirusTotal", "error", f"HTTP {exc.code}")
    except Exception as exc:
        return IntelResult(digest, "VirusTotal", "error", str(exc))
