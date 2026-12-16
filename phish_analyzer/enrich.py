"""Optional threat-intel lookups for hashes, IPs, and URLs.

Only runs when --enrich is passed.
- Sends hashes, IPs, and URLs only — never raw files or email bodies.
- Reads API keys from environment variables or a local .env file.
- Caches responses locally in .cache/ti_cache.json so free-tier quotas last.
- If no keys are set (or network is unavailable), it skips cleanly.
"""

import base64
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import Finding
from .urls import defang

DEFAULT_CACHE_PATH = Path(".cache/ti_cache.json")
CACHE_TTL_SECONDS = 24 * 60 * 60  # reuse cached lookups for 24 hours


@dataclass
class EnrichmentResult:
    enabled: bool = False
    providers_used: list[str] = field(default_factory=list)
    providers_skipped: list[str] = field(default_factory=list)
    lookups: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def load_env_file(env_path: Path = Path(".env")) -> None:
    """Load simple KEY=VALUE lines from .env without overriding real env vars."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _load_cache(cache_path: Path) -> dict:
    if not cache_path.is_file():
        return {}
    try:
        return json.loads(cache_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def _save_cache(cache_path: Path, cache: dict) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except OSError:
        pass


def _http_json(
    url: str,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: int = 8,
) -> dict | None:
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError):
        return None


def _cached_lookup(
    cache: dict,
    cache_key: str,
    fetch_fn,
) -> tuple[dict | None, bool]:
    entry = cache.get(cache_key)
    now = time.time()
    if entry and (now - entry.get("saved_at", 0) < CACHE_TTL_SECONDS):
        return entry.get("data"), True
    data = fetch_fn()
    if data is not None:
        cache[cache_key] = {"saved_at": now, "data": data}
    return data, False


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _vt_lookup(api_key: str, ioc_type: str, value: str, cache: dict) -> tuple[dict | None, bool]:
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    if ioc_type == "sha256":
        endpoint = f"https://www.virustotal.com/api/v3/files/{urllib.parse.quote(value)}"
    elif ioc_type == "ip":
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(value)}"
    elif ioc_type == "url":
        endpoint = f"https://www.virustotal.com/api/v3/urls/{_vt_url_id(value)}"
    else:
        return None, False

    def fetch() -> dict | None:
        body = _http_json(endpoint, headers=headers)
        if not body or "data" not in body:
            return None
        stats = body["data"].get("attributes", {}).get("last_analysis_stats", {})
        return {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
        }

    return _cached_lookup(cache, f"vt:{ioc_type}:{value}", fetch)


def _abuseipdb_lookup(api_key: str, ip: str, cache: dict) -> tuple[dict | None, bool]:
    headers = {"Key": api_key, "Accept": "application/json"}
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": "90"})
    endpoint = f"https://api.abuseipdb.com/api/v2/check?{query}"

    def fetch() -> dict | None:
        body = _http_json(endpoint, headers=headers)
        if not body or "data" not in body:
            return None
        info = body["data"]
        return {
            "abuse_confidence": int(info.get("abuseConfidenceScore", 0)),
            "total_reports": int(info.get("totalReports", 0)),
            "country": info.get("countryCode", ""),
        }

    return _cached_lookup(cache, f"abuseipdb:ip:{ip}", fetch)


def _urlhaus_lookup(auth_key: str, url: str, cache: dict) -> tuple[dict | None, bool]:
    headers = {"Auth-Key": auth_key, "Accept": "application/json"}
    payload = urllib.parse.urlencode({"url": url}).encode("utf-8")
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"

    def fetch() -> dict | None:
        body = _http_json(endpoint, headers=headers, data=payload)
        if not body:
            return None
        return {
            "query_status": body.get("query_status", ""),
            "url_status": body.get("url_status", ""),
            "threat": body.get("threat", ""),
        }

    return _cached_lookup(cache, f"urlhaus:url:{url}", fetch)


def enrich_iocs(
    ips: list[str],
    urls: list[str],
    sha256_hashes: list[str],
    cache_path: Path = DEFAULT_CACHE_PATH,
    env_path: Path = Path(".env"),
) -> EnrichmentResult:
    """Check extracted IOCs against any configured threat-intel providers."""
    load_env_file(env_path)
    result = EnrichmentResult(enabled=True)

    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    urlhaus_key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()

    if vt_key:
        result.providers_used.append("VirusTotal")
    else:
        result.providers_skipped.append("VirusTotal (VIRUSTOTAL_API_KEY not set)")

    if abuse_key:
        result.providers_used.append("AbuseIPDB")
    else:
        result.providers_skipped.append("AbuseIPDB (ABUSEIPDB_API_KEY not set)")

    if urlhaus_key:
        result.providers_used.append("URLhaus")
    else:
        result.providers_skipped.append("URLhaus (URLHAUS_AUTH_KEY not set)")

    if not result.providers_used:
        result.notes.append("No API keys configured; ran offline checks only.")
        return result

    cache = _load_cache(cache_path)
    # Limit per-email lookups so one noisy newsletter cannot drain free quotas
    ips = ips[:3]
    urls = urls[:3]
    sha256_hashes = sha256_hashes[:3]

    vt_flagged = False
    abuse_flagged = False
    urlhaus_flagged = False

    if vt_key:
        for ioc_type, values in (("sha256", sha256_hashes), ("ip", ips), ("url", urls)):
            for value in values:
                data, from_cache = _vt_lookup(vt_key, ioc_type, value, cache)
                if data is None:
                    result.notes.append(f"VirusTotal lookup unavailable for {ioc_type}.")
                    continue
                result.lookups.append(
                    {"provider": "VirusTotal", "type": ioc_type, "value": value, "cached": from_cache, "result": data}
                )
                if data["malicious"] >= 2 and not vt_flagged:
                    vt_flagged = True
                    safe_val = defang(value) if ioc_type in {"ip", "url"} else value
                    result.findings.append(
                        Finding(
                            rule_id="TI-001",
                            category="Threat Intel",
                            title=f"VirusTotal flagged {ioc_type} as malicious",
                            severity="high",
                            points=35,
                            evidence=f"{ioc_type}={safe_val[:64]} | malicious={data['malicious']}, suspicious={data['suspicious']}",
                            explanation="Multiple security engines in VirusTotal reported this indicator as malicious.",
                            mitre="T1566",
                        )
                    )

    if abuse_key:
        for ip in ips:
            data, from_cache = _abuseipdb_lookup(abuse_key, ip, cache)
            if data is None:
                result.notes.append("AbuseIPDB lookup unavailable for IP.")
                continue
            result.lookups.append(
                {"provider": "AbuseIPDB", "type": "ip", "value": ip, "cached": from_cache, "result": data}
            )
            if data["abuse_confidence"] >= 50 and not abuse_flagged:
                abuse_flagged = True
                result.findings.append(
                    Finding(
                        rule_id="TI-002",
                        category="Threat Intel",
                        title="AbuseIPDB reports high abuse confidence for sender IP",
                        severity="high",
                        points=25,
                        evidence=f"ip={defang(ip)} | score={data['abuse_confidence']}% | reports={data['total_reports']}",
                        explanation="Other defenders have repeatedly reported malicious traffic from this IP address.",
                        mitre="T1566",
                    )
                )

    if urlhaus_key:
        for url in urls:
            data, from_cache = _urlhaus_lookup(urlhaus_key, url, cache)
            if data is None:
                result.notes.append("URLhaus lookup unavailable for URL.")
                continue
            result.lookups.append(
                {"provider": "URLhaus", "type": "url", "value": url, "cached": from_cache, "result": data}
            )
            if data.get("query_status") == "ok" and not urlhaus_flagged:
                urlhaus_flagged = True
                result.findings.append(
                    Finding(
                        rule_id="TI-003",
                        category="Threat Intel",
                        title="URLhaus lists extracted URL as malware distribution",
                        severity="high",
                        points=35,
                        evidence=f"url={defang(url)[:64]} | status={data.get('url_status')} | threat={data.get('threat')}",
                        explanation="The URL matches a known malware-hosting entry in abuse.ch URLhaus.",
                        mitre="T1566.002",
                    )
                )

    _save_cache(cache_path, cache)
    return result
