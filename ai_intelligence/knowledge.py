"""Authoritative vulnerability knowledge lookup with cache and provenance.

Separates *facts* from model output: CVE/CWE/KEV/EPSS/OSV records come from
their authoritative services (or a clearly labelled stale cache); ML and LLM
layers may cite them but cannot rewrite them.

No lookup result is invented: when a source is unreachable and no cache entry
exists, the result is ``available=False`` with a machine-readable reason.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional
from urllib.parse import quote, urlsplit

import httpx

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CWE_RE = re.compile(r"^(?:CWE-)?(\d{1,6})$", re.IGNORECASE)
OSV_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CWE_API_BASE = "https://cwe-api.mitre.org/api/v1"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_API_BASE = "https://api.osv.dev/v1"

SOURCE_LICENSES = {
    "nvd": "NVD terms of use; this product uses the NVD API but is not endorsed or certified by the NVD",
    "cwe": "MITRE CWE terms of use; attribution required",
    "cisa_kev": "CISA Known Exploited Vulnerabilities Catalog; attribution required",
    "first_epss": "FIRST EPSS terms of use; attribution required",
    "osv": "OSV data is aggregated from source databases; per-record source licenses apply",
}


@dataclass
class HttpResponse:
    status_code: int
    headers: Dict[str, str]
    payload: Any = None
    text: str = ""


Fetcher = Callable[..., HttpResponse]


class LookupValidationError(ValueError):
    """Raised for malformed identifiers before any network/cache access."""


def _utc_now(epoch: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch or time.time()))


def normalize_cve(value: str) -> str:
    cve = str(value or "").strip().upper()
    if not CVE_RE.match(cve):
        raise LookupValidationError(f"Invalid CVE id: {value!r}")
    return cve


def normalize_cwe(value: str | int) -> str:
    match = CWE_RE.match(str(value or "").strip())
    if not match:
        raise LookupValidationError(f"Invalid CWE id: {value!r}")
    return f"CWE-{int(match.group(1))}"


class JsonCache:
    """Small atomic JSON cache. Keys are hashed; payloads keep provenance."""

    def __init__(self, directory: str | Path, *, max_bytes: int = 64 * 1024 * 1024):
        self.directory = Path(directory)
        self.max_bytes = max_bytes

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / f"{digest}.json"

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        path = self._path(key)
        try:
            if not path.is_file() or path.stat().st_size > self.max_bytes:
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def put(self, key: str, entry: Dict[str, Any]) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self._path(key)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(entry, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)

    def cache_stats(self) -> Dict[str, Any]:
        """Return freshness and size telemetry without reading payload secrets."""
        if not self.directory.is_dir():
            return {"exists": False, "entries": 0, "total_bytes": 0, "newest_fetched_at": None, "oldest_fetched_at": None}
        entries = 0
        total_bytes = 0
        timestamps: list[str] = []
        for path in self.directory.glob("*.json"):
            try:
                size = path.stat().st_size
                total_bytes += size
                entries += 1
                data = json.loads(path.read_text(encoding="utf-8"))
                ts = data.get("fetched_at") if isinstance(data, dict) else None
                if isinstance(ts, str) and ts:
                    timestamps.append(ts)
            except (OSError, ValueError):
                continue
        timestamps.sort()
        return {
            "exists": True,
            "entries": entries,
            "total_bytes": total_bytes,
            "oldest_fetched_at": timestamps[0] if timestamps else None,
            "newest_fetched_at": timestamps[-1] if timestamps else None,
        }


class RateLimiter:
    """Per-host minimum interval; injectable clock/sleep for deterministic tests."""

    def __init__(
        self,
        min_interval_seconds: float = 0.7,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.min_interval = max(0.0, float(min_interval_seconds))
        self.clock = clock
        self.sleep = sleep
        self._last: Dict[str, float] = {}

    def wait(self, url: str) -> float:
        host = urlsplit(url).netloc.lower() or url
        now = self.clock()
        delay = self.min_interval - (now - self._last.get(host, now - self.min_interval))
        if delay > 0:
            self.sleep(delay)
            now = self.clock()
        self._last[host] = now
        return max(0.0, delay)


def default_fetcher(
    method: str,
    url: str,
    *,
    params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 20.0,
    proxy: Optional[str] = None,
) -> HttpResponse:
    request_headers = {
        "Accept": "application/json",
        "User-Agent": "ai-look/0.5 (+authorized AppSec research; direct lookup)",
    }
    if headers:
        request_headers.update(headers)
    client_kwargs: Dict[str, Any] = {
        "timeout": timeout,
        "trust_env": False,
        "follow_redirects": True,
    }
    if proxy:
        client_kwargs["proxy"] = proxy
    with httpx.Client(**client_kwargs) as client:
        response = client.request(
            method, url, params=params, json=json_body, headers=request_headers
        )
    try:
        payload = response.json()
    except ValueError:
        payload = None
    return HttpResponse(
        status_code=response.status_code,
        headers={k.lower(): v for k, v in response.headers.items()},
        payload=payload,
        text=response.text[:2000],
    )


class KnowledgeService:
    """Direct lookup facade used by enrichment, reports, and API."""

    def __init__(
        self,
        cache_dir: str | Path = "data/knowledge-cache",
        *,
        fetcher: Optional[Fetcher] = None,
        ttl_seconds: float = 24 * 3600,
        kev_ttl_seconds: float = 6 * 3600,
        timeout: float = 20.0,
        offline: bool = False,
        min_interval_seconds: float = 0.7,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        rate_limiter: Optional[RateLimiter] = None,
        proxy: Optional[str] = None,
    ):
        self.cache = JsonCache(cache_dir)
        self.fetcher = fetcher or default_fetcher
        self.ttl_seconds = float(ttl_seconds)
        self.kev_ttl_seconds = float(kev_ttl_seconds)
        self.timeout = float(timeout)
        self.offline = bool(offline)
        self.clock = clock
        self.sleep = sleep
        self.rate_limiter = rate_limiter or RateLimiter(
            min_interval_seconds, sleep=sleep
        )
        self.proxy = proxy

    def _result(
        self,
        *,
        source: str,
        identifier: str,
        available: bool,
        facts: Optional[Dict[str, Any]] = None,
        source_url: str = "",
        fetched_at: Optional[str] = None,
        cache_status: str = "miss",
        reason: Optional[str] = None,
        raw: Any = None,
    ) -> Dict[str, Any]:
        return {
            "source": source,
            "identifier": identifier,
            "available": bool(available),
            "facts": facts or {},
            "provenance": {
                "source_url": source_url,
                "fetched_at": fetched_at,
                "cache_status": cache_status,
                "license": SOURCE_LICENSES.get(source, ""),
                "authoritative": True,
            },
            "reason": reason,
            "raw": raw,
        }

    def _fetch_json(
        self,
        *,
        cache_key: str,
        source: str,
        identifier: str,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        ttl: Optional[float] = None,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        ttl = self.ttl_seconds if ttl is None else float(ttl)
        now = self.clock()
        cached = self.cache.get(cache_key)
        if cached and not force_refresh:
            age = now - float(cached.get("fetched_epoch") or 0)
            if age <= ttl:
                return {
                    "ok": True,
                    "payload": cached.get("payload"),
                    "source_url": cached.get("source_url", url),
                    "fetched_at": cached.get("fetched_at"),
                    "cache_status": "fresh",
                }
        if self.offline:
            if cached:
                return {
                    "ok": True,
                    "payload": cached.get("payload"),
                    "source_url": cached.get("source_url", url),
                    "fetched_at": cached.get("fetched_at"),
                    "cache_status": "stale_offline",
                }
            return {"ok": False, "reason": "offline_no_cache", "cache_status": "miss"}

        last_reason = "source_unavailable"
        for attempt in range(2):
            try:
                self.rate_limiter.wait(url)
                response = self.fetcher(
                    method,
                    url,
                    params=params,
                    json_body=json_body,
                    headers=headers,
                    timeout=self.timeout,
                    proxy=self.proxy,
                )
            except Exception as exc:
                last_reason = f"network_error:{type(exc).__name__}"
                break
            if response.status_code == 200 and response.payload is not None:
                fetched_epoch = self.clock()
                entry = {
                    "source": source,
                    "identifier": identifier,
                    "source_url": url,
                    "fetched_at": _utc_now(fetched_epoch),
                    "fetched_epoch": fetched_epoch,
                    "payload": response.payload,
                }
                try:
                    self.cache.put(cache_key, entry)
                except OSError:
                    pass
                return {
                    "ok": True,
                    "payload": response.payload,
                    "source_url": url,
                    "fetched_at": entry["fetched_at"],
                    "cache_status": "network",
                }
            if response.status_code in (429, 503) and attempt == 0:
                retry_after = response.headers.get("retry-after", "")
                try:
                    delay = min(5.0, max(0.0, float(retry_after)))
                except ValueError:
                    delay = 1.0
                last_reason = f"rate_limited_http_{response.status_code}"
                if delay > 0:
                    self.sleep(delay)
                continue
            last_reason = f"http_{response.status_code}"
            break

        if cached:
            return {
                "ok": True,
                "payload": cached.get("payload"),
                "source_url": cached.get("source_url", url),
                "fetched_at": cached.get("fetched_at"),
                "cache_status": "stale_fallback",
                "warning": last_reason,
            }
        return {"ok": False, "reason": last_reason, "cache_status": "miss"}

    def lookup_cve(self, cve_id: str, *, force_refresh: bool = False) -> Dict[str, Any]:
        cve = normalize_cve(cve_id)
        headers = {}
        api_key = os.environ.get("NVD_API_KEY", "").strip()
        if api_key:
            headers["apiKey"] = api_key
        fetched = self._fetch_json(
            cache_key=f"nvd:{cve}",
            source="nvd",
            identifier=cve,
            method="GET",
            url=NVD_CVE_URL,
            params={"cveId": cve},
            headers=headers or None,
            force_refresh=force_refresh,
        )
        if not fetched["ok"]:
            return self._result(
                source="nvd", identifier=cve, available=False,
                source_url=NVD_CVE_URL, reason=fetched["reason"],
            )
        payload = fetched["payload"] or {}
        vulnerabilities = payload.get("vulnerabilities") or []
        if not vulnerabilities:
            return self._result(
                source="nvd", identifier=cve, available=False,
                source_url=fetched["source_url"], fetched_at=fetched["fetched_at"],
                cache_status=fetched["cache_status"], reason="not_found",
            )
        record = (vulnerabilities[0] or {}).get("cve") or {}
        descriptions = record.get("descriptions") or []
        description = next(
            (d.get("value") for d in descriptions if d.get("lang") == "en"),
            descriptions[0].get("value") if descriptions else None,
        )
        cwes = []
        for weakness in record.get("weaknesses") or []:
            for item in weakness.get("description") or []:
                value = str(item.get("value") or "").upper()
                if value.startswith("CWE-") and value not in cwes:
                    cwes.append(value)
        cvss = None
        metrics = record.get("metrics") or {}
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                data = (entries[0] or {}).get("cvssData") or {}
                cvss = {
                    "version": data.get("version"),
                    "base_score": data.get("baseScore"),
                    "base_severity": data.get("baseSeverity")
                    or (entries[0] or {}).get("baseSeverity"),
                    "vector": data.get("vectorString"),
                    "source": (entries[0] or {}).get("source"),
                    "type": (entries[0] or {}).get("type"),
                }
                break
        references = [
            ref.get("url") for ref in (record.get("references") or []) if ref.get("url")
        ][:20]
        facts = {
            "cve_id": record.get("id") or cve,
            "description": description,
            "published": record.get("published"),
            "last_modified": record.get("lastModified"),
            "vuln_status": record.get("vulnStatus"),
            "cwe_ids": cwes,
            "cvss": cvss,
            "references": references,
        }
        return self._result(
            source="nvd", identifier=cve, available=True, facts=facts,
            source_url=fetched["source_url"], fetched_at=fetched["fetched_at"],
            cache_status=fetched["cache_status"],
        )

    def lookup_cwe(self, cwe_id: str | int, *, force_refresh: bool = False) -> Dict[str, Any]:
        cwe = normalize_cwe(cwe_id)
        numeric = cwe.split("-", 1)[1]
        url = f"{CWE_API_BASE}/cwe/weakness/{numeric}"
        fetched = self._fetch_json(
            cache_key=f"cwe:{cwe}", source="cwe", identifier=cwe,
            method="GET", url=url, force_refresh=force_refresh,
        )
        if not fetched["ok"]:
            return self._result(
                source="cwe", identifier=cwe, available=False,
                source_url=url, reason=fetched["reason"],
            )
        payload = fetched["payload"] or {}
        record = payload
        for key in ("Weaknesses", "weaknesses", "data", "result"):
            value = record.get(key) if isinstance(record, dict) else None
            if isinstance(value, list) and value:
                record = value[0]
                break
            if isinstance(value, dict):
                record = value
                break
        if not isinstance(record, dict) or not record:
            return self._result(
                source="cwe", identifier=cwe, available=False,
                source_url=fetched["source_url"], fetched_at=fetched["fetched_at"],
                cache_status=fetched["cache_status"], reason="not_found",
            )

        def pick(*names: str) -> Any:
            for name in names:
                if record.get(name) not in (None, "", []):
                    return record.get(name)
            return None

        def flatten_text(value: Any, limit: int = 12) -> list[str]:
            out: list[str] = []
            if isinstance(value, str):
                out.append(value)
            elif isinstance(value, dict):
                for key in ("Description", "description", "Text", "text", "Name", "name"):
                    if isinstance(value.get(key), str):
                        out.append(value[key])
                for nested in value.values():
                    if isinstance(nested, (dict, list)):
                        out.extend(flatten_text(nested, limit))
            elif isinstance(value, list):
                for item in value:
                    out.extend(flatten_text(item, limit))
            return list(dict.fromkeys(x.strip() for x in out if x and x.strip()))[:limit]

        facts = {
            "cwe_id": cwe,
            "name": pick("Name", "name", "Title", "title"),
            "description": pick("Description", "description", "ExtendedDescription"),
            "likelihood_of_exploit": pick("LikelihoodOfExploit", "likelihood_of_exploit"),
            "common_consequences": flatten_text(pick("CommonConsequences", "common_consequences")),
            "potential_mitigations": flatten_text(pick("PotentialMitigations", "potential_mitigations", "Mitigations")),
            "detection_methods": flatten_text(pick("DetectionMethods", "detection_methods")),
            "references": flatten_text(pick("References", "references"), limit=20),
        }
        return self._result(
            source="cwe", identifier=cwe, available=True, facts=facts,
            source_url=fetched["source_url"], fetched_at=fetched["fetched_at"],
            cache_status=fetched["cache_status"],
        )

    def lookup_kev(self, cve_id: str, *, force_refresh: bool = False) -> Dict[str, Any]:
        cve = normalize_cve(cve_id)
        fetched = self._fetch_json(
            cache_key="cisa-kev:catalog", source="cisa_kev", identifier=cve,
            method="GET", url=KEV_URL, ttl=self.kev_ttl_seconds,
            force_refresh=force_refresh,
        )
        if not fetched["ok"]:
            return self._result(
                source="cisa_kev", identifier=cve, available=False,
                source_url=KEV_URL, reason=fetched["reason"],
            )
        payload = fetched["payload"] or {}
        entry = next(
            (v for v in payload.get("vulnerabilities") or [] if v.get("cveID") == cve),
            None,
        )
        facts = {
            "cve_id": cve,
            "in_kev": entry is not None,
            "catalog_version": payload.get("catalogVersion"),
            "date_released": payload.get("dateReleased"),
            "entry": entry,
        }
        return self._result(
            source="cisa_kev", identifier=cve, available=True, facts=facts,
            source_url=fetched["source_url"], fetched_at=fetched["fetched_at"],
            cache_status=fetched["cache_status"],
        )

    def lookup_epss(self, cve_id: str, *, force_refresh: bool = False) -> Dict[str, Any]:
        cve = normalize_cve(cve_id)
        fetched = self._fetch_json(
            cache_key=f"epss:{cve}", source="first_epss", identifier=cve,
            method="GET", url=EPSS_URL, params={"cve": cve},
            force_refresh=force_refresh,
        )
        if not fetched["ok"]:
            return self._result(
                source="first_epss", identifier=cve, available=False,
                source_url=EPSS_URL, reason=fetched["reason"],
            )
        rows = (fetched["payload"] or {}).get("data") or []
        if not rows:
            return self._result(
                source="first_epss", identifier=cve, available=False,
                source_url=fetched["source_url"], fetched_at=fetched["fetched_at"],
                cache_status=fetched["cache_status"], reason="not_found",
            )
        row = rows[0]
        facts = {
            "cve_id": row.get("cve") or cve,
            "epss": _to_float(row.get("epss")),
            "percentile": _to_float(row.get("percentile")),
            "date": row.get("date"),
        }
        return self._result(
            source="first_epss", identifier=cve, available=True, facts=facts,
            source_url=fetched["source_url"], fetched_at=fetched["fetched_at"],
            cache_status=fetched["cache_status"],
        )

    def lookup_osv(
        self,
        identifier: Optional[str] = None,
        *,
        package: Optional[str] = None,
        ecosystem: Optional[str] = None,
        version: Optional[str] = None,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        if identifier:
            osv_id = str(identifier).strip()
            if not OSV_ID_RE.match(osv_id):
                raise LookupValidationError(f"Invalid OSV id: {identifier!r}")
            url = f"{OSV_API_BASE}/vulns/{quote(osv_id, safe='')}"
            fetched = self._fetch_json(
                cache_key=f"osv:{osv_id}", source="osv", identifier=osv_id,
                method="GET", url=url, force_refresh=force_refresh,
            )
            label = osv_id
        else:
            if not package or not ecosystem:
                raise LookupValidationError("OSV package lookup requires package and ecosystem")
            label = f"{ecosystem}:{package}@{version or '*'}"
            body: Dict[str, Any] = {"package": {"name": package, "ecosystem": ecosystem}}
            if version:
                body["version"] = version
            url = f"{OSV_API_BASE}/query"
            fetched = self._fetch_json(
                cache_key=f"osv-query:{label}", source="osv", identifier=label,
                method="POST", url=url, json_body=body,
                force_refresh=force_refresh,
            )
        if not fetched["ok"]:
            return self._result(
                source="osv", identifier=label, available=False,
                source_url=url, reason=fetched["reason"],
            )
        payload = fetched["payload"] or {}
        vulns = payload.get("vulns") if isinstance(payload, dict) else None
        if vulns is None and isinstance(payload, dict) and payload.get("id"):
            vulns = [payload]
        vulns = vulns or []
        facts = {
            "query": label,
            "vulnerability_count": len(vulns),
            "vulnerabilities": [
                {
                    "id": v.get("id"),
                    "summary": v.get("summary"),
                    "details": (v.get("details") or "")[:2000] or None,
                    "aliases": v.get("aliases") or [],
                    "published": v.get("published"),
                    "modified": v.get("modified"),
                    "severity": v.get("severity") or [],
                    "affected": v.get("affected") or [],
                    "references": [
                        r.get("url") for r in v.get("references") or [] if r.get("url")
                    ][:20],
                }
                for v in vulns[:50]
            ],
        }
        return self._result(
            source="osv", identifier=label, available=True, facts=facts,
            source_url=fetched["source_url"], fetched_at=fetched["fetched_at"],
            cache_status=fetched["cache_status"],
        )

    def enrich(
        self,
        *,
        cve_ids: Iterable[str] = (),
        cwe_ids: Iterable[str] = (),
        osv_ids: Iterable[str] = (),
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """Enrich authoritative identifiers without mutating caller facts."""
        result: Dict[str, Any] = {"cve": {}, "cwe": {}, "kev": {}, "epss": {}, "osv": {}}
        for raw in list(cve_ids)[:20]:
            cve = normalize_cve(raw)
            result["cve"][cve] = self.lookup_cve(cve, force_refresh=force_refresh)
            result["kev"][cve] = self.lookup_kev(cve, force_refresh=force_refresh)
            result["epss"][cve] = self.lookup_epss(cve, force_refresh=force_refresh)
        for raw in list(cwe_ids)[:20]:
            cwe = normalize_cwe(raw)
            result["cwe"][cwe] = self.lookup_cwe(cwe, force_refresh=force_refresh)
        for raw in list(osv_ids)[:20]:
            result["osv"][str(raw)] = self.lookup_osv(str(raw), force_refresh=force_refresh)
        return result


def _to_float(value: Any) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
