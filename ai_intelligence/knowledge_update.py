"""Incremental authoritative-knowledge updater for the local RAG index.

Operator-triggered ONLY (never runs silent background updates):
- official feeds only, with provenance/license on every document;
- incremental watermarks, deduplication, and quarantine;
- candidate index validation before atomic publish;
- previous index retained for rollback;
- feed text is untrusted data, never an instruction or a finding fact.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence
from urllib.parse import quote

from .knowledge import (
    CWE_API_BASE,
    EPSS_URL,
    KEV_URL,
    NVD_CVE_URL,
    OSV_API_BASE,
    SOURCE_LICENSES,
    Fetcher,
    RateLimiter,
    default_fetcher,
)
from .rag import RagIndex, benchmark_rag, seed_documents
from .security import detect_prompt_injection

SUPPORTED_SOURCES = ("nvd", "kev", "epss", "osv", "cwe")
_SOURCE_ORDER = {name: idx for idx, name in enumerate(SUPPORTED_SOURCES)}
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CWE_RE = re.compile(r"^CWE-\d{1,6}$", re.IGNORECASE)


def _utc_now(epoch: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch or time.time()))


def _parse_time(value: Any) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(str(value)[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_document(doc: Dict[str, Any]) -> str:
    material = json.dumps(
        {key: doc.get(key) for key in ("id", "title", "source", "license", "url", "text", "updated_at")},
        sort_keys=True, ensure_ascii=False,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _flatten(value: Any, limit: int = 16) -> List[str]:
    out: List[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for key in ("Description", "description", "Text", "text", "Name", "name", "value"):
            if isinstance(value.get(key), str):
                out.append(value[key])
        for nested in value.values():
            if isinstance(nested, (dict, list)):
                out.extend(_flatten(nested, limit))
    elif isinstance(value, list):
        for item in value:
            out.extend(_flatten(item, limit))
    return list(dict.fromkeys(x.strip() for x in out if x and x.strip()))[:limit]


class KnowledgeUpdater:
    def __init__(
        self,
        *,
        index_path: str | Path = "data/rag-index.json",
        update_dir: str | Path = "data/knowledge-updates",
        fetcher: Optional[Fetcher] = None,
        base_documents: Optional[Iterable[Dict[str, Any]]] = None,
        timeout: float = 20.0,
        proxy: Optional[str] = None,
        min_interval_seconds: float = 0.7,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        validator: Optional[Callable[[RagIndex], Dict[str, Any]]] = None,
    ):
        self.index_path = Path(index_path)
        self.update_dir = Path(update_dir)
        self.state_path = self.update_dir / "state.json"
        self.documents_path = self.update_dir / "documents.jsonl"
        self.quarantine_path = self.update_dir / "quarantine.jsonl"
        self.manifest_path = self.update_dir / "manifest.json"
        self.fetcher = fetcher or default_fetcher
        self.base_documents = list(base_documents) if base_documents is not None else seed_documents()
        self.timeout = float(timeout)
        self.proxy = proxy
        self.clock = clock
        self.sleep = sleep
        self.rate_limiter = RateLimiter(min_interval_seconds, sleep=sleep)
        self.validator = validator

    def _load_state(self) -> Dict[str, Any]:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _load_documents(self) -> Dict[str, Dict[str, Any]]:
        documents: Dict[str, Dict[str, Any]] = {}
        try:
            lines = self.documents_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return documents
        for line in lines:
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if isinstance(doc, dict) and doc.get("id"):
                documents[str(doc["id"])] = doc
        return documents

    @staticmethod
    def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)

    @staticmethod
    def _atomic_write_jsonl(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        tmp.replace(path)

    def _previous_path(self) -> Path:
        return self.index_path.with_suffix(self.index_path.suffix + ".previous")

    def status(self) -> Dict[str, Any]:
        state = self._load_state()
        documents = self._load_documents()
        index_info: Dict[str, Any] = {
            "path": str(self.index_path),
            "exists": self.index_path.is_file(),
            "bytes": self.index_path.stat().st_size if self.index_path.is_file() else 0,
            "previous_exists": self._previous_path().is_file(),
        }
        if self.index_path.is_file():
            try:
                index = RagIndex.load(self.index_path)
                index_info.update({
                    "version": index.VERSION,
                    "index_sha256": index.data.get("index_sha256"),
                    "documents": index.data["document_count"],
                    "chunks": index.data["chunk_count"],
                    "sources": index.data["sources"],
                    "created_at": index.data.get("created_at"),
                })
            except Exception as exc:
                index_info["error"] = type(exc).__name__
        return {
            "available": True,
            "operator_triggered_only": True,
            "auto_update_enabled": False,
            "update_dir": str(self.update_dir),
            "stored_documents": len(documents),
            "sources": state.get("sources") or {},
            "last_run": state.get("last_run"),
            "index": index_info,
            "manifest_exists": self.manifest_path.is_file(),
        }

    def rollback(self) -> Dict[str, Any]:
        previous = self._previous_path()
        if not previous.is_file():
            return {"rolled_back": False, "reason": "no_previous_index"}
        RagIndex.load(previous)
        current_tmp = self.index_path.with_suffix(self.index_path.suffix + ".rollback-current")
        if self.index_path.is_file():
            shutil.copy2(self.index_path, current_tmp)
        previous.replace(self.index_path)
        if current_tmp.is_file():
            current_tmp.replace(previous)
        return {"rolled_back": True, "index": str(self.index_path), "status": self.status()}

    def _fetch_json(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        last_reason = "source_unavailable"
        for attempt in range(2):
            try:
                self.rate_limiter.wait(url)
                response = self.fetcher(
                    method, url, params=params, json_body=json_body,
                    headers=headers, timeout=self.timeout, proxy=self.proxy,
                )
            except Exception as exc:
                return {"ok": False, "reason": f"network_error:{type(exc).__name__}"}
            if response.status_code == 200 and response.payload is not None:
                return {"ok": True, "payload": response.payload, "source_url": url}
            if response.status_code in (429, 503) and attempt == 0:
                retry_after = (response.headers or {}).get("retry-after", "")
                try:
                    delay = min(5.0, max(0.0, float(retry_after)))
                except (TypeError, ValueError):
                    delay = 1.0
                last_reason = f"rate_limited_http_{response.status_code}"
                if delay:
                    self.sleep(delay)
                continue
            last_reason = f"http_{response.status_code}"
            break
        return {"ok": False, "reason": last_reason}

    @staticmethod
    def _doc(
        *, doc_id: str, title: str, source: str, license_name: str,
        url: str, text: str, updated_at: Optional[str], metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        doc = {
            "id": doc_id,
            "title": str(title or doc_id)[:300],
            "source": source,
            "license": license_name,
            "url": str(url or "")[:1000],
            "text": re.sub(r"\s+", " ", str(text or "")).strip()[:20000],
            "updated_at": updated_at,
            "metadata": metadata,
            "cwe_ids": list(metadata.get("cwe_ids") or ([metadata["cwe_id"]] if metadata.get("cwe_id") else [])),
            "untrusted": True,
            "injection_flags": detect_prompt_injection(text or ""),
        }
        doc["content_hash"] = _hash_document(doc)
        return doc

    def _fetch_nvd(self, watermark: Optional[str], limit: int) -> Dict[str, Any]:
        end = datetime.fromtimestamp(self.clock(), tz=timezone.utc)
        start = _parse_time(watermark) or (end - timedelta(days=7))
        if end - start > timedelta(days=120):
            start = end - timedelta(days=120)
        headers = {}
        api_key = os.environ.get("NVD_API_KEY", "").strip()
        if api_key:
            headers["apiKey"] = api_key
        fetched = self._fetch_json(
            "GET", NVD_CVE_URL,
            params={
                "lastModStartDate": _iso(start),
                "lastModEndDate": _iso(end),
                "resultsPerPage": max(1, min(2000, limit)),
                "startIndex": 0,
            },
            headers=headers or None,
        )
        if not fetched["ok"]:
            return fetched
        docs, quarantine = [], []
        for wrapper in (fetched["payload"].get("vulnerabilities") or [])[:limit]:
            record = (wrapper or {}).get("cve") or {}
            cve_id = str(record.get("id") or "").upper()
            descriptions = record.get("descriptions") or []
            description = next(
                (d.get("value") for d in descriptions if d.get("lang") == "en"),
                descriptions[0].get("value") if descriptions else "",
            )
            if not _CVE_RE.match(cve_id) or not description:
                quarantine.append({"source": "nvd", "identifier": cve_id or None, "reason": "missing_id_or_description"})
                continue
            cwes = []
            for weakness in record.get("weaknesses") or []:
                for item in weakness.get("description") or []:
                    value = str(item.get("value") or "").upper()
                    if _CWE_RE.match(value) and value not in cwes:
                        cwes.append(value)
            refs = [r.get("url") for r in record.get("references") or [] if r.get("url")][:10]
            docs.append(self._doc(
                doc_id=f"nvd:{cve_id}", title=f"{cve_id} NVD vulnerability record",
                source="nvd", license_name=SOURCE_LICENSES["nvd"],
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                text=f"{cve_id}. {description} Weaknesses: {', '.join(cwes)}. Status: {record.get('vulnStatus')}. References: {' '.join(refs)}",
                updated_at=record.get("lastModified") or record.get("published"),
                metadata={"cve_id": cve_id, "cwe_ids": cwes, "published": record.get("published")},
            ))
        return {"ok": True, "documents": docs, "quarantine": quarantine, "watermark": _iso(end)}

    def _fetch_kev(self, watermark: Optional[str], limit: int) -> Dict[str, Any]:
        fetched = self._fetch_json("GET", KEV_URL)
        if not fetched["ok"]:
            return fetched
        payload = fetched["payload"] or {}
        entries = list(payload.get("vulnerabilities") or [])
        watermark_dt = _parse_time(watermark)
        if watermark_dt:
            entries = [
                e for e in entries
                if (_parse_time(e.get("dateAdded")) or datetime.min.replace(tzinfo=timezone.utc)) > watermark_dt
            ]
        entries.sort(key=lambda e: str(e.get("dateAdded") or ""), reverse=True)
        docs, quarantine = [], []
        for entry in entries[:limit]:
            cve_id = str(entry.get("cveID") or "").upper()
            if not _CVE_RE.match(cve_id):
                quarantine.append({"source": "cisa_kev", "identifier": cve_id or None, "reason": "invalid_cve_id"})
                continue
            text = (
                f"{cve_id} is in CISA Known Exploited Vulnerabilities. "
                f"Vendor/project: {entry.get('vendorProject')}. Product: {entry.get('product')}. "
                f"Vulnerability: {entry.get('vulnerabilityName')}. {entry.get('shortDescription')} "
                f"Required action: {entry.get('requiredAction')} Date added: {entry.get('dateAdded')}. "
                f"Due date: {entry.get('dueDate')}. Ransomware use: {entry.get('knownRansomwareCampaignUse')}."
            )
            docs.append(self._doc(
                doc_id=f"cisa-kev:{cve_id}", title=f"{cve_id} CISA KEV entry",
                source="cisa_kev", license_name=SOURCE_LICENSES["cisa_kev"],
                url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                text=text, updated_at=entry.get("dateAdded"),
                metadata={"cve_id": cve_id, "catalog_version": payload.get("catalogVersion")},
            ))
        newest = max((str(e.get("dateAdded")) for e in entries if e.get("dateAdded")), default=watermark)
        return {"ok": True, "documents": docs, "quarantine": quarantine, "watermark": newest}

    def _fetch_epss(self, cve_ids: Sequence[str], limit: int) -> Dict[str, Any]:
        ids = [cve for cve in dict.fromkeys(cve_ids) if _CVE_RE.match(cve)][:limit]
        if not ids:
            return {"ok": True, "documents": [], "quarantine": [], "skipped": "no_cve_ids_in_batch"}
        docs, quarantine, errors = [], [], []
        for cve_id in ids:
            fetched = self._fetch_json("GET", EPSS_URL, params={"cve": cve_id})
            if not fetched["ok"]:
                errors.append({"identifier": cve_id, "reason": fetched["reason"]})
                continue
            rows = (fetched["payload"] or {}).get("data") or []
            if not rows:
                quarantine.append({"source": "first_epss", "identifier": cve_id, "reason": "not_found"})
                continue
            row = rows[0]
            docs.append(self._doc(
                doc_id=f"first-epss:{cve_id}", title=f"{cve_id} FIRST EPSS score",
                source="first_epss", license_name=SOURCE_LICENSES["first_epss"],
                url="https://www.first.org/epss/",
                text=(
                    f"{cve_id} EPSS probability {row.get('epss')} and percentile "
                    f"{row.get('percentile')} on {row.get('date')}. EPSS estimates exploitation "
                    "probability and is separate from CVSS severity and deterministic confirmation."
                ),
                updated_at=row.get("date"), metadata={"cve_id": cve_id},
            ))
        if errors and not docs:
            return {"ok": False, "reason": errors[0]["reason"], "errors": errors}
        return {"ok": True, "documents": docs, "quarantine": quarantine, "errors": errors}

    def _fetch_osv(self, identifiers: Sequence[str], limit: int) -> Dict[str, Any]:
        ids = [str(x).strip() for x in dict.fromkeys(identifiers) if str(x).strip()][:limit]
        if not ids:
            return {"ok": True, "documents": [], "quarantine": [], "skipped": "no_ids_in_batch"}
        docs, quarantine, errors = [], [], []
        for identifier in ids:
            url = f"{OSV_API_BASE}/vulns/{quote(identifier, safe='')}"
            fetched = self._fetch_json("GET", url)
            if not fetched["ok"]:
                if fetched["reason"] == "http_404":
                    quarantine.append({"source": "osv", "identifier": identifier, "reason": "not_found"})
                else:
                    errors.append({"identifier": identifier, "reason": fetched["reason"]})
                continue
            record = fetched["payload"] or {}
            osv_id = str(record.get("id") or identifier)
            summary = str(record.get("summary") or "")
            details = str(record.get("details") or "")
            if not summary and not details:
                quarantine.append({"source": "osv", "identifier": identifier, "reason": "missing_summary_details"})
                continue
            aliases = [str(x) for x in record.get("aliases") or []]
            docs.append(self._doc(
                doc_id=f"osv:{osv_id}", title=f"{osv_id} OSV advisory",
                source="osv", license_name=SOURCE_LICENSES["osv"],
                url=f"https://osv.dev/vulnerability/{quote(osv_id, safe='')}",
                text=f"{osv_id}. Aliases: {', '.join(aliases)}. {summary} {details}",
                updated_at=record.get("modified") or record.get("published"),
                metadata={"osv_id": osv_id, "aliases": aliases},
            ))
        if errors and not docs and not quarantine:
            return {"ok": False, "reason": errors[0]["reason"], "errors": errors}
        return {"ok": True, "documents": docs, "quarantine": quarantine, "errors": errors}

    def _fetch_cwe(self, cwe_ids: Sequence[str], limit: int) -> Dict[str, Any]:
        ids = [cwe.upper() for cwe in dict.fromkeys(cwe_ids) if _CWE_RE.match(str(cwe))][:limit]
        if not ids:
            ids = ["CWE-79", "CWE-89", "CWE-918", "CWE-22", "CWE-78"][:limit]
        docs, quarantine, errors = [], [], []
        for cwe_id in ids:
            numeric = cwe_id.split("-", 1)[1]
            url = f"{CWE_API_BASE}/cwe/weakness/{numeric}"
            fetched = self._fetch_json("GET", url)
            if not fetched["ok"]:
                errors.append({"identifier": cwe_id, "reason": fetched["reason"]})
                continue
            record = fetched["payload"] or {}
            for key in ("Weaknesses", "weaknesses", "data", "result"):
                value = record.get(key) if isinstance(record, dict) else None
                if isinstance(value, list) and value:
                    record = value[0]
                    break
                if isinstance(value, dict):
                    record = value
                    break
            if not isinstance(record, dict) or not record:
                quarantine.append({"source": "cwe", "identifier": cwe_id, "reason": "empty_record"})
                continue
            name = record.get("Name") or record.get("name") or cwe_id
            description = record.get("Description") or record.get("description") or ""
            mitigations = _flatten(record.get("PotentialMitigations") or record.get("Mitigations"))
            consequences = _flatten(record.get("CommonConsequences"))
            detection = _flatten(record.get("DetectionMethods"))
            text = (
                f"{cwe_id} {name}. {description} Consequences: {' '.join(consequences)} "
                f"Mitigations: {' '.join(mitigations)} Detection: {' '.join(detection)}"
            ).strip()
            if len(text) < 40:
                quarantine.append({"source": "cwe", "identifier": cwe_id, "reason": "insufficient_text"})
                continue
            docs.append(self._doc(
                doc_id=f"cwe:{cwe_id}", title=f"{cwe_id} {name}",
                source="cwe", license_name=SOURCE_LICENSES["cwe"],
                url=f"https://cwe.mitre.org/data/definitions/{numeric}.html",
                text=text, updated_at=_utc_now(self.clock()),
                metadata={"cwe_id": cwe_id},
            ))
        if errors and not docs:
            return {"ok": False, "reason": errors[0]["reason"], "errors": errors}
        return {"ok": True, "documents": docs, "quarantine": quarantine, "errors": errors}

    def _validate_candidate(self, index: RagIndex) -> Dict[str, Any]:
        if self.validator:
            return self.validator(index)
        benchmark = benchmark_rag(index, top_k=5)
        winner = benchmark["methods"][benchmark["winner"]]
        smoke = index.search("SQL injection parameterized queries remediation", top_k=5)
        valid = bool(smoke["results"]) and winner["recall_at_k"] >= 0.8
        return {
            "valid": valid,
            "benchmark_winner": benchmark["winner"],
            "recall_at_5": winner["recall_at_k"],
            "mrr": winner["mrr"],
            "ndcg_at_5": winner["ndcg_at_k"],
            "smoke_results": len(smoke["results"]),
        }

    def _publish(self, candidate: RagIndex) -> Dict[str, Any]:
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        candidate_path = self.index_path.with_suffix(self.index_path.suffix + ".candidate")
        summary = candidate.save(candidate_path)
        RagIndex.load(candidate_path)
        previous = self._previous_path()
        if self.index_path.is_file():
            previous_tmp = previous.with_suffix(previous.suffix + ".tmp")
            shutil.copy2(self.index_path, previous_tmp)
            previous_tmp.replace(previous)
        candidate_path.replace(self.index_path)
        summary["path"] = str(self.index_path)
        summary["previous_path"] = str(previous) if previous.is_file() else None
        return summary

    def update(
        self,
        *,
        sources: Sequence[str] = SUPPORTED_SOURCES,
        limit_per_source: int = 100,
        offline: bool = False,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        requested = [str(s).lower() for s in sources]
        unknown = sorted(set(requested) - set(SUPPORTED_SOURCES))
        if unknown:
            raise ValueError(f"Unknown knowledge sources: {', '.join(unknown)}")
        ordered = sorted(dict.fromkeys(requested), key=lambda s: _SOURCE_ORDER[s])
        limit = max(1, min(2000, int(limit_per_source)))
        state = self._load_state()
        source_state: Dict[str, Any] = dict(state.get("sources") or {})
        stored = self._load_documents()
        started_at = _utc_now(self.clock())
        if offline:
            return {
                "ok": False, "offline": True, "published": False,
                "reason": "offline_mode", "sources": {}, "status": self.status(),
            }

        fetched_docs: List[Dict[str, Any]] = []
        quarantine: List[Dict[str, Any]] = []
        source_results: Dict[str, Any] = {}
        batch_cves: List[str] = []
        batch_cwes: List[str] = []

        for source in ordered:
            watermark = (source_state.get(source) or {}).get("watermark")
            if source == "nvd":
                result = self._fetch_nvd(watermark, limit)
            elif source == "kev":
                result = self._fetch_kev(watermark, limit)
            elif source == "epss":
                result = self._fetch_epss(batch_cves, limit)
            elif source == "osv":
                result = self._fetch_osv(batch_cves, limit)
            else:
                result = self._fetch_cwe(batch_cwes, limit)
            docs = result.get("documents") or []
            source_results[source] = {
                "ok": bool(result.get("ok")),
                "fetched": len(docs),
                "quarantined": len(result.get("quarantine") or []),
                "reason": result.get("reason"),
                "skipped": result.get("skipped"),
                "errors": result.get("errors") or [],
                "watermark_before": watermark,
                "watermark_after": result.get("watermark") or watermark,
            }
            if result.get("ok"):
                fetched_docs.extend(docs)
                quarantine.extend(result.get("quarantine") or [])
                for doc in docs:
                    metadata = doc.get("metadata") or {}
                    if metadata.get("cve_id"):
                        batch_cves.append(str(metadata["cve_id"]))
                    for cwe_id in metadata.get("cwe_ids") or []:
                        batch_cwes.append(str(cwe_id))
                    if metadata.get("cwe_id"):
                        batch_cwes.append(str(metadata["cwe_id"]))

        added = updated = unchanged = 0
        merged = dict(stored)
        for doc in fetched_docs:
            doc_id = str(doc.get("id") or "")
            if not doc_id or not doc.get("title") or not doc.get("text") or not doc.get("license"):
                quarantine.append({
                    "source": doc.get("source"), "identifier": doc_id or None,
                    "reason": "missing_required_provenance_or_text",
                })
                continue
            existing = merged.get(doc_id)
            if existing is None:
                added += 1
            elif existing.get("content_hash") != doc.get("content_hash"):
                updated += 1
            else:
                unchanged += 1
                continue
            merged[doc_id] = doc

        candidate_docs = list(self.base_documents) + [merged[key] for key in sorted(merged)]
        any_source_ok = any(result["ok"] for result in source_results.values())
        if not any_source_ok:
            candidate = None
            validation = {"valid": False, "reason": "all_sources_failed"}
        else:
            try:
                candidate = RagIndex.build(candidate_docs)
                validation = self._validate_candidate(candidate)
            except Exception as exc:
                validation = {"valid": False, "reason": f"{type(exc).__name__}:{exc}"}
                candidate = None

        published = False
        publish_summary = None
        if validation.get("valid") and candidate is not None and not dry_run:
            publish_summary = self._publish(candidate)
            published = True

        if published:
            for source in ordered:
                result = source_results[source]
                previous = dict(source_state.get(source) or {})
                if result["ok"]:
                    previous.update({
                        "watermark": result["watermark_after"],
                        "last_success": _utc_now(self.clock()),
                        "last_fetched": result["fetched"],
                        "last_error": None,
                    })
                else:
                    previous.update({
                        "last_error": result["reason"],
                        "last_attempt": _utc_now(self.clock()),
                    })
                source_state[source] = previous
            self._atomic_write_jsonl(self.documents_path, [merged[key] for key in sorted(merged)])
            if quarantine:
                existing_q = []
                try:
                    existing_q = [
                        json.loads(line) for line in
                        self.quarantine_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                except (OSError, ValueError):
                    existing_q = []
                stamped = [{**row, "quarantined_at": _utc_now(self.clock())} for row in quarantine]
                self._atomic_write_jsonl(self.quarantine_path, existing_q + stamped)

        manifest = {
            "version": 1,
            "started_at": started_at,
            "finished_at": _utc_now(self.clock()),
            "dry_run": dry_run,
            "published": published,
            "sources": source_results,
            "counts": {
                "fetched": len(fetched_docs), "added": added, "updated": updated,
                "unchanged": unchanged, "quarantined": len(quarantine),
                "stored_documents": len(merged),
            },
            "validation": validation,
            "index": publish_summary or {
                "path": str(self.index_path),
                "documents": candidate.data["document_count"] if candidate else None,
                "chunks": candidate.data["chunk_count"] if candidate else None,
            },
            "document_hashes": {key: merged[key].get("content_hash") for key in sorted(merged)},
        }
        if published:
            state = {
                "sources": source_state,
                "last_run": {
                    "started_at": started_at,
                    "finished_at": manifest["finished_at"],
                    "published": True,
                    "counts": manifest["counts"],
                },
            }
            self._atomic_write_json(self.state_path, state)
            self._atomic_write_json(self.manifest_path, manifest)
        return {
            "ok": published or dry_run,
            "published": published,
            "dry_run": dry_run,
            "sources": source_results,
            "counts": manifest["counts"],
            "validation": validation,
            "index": manifest["index"],
            "quarantine": quarantine,
            "status": self.status(),
        }
