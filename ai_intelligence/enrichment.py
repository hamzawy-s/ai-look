"""Unified advisory enrichment with explicit 6-state component tracking.

States reported accurately for each advisory layer:
- ``ready``        : loaded and actively able to serve requests
- ``available``    : runtime wired, awaiting input identifiers or cache entry
- ``unavailable``  : optional external artifact or key missing
- ``disabled``     : intentionally disabled by options/preset
- ``experimental`` : research sub-model not promoted to authoritative status
- ``failed``       : present artifact/component failed to load or execute

Deterministic verification always retains authority over status, severity,
cwe_id, cve_id, cvss_score, and fingerprint.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence

from .ml_triage import MLModelError, MLTriage, false_positive_features
from .report_engine import citation_cwe_map, filter_citations_by_cwe
from .security import detect_prompt_injection

ENRICHMENT_VERSION = "unified-enrichment-v1"
AUTHORITY_FIELDS = ("status", "severity", "cwe_id", "cve_id", "cvss_score", "fingerprint")
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass
class EnrichmentOptions:
    enabled: bool = True
    use_ml: bool = True
    use_rag: bool = True
    lookup_mode: str = "cache"  # "off" | "cache" | "network"
    top_k: int = 5
    max_findings: int = 500
    model_path: str = "models/ml_triage.json"
    rag_index_path: str = "data/rag-index.json"
    knowledge_cache_dir: str = "data/knowledge-cache"
    knowledge_timeout: float = 20.0
    workspace_root: Optional[str] = None

    def _resolve(self, value: str) -> Path:
        path = Path(value)
        if path.is_absolute():
            return path
        root = Path(self.workspace_root).resolve() if self.workspace_root else _REPO_ROOT
        return (root / path).resolve()


def _trim_lookup(result: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "source": result.get("source"),
        "identifier": result.get("identifier"),
        "available": bool(result.get("available")),
        "facts": result.get("facts") or {},
        "provenance": result.get("provenance") or {},
        "reason": result.get("reason"),
    }


def _trim_citation(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "citation_id": row.get("citation_id"),
        "doc_id": row.get("doc_id"),
        "cwe_ids": list(row.get("cwe_ids") or []),
        "title": row.get("title"),
        "text": str(row.get("text") or "")[:900],
        "score": row.get("score"),
        "source": row.get("source"),
        "source_url": row.get("source_url") or row.get("url"),
        "license": row.get("license"),
        "injection_flags": list(row.get("injection_flags") or []),
        "matched_queries": [
            {"origin": m.get("origin"), "weight": m.get("weight"), "rank": m.get("rank")}
            for m in (row.get("matched_queries") or [])
        ],
        "untrusted": True,
    }


class FindingEnricher:
    """Lazy, fail-soft enrichment with strict workspace isolation."""

    def __init__(
        self,
        options: Optional[EnrichmentOptions] = None,
        *,
        ml_triage: Any = None,
        rag_index: Any = None,
        knowledge: Any = None,
    ):
        self.options = options or EnrichmentOptions()
        self._ml = ml_triage
        self._ml_tried = ml_triage is not None
        self._ml_state = "ready" if ml_triage is not None else "unavailable"
        self._ml_reason: Optional[str] = None
        self._rag = rag_index
        self._rag_tried = rag_index is not None
        self._rag_source = "injected" if rag_index is not None else None
        self._rag_state = "ready" if rag_index is not None else "unavailable"
        self._rag_reason: Optional[str] = None
        self._knowledge = knowledge
        self._knowledge_tried = knowledge is not None
        self._knowledge_state = "ready" if knowledge is not None else "unavailable"
        self.errors: List[str] = []

    @property
    def ml(self) -> Optional[MLTriage]:
        if not self.options.use_ml:
            self._ml_state = "disabled"
            self._ml_reason = "disabled_by_options"
            return None
        if not self._ml_tried:
            self._ml_tried = True
            path = self.options._resolve(self.options.model_path)
            if not path.is_file():
                self._ml = None
                self._ml_state = "unavailable"
                self._ml_reason = "model_artifact_missing"
                return None
            try:
                self._ml = MLTriage.from_path(path)
                self._ml_state = "ready"
                self._ml_reason = None
            except MLModelError as exc:
                self._ml = None
                self._ml_state = "failed"
                self._ml_reason = f"ml_load_failed:{exc}"
                self.errors.append(self._ml_reason)
            except Exception as exc:
                self._ml = None
                self._ml_state = "failed"
                self._ml_reason = f"ml_load_failed:{type(exc).__name__}"
                self.errors.append(self._ml_reason)
        return self._ml

    @property
    def rag(self):
        if not self.options.use_rag:
            self._rag_state = "disabled"
            self._rag_reason = "disabled_by_options"
            return None
        if not self._rag_tried:
            self._rag_tried = True
            try:
                from .rag import RagIndex, seed_documents

                index_path = self.options._resolve(self.options.rag_index_path)
                if index_path.is_file():
                    self._rag = RagIndex.load(index_path)
                    self._rag_source = f"index:{index_path.name}"
                else:
                    self._rag = RagIndex.build(seed_documents())
                    self._rag_source = "seed_documents"
                self._rag_state = "ready"
                self._rag_reason = None
            except Exception as exc:
                self._rag_state = "failed"
                self._rag_reason = f"rag_load_failed:{type(exc).__name__}"
                self.errors.append(self._rag_reason)
                self._rag = None
        return self._rag

    @property
    def knowledge(self):
        if self.options.lookup_mode == "off":
            self._knowledge_state = "disabled"
            return None
        if not self._knowledge_tried:
            self._knowledge_tried = True
            try:
                from .knowledge import KnowledgeService

                self._knowledge = KnowledgeService(
                    cache_dir=self.options._resolve(self.options.knowledge_cache_dir),
                    offline=self.options.lookup_mode != "network",
                    timeout=self.options.knowledge_timeout,
                )
                self._knowledge_state = "available"
            except Exception as exc:
                self._knowledge_state = "failed"
                self.errors.append(f"knowledge_load_failed:{type(exc).__name__}")
        return self._knowledge

    def model_metadata(self) -> Dict[str, Any]:
        path = self.options._resolve(self.options.model_path)
        ml = self.ml
        meta: Dict[str, Any] = {
            "model_path": path.name,
            "available": path.is_file(),
            "loaded": ml is not None,
            "state": self._ml_state,
            "reason": self._ml_reason,
            "advisory_only": True,
            "class_labels": 0,
            "cwe_labels": 0,
            "version": None,
        }
        if path.is_file():
            try:
                raw = path.read_bytes()
                payload = json.loads(raw.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("artifact must be JSON object")
                meta["version"] = payload.get("version") or payload.get("model_version")
                meta["metrics"] = payload.get("metrics") or {}
                meta["dataset"] = payload.get("dataset") or {}
                meta["safety"] = payload.get("safety") or {}
                meta["created_at"] = payload.get("created_at")
                meta["class_labels"] = len((payload.get("class_model") or {}).get("labels") or [])
                meta["cwe_labels"] = len((payload.get("cwe_model") or {}).get("labels") or [])
                meta["sha256"] = hashlib.sha256(raw).hexdigest()
                meta["size_bytes"] = len(raw)
            except Exception as exc:
                meta["error"] = f"metadata_unreadable:{type(exc).__name__}"
                if meta["state"] != "disabled":
                    meta["state"] = "failed"
        if ml is not None:
            meta["version"] = meta.get("version") or getattr(ml, "model_version", None)
            meta["class_labels"] = len(ml.class_model.labels)
            meta["cwe_labels"] = len(ml.cwe_model.labels)
            if not meta.get("sha256") and getattr(ml, "artifact_sha256", None):
                meta["sha256"] = ml.artifact_sha256
        return meta

    def rag_metadata(self) -> Dict[str, Any]:
        idx = self.rag
        if idx is None:
            return {
                "enabled": False,
                "state": self._rag_state,
                "reason": self._rag_reason,
                "source": None,
                "version": None,
                "index_sha256": None,
                "documents": 0,
                "chunks": 0,
            }
        return {
            "enabled": True,
            "state": self._rag_state,
            "reason": None,
            "source": self._rag_source,
            "version": getattr(idx, "VERSION", None),
            "index_sha256": idx.data.get("index_sha256"),
            "documents": idx.data.get("document_count", 0),
            "chunks": idx.data.get("chunk_count", 0),
            "cache": idx.cache_stats() if hasattr(idx, "cache_stats") else None,
        }

    def status(self) -> Dict[str, Any]:
        ml_meta = self.model_metadata()
        rag_meta = self.rag_metadata()
        knowledge = self.knowledge
        lookup_cache = knowledge.cache.cache_stats() if knowledge is not None else None
        return {
            "version": ENRICHMENT_VERSION,
            "enabled": self.options.enabled,
            "ml_enabled": bool(self.options.use_ml and self.ml is not None),
            "rag_enabled": bool(self.options.use_rag and self.rag is not None),
            "rag_source": rag_meta.get("source"),
            "rag_index": rag_meta,
            "lookup_mode": self.options.lookup_mode,
            "lookup_cache": lookup_cache,
            "llm_enabled": False,
            "llm_opt_in": True,
            "authoritative_decision_maker": "deterministic_verification",
            "ml_llm_advisory_only": True,
            "component_states": {
                "ml": ml_meta["state"],
                "rag": rag_meta["state"],
                "lookup": self._knowledge_state,
                "fp_risk_submodel": "experimental",
            },
            "errors": list(self.errors),
            "model": ml_meta,
        }

    def _lookup_for(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        service = self.knowledge
        if service is None:
            return {"mode": self.options.lookup_mode, "state": self._knowledge_state, "results": {}}
        cwe = str(finding.get("cwe_id") or finding.get("cwe") or "").upper()
        cve = str(finding.get("cve_id") or "").upper()
        osv = str(finding.get("osv_id") or "")
        results: Dict[str, Any] = {}
        state = "available"
        try:
            if cwe.startswith("CWE-"):
                results["cwe"] = _trim_lookup(service.lookup_cwe(cwe))
            if cve.startswith("CVE-"):
                results["cve"] = _trim_lookup(service.lookup_cve(cve))
                results["kev"] = _trim_lookup(service.lookup_kev(cve))
                results["epss"] = _trim_lookup(service.lookup_epss(cve))
            if osv:
                results["osv"] = _trim_lookup(service.lookup_osv(osv))
            if any(isinstance(v, dict) and v.get("available") for v in results.values()):
                state = "ready"
            elif results:
                state = "unavailable"
        except Exception as exc:
            results["error"] = f"lookup_failed:{type(exc).__name__}"
            state = "failed"
        return {"mode": self.options.lookup_mode, "state": state, "results": results}

    def enrich_dict(self, finding: Dict[str, Any], *, index: int = 0) -> Dict[str, Any]:
        """Return an enriched copy with verified unchanged authoritative fields."""
        from .ml_rag_pipeline import annotate_finding_dict, retrieve_for_finding

        started = time.perf_counter()
        before = {f: copy.deepcopy(finding.get(f)) for f in AUTHORITY_FIELDS}
        ml_model = self.ml
        annotated = annotate_finding_dict(finding, ml_model)
        if ml_model is not None and annotated.get("ml_class"):
            probe = SimpleNamespace(
                type=annotated.get("type"),
                status=annotated.get("status"),
                severity=annotated.get("severity"),
                source=annotated.get("source") or "",
                evidence=annotated.get("evidence") or [],
                confidence=annotated.get("confidence") or 0.0,
                cvss_score=annotated.get("cvss_score"),
                cwe_id=annotated.get("cwe_id"),
                parameter=annotated.get("parameter"),
            )
            features = false_positive_features(
                probe, float(annotated.get("ml_confidence") or 0.0), annotated.get("ml_class")
            )
            logit = ml_model.fp_intercept + sum(
                ml_model.fp_weights.get(k, 0.0) * v for k, v in features.items()
            )
            fp_risk = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit))))
            status = str(annotated.get("status") or "")
            if status in {"FIXED", "FALSE_POSITIVE"}:
                adjustment = 0.0
            elif status in {"CONFIRMED", "REOPENED"}:
                adjustment = round(max(0.0, (0.5 - fp_risk) * 10.0), 2)
            else:
                adjustment = round(max(-5.0, min(5.0, (0.5 - fp_risk) * 10.0)), 2)
            annotated["ml_false_positive_risk"] = round(fp_risk, 6)
            annotated["ml_priority_adjustment"] = adjustment
            annotated["ml_reasons"] = [
                f"class={annotated.get('ml_class')} p={float(annotated.get('ml_confidence') or 0):.3f}",
                f"false_positive_risk={fp_risk:.3f} (experimental lab model)",
                f"priority_adjustment={adjustment:+.2f} (bounded; advisory only)",
            ]

        evidence = annotated.get("evidence") or []
        if isinstance(evidence, str):
            evidence = [evidence]
        injection_flags = sorted({
            flag
            for item in evidence[:10]
            for flag in detect_prompt_injection(str(item))
        })

        rag_block: Dict[str, Any] = {
            "enabled": False,
            "state": self._rag_state,
            "reason": self._rag_reason,
            "citations": [],
            "abstain": True,
        }
        dropped_citations: List[Dict[str, Any]] = []
        index_obj = self.rag
        if index_obj is not None:
            try:
                retrieval = retrieve_for_finding(
                    index_obj, annotated, top_k=self.options.top_k
                )
                raw_rows = retrieval.get("results") or []
                cwe_map = citation_cwe_map(None, raw_rows)
                _kept, dropped_citations = filter_citations_by_cwe(
                    [str(r.get("citation_id")) for r in raw_rows if r.get("citation_id")],
                    annotated.get("cwe_id"),
                    cwe_map,
                )
                rag_block = {
                    "enabled": True,
                    "state": "ready",
                    "source": self._rag_source,
                    "index_version": getattr(index_obj, "VERSION", None),
                    "index_sha256": index_obj.data.get("index_sha256"),
                    "abstain": bool(retrieval.get("abstain")),
                    "latency_ms": retrieval.get("latency_ms"),
                    "citations": [_trim_citation(r) for r in raw_rows],
                    "queries": [
                        {"origin": q.get("origin"), "weight": q.get("weight")}
                        for q in retrieval.get("queries") or []
                    ],
                    "authority_order": retrieval.get("authority_order"),
                }
            except Exception as exc:
                rag_block = {
                    "enabled": False,
                    "state": "failed",
                    "citations": [],
                    "abstain": True,
                    "error": f"rag_failed:{type(exc).__name__}",
                }

        lookup_block = self._lookup_for(annotated)
        ml_block = {
            "enabled": ml_model is not None,
            "state": self._ml_state,
            "reason": self._ml_reason,
            "advisory": True,
            "class": annotated.get("ml_class"),
            "confidence": annotated.get("ml_confidence"),
            "class_suggestions": annotated.get("ml_class_suggestions") or [],
            "cwe_suggestions": annotated.get("ml_cwe_suggestions") or [],
            "false_positive_risk": annotated.get("ml_false_positive_risk"),
            "fp_risk_state": "experimental",
            "priority_adjustment": annotated.get("ml_priority_adjustment", 0.0),
            "model_version": annotated.get("ml_model_version"),
            "model_sha256": getattr(ml_model, "artifact_sha256", None) if ml_model is not None else None,
            "reasons": annotated.get("ml_reasons") or [],
        }

        annotated["enrichment"] = {
            "version": ENRICHMENT_VERSION,
            "enriched_at": _utc_now(),
            "source_path": annotated.get("source") or "unknown",
            "component_states": {
                "ml": ml_block["state"],
                "rag": rag_block["state"],
                "lookup": lookup_block["state"],
                "fp_risk_submodel": "experimental",
            },
            "ml": ml_block,
            "rag": rag_block,
            "lookup": lookup_block,
            "citation_filter": {"dropped": dropped_citations},
            "priority": {
                "score": annotated.get("priority_score"),
                "reasons": annotated.get("priority_reasons") or [],
                "ml_adjustment": annotated.get("ml_priority_adjustment", 0.0),
            },
            "injection_flags": injection_flags,
            "evidence_untrusted": True,
            "authoritative_fields_unchanged": True,
            "latency_ms": round((time.perf_counter() - started) * 1000, 3),
        }
        after = {f: annotated.get(f) for f in AUTHORITY_FIELDS}
        if before != after:
            raise AssertionError("enrichment changed authoritative finding fields")
        return annotated

    def enrich_dicts(self, findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not self.options.enabled:
            return [copy.deepcopy(f) for f in findings]
        out: List[Dict[str, Any]] = []
        for idx, finding in enumerate(findings):
            if idx >= self.options.max_findings:
                item = copy.deepcopy(finding)
                item.setdefault("enrichment", {
                    "version": ENRICHMENT_VERSION,
                    "skipped": "max_findings_budget",
                    "authoritative_fields_unchanged": True,
                })
                out.append(item)
                continue
            out.append(self.enrich_dict(finding, index=idx))
        return out


_DEFAULT_ENRICHERS: Dict[str, FindingEnricher] = {}


def default_enricher(options: Optional[EnrichmentOptions] = None) -> FindingEnricher:
    opts = options or EnrichmentOptions()
    key = json.dumps({
        "enabled": opts.enabled,
        "ml": opts.use_ml,
        "rag": opts.use_rag,
        "lookup": opts.lookup_mode,
        "model": opts.model_path,
        "index": opts.rag_index_path,
        "cache": opts.knowledge_cache_dir,
        "root": opts.workspace_root,
    }, sort_keys=True)
    if key not in _DEFAULT_ENRICHERS:
        _DEFAULT_ENRICHERS[key] = FindingEnricher(opts)
    return _DEFAULT_ENRICHERS[key]
