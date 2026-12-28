"""Automatic ML-guided RAG retrieval for deterministic findings.

Authority order is explicit:
1. deterministic finding type/CWE/CVE and direct-lookup facts;
2. sanitized finding/evidence text;
3. advisory ML suggestions, weighted by calibrated confidence.

ML can guide retrieval, but it cannot create facts or change a finding.
Retrieved text remains untrusted and citation-bearing.
"""
from __future__ import annotations

import copy
import math
import re
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence

from adapters.adapter2.redaction import redact_url, sanitize_snippet

from .ml_triage import MLTriage
from .rag import RagIndex, seed_documents
from .report_engine import OpenAICompatibleLLM, generate_report
from .security import detect_prompt_injection

ML_MIN_PROBABILITY = 0.20
ML_STRONG_PROBABILITY = 0.55
AUTHORITATIVE_QUERY_WEIGHT = 3.0
EVIDENCE_QUERY_WEIGHT = 1.5
ML_MAX_QUERY_WEIGHT = 1.5

CLASS_EXPANSIONS = {
    "sqli": "SQL injection CWE-89 parameterized queries prepared statements",
    "xss": "cross site scripting CWE-79 output encoding browser",
    "ssrf": "server side request forgery CWE-918 allowlist egress metadata",
    "pathtraver": "path traversal local file inclusion CWE-22 canonicalize directory",
    "cmdi": "command injection CWE-78 shell argument array allowlist",
    "codeinj": "code injection CWE-94 template expression execution",
    "access_control": "missing authorization IDOR BOLA CWE-862 ownership checks",
    "auth": "authentication session management CWE-287 CWE-384",
    "csrf": "cross site request forgery CWE-352 anti CSRF token SameSite",
    "upload": "dangerous file upload CWE-434 extension allowlist malware scanning",
    "deser": "unsafe deserialization CWE-502 type allowlist JSON schema",
    "xxe": "XML external entity CWE-611 disable DTD external entities",
    "ssti": "server side template injection CWE-1336 sandbox template",
    "secrets": "hardcoded credentials secret CWE-798 rotate secret manager",
    "crypto_weak": "weak cryptography CWE-327 hash randomness Argon2id",
    "info_disclosure": "information disclosure CWE-200 sensitive data debug errors",
    "supply_chain": "vulnerable dependency advisory OSV NVD KEV EPSS upgrade",
}

_TYPE_TO_CLASS = {
    "SQL_INJECTION": "sqli", "SAST-SQL-INJECTION": "sqli",
    "XSS": "xss", "REFLECTED_XSS": "xss",
    "SAST-COMMAND-INJECTION": "cmdi", "COMMAND_INJECTION": "cmdi",
    "SAST-CODE-INJECTION": "codeinj",
    "SAST-UNSAFE-DESERIALIZATION": "deser",
    "SAST-HARDCODED-SECRET": "secrets",
    "SAST-PATH-TRAVERSAL": "pathtraver",
    "SAST-SSRF": "ssrf", "SAST-WEAK-HASH": "crypto_weak",
    "SCA-VULNERABLE-DEPENDENCY": "supply_chain",
}

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d{1,6}\b", re.IGNORECASE)
_AUTHORITY_FIELDS = ("status", "severity", "cwe_id", "cve_id", "cvss_score", "fingerprint")


def _finding_id(finding: Dict[str, Any], index: int = 0) -> str:
    return str(finding.get("id") or finding.get("fingerprint") or f"finding-{index + 1}")


def _clean_text(value: Any, limit: int = 900) -> str:
    text = sanitize_snippet(str(value or ""), limit)
    text = re.sub(r"https?://\S+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def finding_query_text(finding: Dict[str, Any]) -> str:
    evidence = finding.get("evidence") or []
    if isinstance(evidence, str):
        evidence = [evidence]
    target = str(finding.get("target") or "")
    safe_target = redact_url(target) if "://" in target or "?" in target else target
    parts = [
        finding.get("type"), finding.get("title"), safe_target,
        finding.get("parameter"), finding.get("source"),
        " ".join(str(item) for item in evidence[:5]),
    ]
    return _clean_text(" ".join(str(part) for part in parts if part).replace("_", " ").replace("-", " "), 1400)


def annotate_finding_dict(
    finding: Dict[str, Any], triage: Optional[MLTriage]
) -> Dict[str, Any]:
    """Return a copy with advisory ML fields; authoritative fields untouched."""
    annotated = copy.deepcopy(finding)
    if triage is None:
        return annotated
    before = {field: annotated.get(field) for field in _AUTHORITY_FIELDS}
    prediction = triage.predict_text(finding_query_text(annotated))
    annotated.update(prediction)
    annotated["ml_advisory"] = True
    if before != {field: annotated.get(field) for field in _AUTHORITY_FIELDS}:
        raise AssertionError("ML annotation changed authoritative finding fields")
    return annotated


def _ml_weight(probability: float, *, conflict: bool = False) -> float:
    if probability < ML_MIN_PROBABILITY:
        return 0.0
    weight = min(ML_MAX_QUERY_WEIGHT, 0.35 + 1.15 * probability)
    if conflict:
        weight *= 0.5
    return round(weight, 4)


def build_rag_queries(finding: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build weighted queries in authority order for one finding."""
    queries: List[Dict[str, Any]] = []
    seen: set[str] = set()

    def add(text: str, origin: str, weight: float, **metadata: Any) -> None:
        cleaned = _clean_text(text, 1000)
        key = cleaned.lower()
        if not cleaned or weight <= 0 or key in seen:
            return
        seen.add(key)
        queries.append({
            "text": cleaned,
            "origin": origin,
            "weight": round(float(weight), 4),
            **metadata,
        })

    finding_type = str(finding.get("type") or finding.get("title") or "").strip()
    cwe_id = str(finding.get("cwe_id") or finding.get("cwe") or "").strip().upper()
    cve_id = str(finding.get("cve_id") or "").strip().upper()
    if not cve_id:
        match = _CVE_RE.search(finding_query_text(finding))
        cve_id = match.group(0).upper() if match else ""
    if finding_type or cwe_id or cve_id:
        add(
            " ".join(x for x in (finding_type, cwe_id, cve_id, "remediation mitigation retest") if x),
            "authoritative", AUTHORITATIVE_QUERY_WEIGHT,
            authoritative=True,
        )

    evidence_text = finding_query_text(finding)
    if evidence_text:
        add(
            evidence_text, "finding_evidence", EVIDENCE_QUERY_WEIGHT,
            injection_flags=detect_prompt_injection(evidence_text),
        )

    expected_class = _TYPE_TO_CLASS.get(finding_type.upper())
    suggestions = finding.get("ml_class_suggestions") or []
    if not suggestions and finding.get("ml_class"):
        suggestions = [{
            "label": finding.get("ml_class"),
            "probability": finding.get("ml_confidence") or 0.0,
        }]
    for suggestion in list(suggestions)[:3]:
        if not isinstance(suggestion, dict):
            continue
        label = str(suggestion.get("label") or "").strip().lower()
        try:
            probability = float(suggestion.get("probability") or 0.0)
        except (TypeError, ValueError):
            continue
        conflict = bool(expected_class and label and label != expected_class)
        expansion = CLASS_EXPANSIONS.get(label, label.replace("_", " "))
        add(
            f"{expansion} remediation mitigation retest",
            "ml_class", _ml_weight(probability, conflict=conflict),
            label=label, probability=round(probability, 6),
            conflict_with_authoritative_type=conflict,
            advisory=True,
        )

    cwe_suggestions = finding.get("ml_cwe_suggestions") or []
    for suggestion in list(cwe_suggestions)[:3]:
        if not isinstance(suggestion, dict):
            continue
        suggested_cwe = str(suggestion.get("cwe") or "").strip().upper()
        if not _CWE_RE.fullmatch(suggested_cwe):
            continue
        try:
            probability = float(suggestion.get("probability") or 0.0)
        except (TypeError, ValueError):
            continue
        conflict = bool(cwe_id and suggested_cwe != cwe_id)
        add(
            f"{suggested_cwe} remediation mitigation detection",
            "ml_cwe", _ml_weight(probability, conflict=conflict) * 0.85,
            label=suggested_cwe, probability=round(probability, 6),
            conflict_with_authoritative_cwe=conflict,
            advisory=True,
        )
    return queries


def retrieve_for_finding(
    index: RagIndex,
    finding: Dict[str, Any],
    *,
    top_k: int = 5,
    method: str = "hybrid_rerank",
    per_query_k: int = 10,
) -> Dict[str, Any]:
    """Weighted multi-query RRF with authoritative reranking."""
    queries = build_rag_queries(finding)
    scores: Dict[str, float] = defaultdict(float)
    rows: Dict[str, Dict[str, Any]] = {}
    matched: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    started = time.perf_counter()
    for query in queries:
        result = index.search(
            query["text"], top_k=max(top_k, per_query_k), method=method
        )
        for rank, row in enumerate(result["results"], start=1):
            citation = str(row["citation_id"])
            contribution = query["weight"] / (60 + rank)
            scores[citation] += contribution
            rows[citation] = row
            matched[citation].append({
                "origin": query["origin"],
                "weight": query["weight"],
                "rank": rank,
                "contribution": round(contribution, 6),
            })

    cwe_id = str(finding.get("cwe_id") or finding.get("cwe") or "").upper()
    cve_id = str(finding.get("cve_id") or "").upper()
    finding_type = str(finding.get("type") or "").lower().replace("_", " ")
    for citation, row in rows.items():
        haystack = f"{row.get('doc_id','')} {row.get('title','')} {row.get('text','')}".upper()
        if cwe_id and cwe_id in haystack:
            scores[citation] += 0.025
        if cve_id and cve_id in haystack:
            scores[citation] += 0.03
        if finding_type and finding_type in haystack.lower():
            scores[citation] += 0.01
        if row.get("injection_flags"):
            scores[citation] -= 0.01

    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))[:top_k]
    results = []
    for citation, score in ranked:
        row = dict(rows[citation])
        row["score"] = round(float(score), 6)
        row["fusion_score"] = row["score"]
        row["matched_queries"] = matched[citation]
        row["finding_id"] = _finding_id(finding)
        results.append(row)
    return {
        "finding_id": _finding_id(finding),
        "queries": queries,
        "results": results,
        "abstain": not results,
        "latency_ms": round((time.perf_counter() - started) * 1000, 3),
        "authority_order": [
            "deterministic finding fields",
            "sanitized evidence",
            "advisory ML suggestions weighted by confidence",
        ],
    }


def run_ml_rag_pipeline(
    findings: Sequence[Dict[str, Any]],
    *,
    coverage: Optional[Sequence[Dict[str, Any]]] = None,
    rag_index: Optional[RagIndex] = None,
    knowledge: Any = None,
    llm: Optional[OpenAICompatibleLLM] = None,
    llm_chain: Any = None,
    ml_triage: Optional[MLTriage] = None,
    use_ml: bool = False,
    use_rag: bool = True,
    enrich: bool = True,
    language: str = "en",
    audience: str = "technical",
    top_k: int = 5,
    project_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Run ML annotation, guided RAG, authoritative enrichment, and report."""
    bounded = [copy.deepcopy(f) for f in list(findings)[:100] if isinstance(f, dict)]
    before = [
        {field: finding.get(field) for field in _AUTHORITY_FIELDS}
        for finding in bounded
    ]
    annotated = [
        annotate_finding_dict(finding, ml_triage if use_ml else None)
        for finding in bounded
    ]
    index = rag_index or RagIndex.build(seed_documents())
    rag_by_finding: Dict[str, Any] = {}
    flat_results: Dict[str, Dict[str, Any]] = {}
    if use_rag:
        for idx, finding in enumerate(annotated):
            retrieval = retrieve_for_finding(index, finding, top_k=top_k)
            finding_id = _finding_id(finding, idx)
            retrieval["finding_id"] = finding_id
            rag_by_finding[finding_id] = retrieval
            for row in retrieval["results"]:
                flat_results.setdefault(str(row["citation_id"]), row)

    enrichment: Dict[str, Any] = {}
    if enrich and knowledge is not None:
        cwe_ids = sorted({
            str(f.get("cwe_id") or f.get("cwe")).upper()
            for f in annotated if f.get("cwe_id") or f.get("cwe")
        })
        cve_ids = sorted({
            str(f.get("cve_id")).upper() for f in annotated if f.get("cve_id")
        })
        osv_ids = sorted({
            str(f.get("osv_id")) for f in annotated if f.get("osv_id")
        })
        enrichment = knowledge.enrich(
            cve_ids=cve_ids, cwe_ids=cwe_ids, osv_ids=osv_ids
        )

    if llm_chain is not None:
        report = llm_chain.generate(
            findings=annotated,
            coverage=list(coverage or []),
            enrichment=enrichment,
            rag_results=list(flat_results.values()),
            language=language,
            audience=audience,
            project_id=project_id,
        )
    else:
        report = generate_report(
            findings=annotated,
            coverage=list(coverage or []),
            enrichment=enrichment,
            rag_results=list(flat_results.values()),
            language=language,
            audience=audience,
            llm=llm or OpenAICompatibleLLM(enabled=False),
            project_id=project_id,
        )
    after = [
        {field: finding.get(field) for field in _AUTHORITY_FIELDS}
        for finding in annotated
    ]
    if before != after:
        raise AssertionError("ML/RAG pipeline changed authoritative finding fields")
    return {
        "findings": annotated,
        "rag_by_finding": rag_by_finding,
        "rag_results": list(flat_results.values()),
        "enrichment": enrichment,
        "report": report,
        "pipeline": {
            "ml_enabled": bool(use_ml and ml_triage is not None),
            "rag_enabled": bool(use_rag),
            "enrichment_enabled": bool(enrich and knowledge is not None),
            "llm_enabled": bool((llm and llm.enabled) or (llm_chain is not None and llm_chain.enabled)),
            "authoritative_fields_unchanged": True,
            "ml_suggestions_are_advisory": True,
        },
    }


_BENCHMARK_CASES = [
    ("SQL_INJECTION", "CWE-89", "sqli", "cwe-89-sqli", "search parameter changes database query syntax"),
    ("REFLECTED_XSS", "CWE-79", "xss", "cwe-79-xss", "reflected value executes script in browser"),
    ("SSRF", "CWE-918", "ssrf", "cwe-918-ssrf", "server fetches attacker chosen internal address"),
    ("PATH_TRAVERSAL", "CWE-22", "pathtraver", "cwe-22-path-traversal", "download path escapes intended folder"),
    ("COMMAND_INJECTION", "CWE-78", "cmdi", "cwe-78-command-injection", "shell metacharacters reach process execution"),
    ("MISSING_AUTHORIZATION", "CWE-862", "access_control", "cwe-862-access-control", "tenant user reads another tenant object"),
    ("CSRF", "CWE-352", "csrf", "cwe-352-csrf", "cross site form performs authenticated action"),
    ("FILE_UPLOAD", "CWE-434", "upload", "cwe-434-upload", "executable attachment stored reachable"),
    ("UNSAFE_DESERIALIZATION", "CWE-502", "deser", "cwe-502-deserialization", "untrusted object graph reconstruction"),
    ("XXE", "CWE-611", "xxe", "cwe-611-xxe", "xml parser resolves external file entity"),
    ("SSTI", "CWE-1336", "ssti", "cwe-1336-ssti", "user controlled template expression rendering"),
    ("HARDCODED_SECRET", "CWE-798", "secrets", "cwe-798-secrets", "credential committed in repository"),
    ("WEAK_CRYPTO", "CWE-327", "crypto_weak", "cwe-327-weak-crypto", "predictable randomness and broken hash"),
    ("INFO_DISCLOSURE", "CWE-200", "info_disclosure", "cwe-200-info-disclosure", "debug error exposes sensitive fields"),
    ("VULNERABLE_DEPENDENCY", "", "supply_chain", "sca-dependency-risk", "installed package advisory fixed version"),
    ("VERIFICATION_GAP", "", "access_control", "evidence-first-verification", "candidate coverage inconclusive deterministic probes"),
]


def _metrics(ranked_docs: List[str], relevant: set[str], top_k: int) -> tuple[float, float, float]:
    hits = [doc for doc in ranked_docs if doc in relevant]
    recall = len(hits) / len(relevant) if relevant else 0.0
    rank = next((i for i, doc in enumerate(ranked_docs, 1) if doc in relevant), None)
    mrr = 1.0 / rank if rank else 0.0
    dcg = sum(1.0 / math.log2(i + 1) for i, doc in enumerate(ranked_docs, 1) if doc in relevant)
    ideal = sum(1.0 / math.log2(i + 1) for i in range(1, min(len(relevant), top_k) + 1))
    return recall, mrr, dcg / ideal if ideal else 0.0


def benchmark_ml_rag(index: Optional[RagIndex] = None, *, top_k: int = 5) -> Dict[str, Any]:
    """Compare generic, evidence-only, ML-guided, wrong-ML, and low-confidence."""
    index = index or RagIndex.build(seed_documents())
    modes = ("generic", "evidence_only", "ml_guided", "wrong_ml", "low_confidence_ml")
    totals = {mode: {"recall": [], "mrr": [], "ndcg": [], "latency": []} for mode in modes}
    for idx, (finding_type, cwe_id, label, relevant_doc, evidence) in enumerate(_BENCHMARK_CASES):
        base = {
            "id": f"bench-{idx + 1}", "type": finding_type, "cwe_id": cwe_id or None,
            "status": "CONFIRMED", "severity": "HIGH", "evidence": [evidence],
            "target": "https://lab.invalid/item", "parameter": "q",
        }
        variants: Dict[str, Dict[str, Any]] = {}
        variants["generic"] = {"id": base["id"], "type": "", "evidence": ["vulnerability remediation fix"]}
        variants["evidence_only"] = {**base, "type": "", "cwe_id": None}
        variants["ml_guided"] = {
            **base,
            "ml_class_suggestions": [{"label": label, "probability": 0.82}],
            "ml_cwe_suggestions": ([{"cwe": cwe_id, "probability": 0.78}] if cwe_id else []),
        }
        wrong_label = "xss" if label != "xss" else "sqli"
        variants["wrong_ml"] = {
            **base,
            "ml_class_suggestions": [{"label": wrong_label, "probability": 0.91}],
            "ml_cwe_suggestions": [{"cwe": "CWE-79" if label != "xss" else "CWE-89", "probability": 0.9}],
        }
        variants["low_confidence_ml"] = {
            **base,
            "ml_class_suggestions": [{"label": wrong_label, "probability": 0.21}],
            "ml_cwe_suggestions": [],
        }
        for mode in modes:
            started = time.perf_counter()
            if mode == "generic":
                rows = index.search("vulnerability remediation fix", top_k=top_k)["results"]
            else:
                rows = retrieve_for_finding(index, variants[mode], top_k=top_k)["results"]
            totals[mode]["latency"].append((time.perf_counter() - started) * 1000)
            ranked_docs: List[str] = []
            for row in rows:
                if row["doc_id"] not in ranked_docs:
                    ranked_docs.append(row["doc_id"])
            recall, mrr, ndcg = _metrics(ranked_docs, {relevant_doc}, top_k)
            totals[mode]["recall"].append(recall)
            totals[mode]["mrr"].append(mrr)
            totals[mode]["ndcg"].append(ndcg)
    output: Dict[str, Any] = {
        "cases": len(_BENCHMARK_CASES),
        "top_k": top_k,
        "index_documents": index.data["document_count"],
        "index_chunks": index.data["chunk_count"],
        "modes": {},
        "note": "Synthetic finding-like benchmark over seed guidance; not general vulnerability detection accuracy.",
    }
    for mode in modes:
        output["modes"][mode] = {
            "recall_at_k": round(sum(totals[mode]["recall"]) / len(_BENCHMARK_CASES), 4),
            "mrr": round(sum(totals[mode]["mrr"]) / len(_BENCHMARK_CASES), 4),
            "ndcg_at_k": round(sum(totals[mode]["ndcg"]) / len(_BENCHMARK_CASES), 4),
            "avg_latency_ms": round(sum(totals[mode]["latency"]) / len(_BENCHMARK_CASES), 3),
        }
    return output
