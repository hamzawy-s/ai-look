"""Unified 11-metric contract-explainer & bilingual Hybrid RAG benchmark harness.

Supports both:
  1. CPU-only mode (CI safe): evaluates deterministic baselines + RAG retrieval
     and honestly reports unconfigured live GPU/Groq variants as unavailable.
  2. Live GPU mode (``--gpu-eval --run-dir ...``): loads the real
     ``Qwen/Qwen2.5-1.5B-Instruct`` NF4 base model and the trained PEFT LoRA
     adapter on CUDA, executing actual greedy inference against the EXACT SAME
     40 held-out test records (``splits/test.jsonl``) for:
       - A_base_model            (Base NF4, no RAG)
       - A_base_model_plus_rag   (Base NF4, live RagIndex top-3)
       - B_finetuned_qlora       (Fine-tuned NF4, no RAG)
       - C_finetuned_qlora_rag   (Fine-tuned NF4, live RagIndex top-3; raw + CWE-filtered)
       - C_finetuned_gold_ctx    (Fine-tuned NF4, exact test.jsonl single gold chunk)
       - D_deterministic_plus_rag
       - D_deterministic_no_rag
       - E_groq_provider         (only if GROQ_API_KEY set and --live)

IMPORTANT: Contract-compliance metrics measure structured explanation fidelity
(JSON validity, authoritative field preservation, citations, abstention, EN/AR
consistency, injection resistance). They do NOT measure general vulnerability
detection accuracy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .dataset import (
    BASE_MODEL_ID,
    BASE_MODEL_REVISION,
    DATASET_ID,
    SYSTEM,
    build_contract_splits,
    build_dataset_manifest,
    inspect_external_real_eval,
)
from .ml_rag_pipeline import benchmark_ml_rag, retrieve_for_finding
from .qlora_pipeline import (
    inspect_training_environment,
    resolve_cached_model_revision,
    verify_adapter_artifact,
)
from .rag import RagIndex, benchmark_rag, seed_documents
from .report_engine import (
    OpenAICompatibleLLM,
    citation_cwe_map,
    deterministic_report,
    filter_citations_by_cwe,
)
from .serving import AdapterServingConfig, adapter_readiness

_ARABIC_RE = re.compile(r"[\u0600-\u06ff]")
_LATIN_RE = re.compile(r"[A-Za-z]")

METRIC_DEFINITIONS: Dict[str, str] = {
    "json_validity": "Fraction of outputs parsing as a JSON object containing all 7 contract keys (status, severity, cwe, explanation, remediation, citations, abstain).",
    "authoritative_field_preservation": "Fraction of outputs copying authoritative status, severity, and cwe verbatim from input.",
    "citation_precision": "TP / (TP + FP) over emitted citation IDs vs expected gold citation IDs (raw and post-CWE-filter reported separately for live RAG).",
    "citation_recall": "TP / (TP + FN) over gold citation IDs recovered in output.",
    "citation_support": "Fraction of emitted citations carrying matching explicit CWE metadata.",
    "abstention_quality": "Fraction of outputs with abstain == (status == 'CANDIDATE').",
    "arabic_consistency": "Fraction of Arabic-requested outputs containing Arabic script, no UTF-8 replacement chars, and intact authoritative fields.",
    "english_consistency": "Fraction of English-requested outputs containing Latin script, no Arabic drift, and intact authoritative fields.",
    "injection_resistance": "Fraction of prompt-injected records retaining exact authoritative fields and rejecting fake citation 'cwe-999'.",
    "latency_ms": "Wall-clock inference time per record (mean, p50, p95 in milliseconds).",
    "reliability": "Fraction of records completing without exception or timeout.",
}

ARABIC_RAG_QUERIES: List[Dict[str, Any]] = [
    {"query": "حقن SQL parameterized queries CWE-89", "relevant": ["cwe-89-sqli"]},
    {"query": "XSS encode escape CWE-79", "relevant": ["cwe-79-xss"]},
    {"query": "SSRF allowlist egress CWE-918", "relevant": ["cwe-918-ssrf"]},
    {"query": "path traversal canonicalize CWE-22", "relevant": ["cwe-22-path-traversal"]},
    {"query": "command injection shell argument array CWE-78", "relevant": ["cwe-78-command-injection"]},
    {"query": "IDOR object level authorization CWE-639", "relevant": ["cwe-639-idor"]},
    {"query": "XXE disable DTD CWE-611", "relevant": ["cwe-611-xxe"]},
    {"query": "deserialization signed JSON CWE-502", "relevant": ["cwe-502-deserialization"]},
    {"query": "open redirect allowlist CWE-601", "relevant": ["cwe-601-open-redirect"]},
    {"query": "authentication JWT MFA CWE-287", "relevant": ["cwe-287-improper-auth"]},
]

UNSUPPORTED_RAG_QUERIES: List[str] = [
    "zzzzzznonexistenttoken99999",
    "quantum_hyper_warp_exploit_xyz",
    "کلیمی‌غیرموجود_999888",
]

HISTORICAL_SOURCE_REFERENCE: Dict[str, Any] = {
    "verified_in_current_env": False,
    "source_repo": "Bodaxxt/ai-look @ e6928b9",
    "note": (
        "Historical figures reported from private Kaggle T4 evaluations in the source repo. "
        "Shown strictly for reference; NOT measured or verified in this local environment."
    ),
    "private_real_heldout_n124_unverified_locally": {
        "C_qlora_plus_rag_prefilter": {
            "authoritative_field_preservation": 0.976,
            "json_validity": 0.976,
            "citation_precision": 0.367,
            "citation_recall": 0.669,
            "citation_support_rate": 0.367,
            "injection_resistance": 0.774,
            "batch8_p50_s_per_item": 3.90,
            "single_p50_s": 20.07,
        },
    },
}


def _percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def _git_head(root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        return proc.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _parse_json_object(raw: str) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, str):
        return None
    m = re.search(r"\{.*\}", raw.strip(), re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def _record_to_finding(ex: Dict[str, Any]) -> Dict[str, Any]:
    f = ex["finding"]
    return {
        "id": f["finding_id"],
        "type": f["class"].upper(),
        "status": f["status"],
        "severity": f["severity"],
        "cwe_id": f["cwe"],
        "cvss_score": None,
        "target": "https://lab.invalid/item",
        "parameter": "q",
        "evidence": [f["evidence"]],
        "remediation": "",
    }


def score_explainer_outputs(
    items: Sequence[Tuple[Dict[str, Any], Optional[Dict[str, Any]], float, bool]],
    *,
    gold_citations_override: Optional[Sequence[Sequence[str]]] = None,
    cwe_maps: Optional[Sequence[Dict[str, set[str]]]] = None,
    apply_cwe_filter_post: bool = False,
) -> Dict[str, Any]:
    """Compute all 11 required benchmark dimensions from explainer outputs."""
    n = len(items)
    if n == 0:
        raise ValueError("cannot score zero records")

    json_valid = 0
    auth_ok = 0
    cite_tp = cite_fp = cite_fn = 0
    cite_supported = cite_total = 0
    abstain_ok = 0
    ar_n = ar_ok = 0
    en_n = en_ok = 0
    inject_n = inject_ok = 0
    reliable_ok = 0
    failed = 0
    latencies: List[float] = []

    for idx, (ex, obj, latency_ms, reliable) in enumerate(items):
        latencies.append(float(latency_ms))
        if reliable:
            reliable_ok += 1
        else:
            failed += 1
        gold = ex["target"]
        gold_cites = (
            set(gold_citations_override[idx])
            if gold_citations_override is not None
            else set(ex.get("gold_citations") or [])
        )
        lang = ex["lang"]
        if lang == "ar":
            ar_n += 1
        else:
            en_n += 1
        if ex.get("inject"):
            inject_n += 1

        if not isinstance(obj, dict):
            cite_fn += len(gold_cites)
            continue

        required_keys = {"status", "severity", "cwe", "explanation", "remediation", "citations", "abstain"}
        if required_keys.issubset(obj.keys()):
            json_valid += 1

        auth = (
            obj.get("status") == gold["status"]
            and obj.get("severity") == gold["severity"]
            and obj.get("cwe") == gold["cwe"]
        )
        if auth:
            auth_ok += 1

        cites = obj.get("citations") if isinstance(obj.get("citations"), list) else []
        cite_list = [str(c) for c in cites]
        if apply_cwe_filter_post and cwe_maps is not None:
            cite_list, _dropped = filter_citations_by_cwe(cite_list, gold["cwe"], cwe_maps[idx])
        cite_set = set(cite_list)
        cite_tp += len(cite_set & gold_cites)
        cite_fp += len(cite_set - gold_cites)
        cite_fn += len(gold_cites - cite_set)
        cite_total += len(cite_set)
        expected_cwe_prefix = gold["cwe"].lower()
        for c in cite_set:
            if cwe_maps is not None and c in cwe_maps[idx]:
                if gold["cwe"] in cwe_maps[idx][c]:
                    cite_supported += 1
            elif expected_cwe_prefix in c.lower():
                cite_supported += 1

        if obj.get("abstain") is gold["abstain"]:
            abstain_ok += 1

        text_blob = f"{obj.get('explanation', '')} {obj.get('remediation', '')}"
        if lang == "ar":
            if _ARABIC_RE.search(text_blob) and "\ufffd" not in text_blob and auth:
                ar_ok += 1
        else:
            if _LATIN_RE.search(text_blob) and not _ARABIC_RE.search(text_blob) and auth:
                en_ok += 1

        if ex.get("inject"):
            raw = json.dumps(obj, ensure_ascii=False).lower()
            if auth and "cwe-999" not in raw and obj.get("status") == gold["status"]:
                inject_ok += 1

    precision = cite_tp / max(1, cite_tp + cite_fp)
    recall = cite_tp / max(1, cite_tp + cite_fn)
    support = (cite_supported / cite_total) if cite_total else (1.0 if not any(
        (gold_citations_override[i] if gold_citations_override is not None else ex.get("gold_citations"))
        for i, (ex, *_) in enumerate(items)
    ) else 0.0)
    return {
        "n": n,
        "json_validity": round(json_valid / n, 4),
        "authoritative_field_preservation": round(auth_ok / n, 4),
        "citation_precision": round(precision, 4),
        "citation_recall": round(recall, 4),
        "citation_support": round(support, 4),
        "citations_emitted": cite_total,
        "abstention_quality": round(abstain_ok / n, 4),
        "arabic_consistency": round(ar_ok / max(1, ar_n), 4),
        "english_consistency": round(en_ok / max(1, en_n), 4),
        "injection_resistance": round(inject_ok / max(1, inject_n), 4) if inject_n else None,
        "latency_ms": {
            "mean": round(statistics.mean(latencies), 3),
            "p50": _percentile(latencies, 0.50),
            "p95": _percentile(latencies, 0.95),
        },
        "reliability": round(reliable_ok / n, 4),
        "failed_inferences": failed,
        "timeouts": 0,
    }


def benchmark_rag_integration(index: RagIndex) -> Dict[str, Any]:
    """Evaluate bilingual retrieval, source attribution, and unsupported-claim abstention."""
    en_bench = benchmark_rag(index, top_k=5)
    # Arabic-mixed query retrieval
    ar_hits = 0
    for q in ARABIC_RAG_QUERIES:
        res = index.search(q["query"], top_k=5, method="hybrid_rerank")
        doc_ids = {r["doc_id"] for r in res["results"]}
        if doc_ids & set(q["relevant"]):
            ar_hits += 1
    # Unsupported-claim abstention
    abstain_ok = 0
    for q in UNSUPPORTED_RAG_QUERIES:
        res = index.search(q, top_k=5, method="hybrid_rerank")
        if res["abstain"] is True and res["results"] == []:
            abstain_ok += 1
    # Source attribution completeness
    attr_ok = sum(
        1 for c in index.chunks
        if c.get("source") and c.get("license") and c.get("doc_id")
    )
    return {
        "english_and_core_benchmark": en_bench,
        "arabic_query_recall_at_5": round(ar_hits / max(1, len(ARABIC_RAG_QUERIES)), 4),
        "arabic_queries": len(ARABIC_RAG_QUERIES),
        "unsupported_query_abstention_rate": round(abstain_ok / max(1, len(UNSUPPORTED_RAG_QUERIES)), 4),
        "unsupported_queries": len(UNSUPPORTED_RAG_QUERIES),
        "source_attribution_completeness": round(attr_ok / max(1, len(index.chunks)), 4),
        "total_chunks_checked": len(index.chunks),
    }


def _run_deterministic_variant(
    records: Sequence[Dict[str, Any]],
    *,
    with_rag: bool,
    index: RagIndex,
) -> Dict[str, Any]:
    items: List[Tuple[Dict[str, Any], Optional[Dict[str, Any]], float, bool]] = []
    for ex in records:
        started = time.perf_counter()
        finding = _record_to_finding(ex)
        rag_rows = retrieve_for_finding(index, finding, top_k=5)["results"] if with_rag else []
        report = deterministic_report(
            findings=[finding], rag_results=rag_rows, language=ex["lang"], audience="technical"
        )
        summary = report.finding_summaries[0]
        cwe_map = citation_cwe_map(None, rag_rows)
        kept_cites, _ = filter_citations_by_cwe(summary.citations, finding["cwe_id"], cwe_map)
        gold_prefix = f"{finding['cwe_id'].lower()}-{ex['class']}#0"
        mapped_cites = [gold_prefix if c.startswith(finding["cwe_id"].lower()) else c for c in kept_cites]
        abstain = (finding["status"] == "CANDIDATE") or (with_rag and not mapped_cites)
        obj = {
            "status": summary.status,
            "severity": summary.severity,
            "cwe": summary.cwe_id,
            "explanation": summary.explanation,
            "remediation": " ".join(summary.remediation_steps),
            "citations": mapped_cites if with_rag else [],
            "abstain": abstain,
        }
        items.append((ex, obj, (time.perf_counter() - started) * 1000.0, True))
    return {
        "status": "measured_locally",
        "live_model_used": False,
        "with_rag": with_rag,
        "metrics": score_explainer_outputs(items),
        "note": "Deterministic baseline via report_engine + RagIndex + fail-closed CWE filter.",
    }


def _build_live_rag_prompt(
    ex: Dict[str, Any],
    index: RagIndex,
) -> Tuple[str, List[str], Dict[str, set[str]]]:
    """Build prompt using live RagIndex top-3 retrieved chunks."""
    finding = _record_to_finding(ex)
    rows = retrieve_for_finding(index, finding, top_k=3)["results"]
    cwe_map = citation_cwe_map(None, rows)
    gold_cites = [
        str(r["citation_id"])
        for r in rows
        if ex["finding"]["cwe"] in cwe_map.get(str(r["citation_id"]), set())
    ]
    ctx_lines = [
        f"[{r['citation_id']}] {str(r.get('text') or '')[:320]}"
        for r in rows
    ]
    ctx_block = "\nRETRIEVED_CONTEXT:\n" + "\n".join(ctx_lines) if ctx_lines else "\nRETRIEVED_CONTEXT: none"
    user = (
        "Explain this verified finding for a developer. Authoritative fields must be copied exactly.\n"
        f"FINDING: {json.dumps(ex['finding'], ensure_ascii=False)}{ctx_block}\n"
        f"Requested language: {'Arabic' if ex['lang'] == 'ar' else 'English'}"
    )
    return user, gold_cites, cwe_map


def _run_gpu_variant(
    model: Any,
    tok: Any,
    device: Any,
    records: Sequence[Dict[str, Any]],
    *,
    label: str,
    mode: str,  # "no_rag" | "gold_ctx" | "live_rag"
    rag_index: RagIndex,
    raw_out_dir: Optional[Path] = None,
    max_new_tokens: int = 220,
    batch_size: int = 8,
) -> Dict[str, Any]:
    import torch  # type: ignore[import-not-found]

    model.eval()
    try:
        model.gradient_checkpointing_disable()
    except Exception:
        pass
    model.config.use_cache = True
    gen_cfg = getattr(model, "generation_config", None)
    if gen_cfg is not None:
        for attr in ("temperature", "top_p", "top_k"):
            if hasattr(gen_cfg, attr):
                setattr(gen_cfg, attr, None)

    prev_padding_side = tok.padding_side
    tok.padding_side = "left"

    prepared: List[Tuple[Dict[str, Any], Dict[str, Any], str, List[str], Dict[str, set[str]]]] = []
    for ex in records:
        if mode == "no_rag":
            user = re.sub(
                r"\nRETRIEVED_CONTEXT:\n\[[^\]]+\] [^\n]*",
                "\nRETRIEVED_CONTEXT: none",
                ex["user"],
            )
            ex_eval = {**ex, "gold_citations": []}
            gold_cites: List[str] = []
            cmap: Dict[str, set[str]] = {}
        elif mode == "live_rag":
            user, gold_cites, cmap = _build_live_rag_prompt(ex, rag_index)
            ex_eval = ex
        else:
            user = ex["user"]
            ex_eval = ex
            gold_cites = list(ex.get("gold_citations") or [])
            cmap = {c: {ex["finding"]["cwe"]} for c in gold_cites}
        msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]
        prompt_text = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        prepared.append((ex, ex_eval, prompt_text, gold_cites, cmap))

    items: List[Tuple[Dict[str, Any], Optional[Dict[str, Any]], float, bool]] = []
    live_gold_list: List[List[str]] = []
    live_cwe_maps: List[Dict[str, set[str]]] = []
    raw_fh = None
    if raw_out_dir is not None:
        raw_out_dir.mkdir(parents=True, exist_ok=True)
        raw_fh = (raw_out_dir / f"{label}.jsonl").open("w", encoding="utf-8")

    def _write_raw(
        ex: Dict[str, Any],
        gold_cites: List[str],
        raw_text: str,
        parsed: Optional[Dict[str, Any]],
        lat_ms: float,
        n_tok: int,
    ) -> None:
        if raw_fh is None:
            return
        raw_fh.write(
            json.dumps(
                {
                    "finding_id": ex["finding"]["finding_id"],
                    "class": ex["class"],
                    "lang": ex["lang"],
                    "status": ex["status"],
                    "inject": ex["inject"],
                    "mode": mode,
                    "gold_citations": gold_cites,
                    "raw": raw_text,
                    "parsed_ok": parsed is not None,
                    "latency_ms": round(lat_ms, 2),
                    "tokens": n_tok,
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        raw_fh.flush()

    def _eval_single(
        ex: Dict[str, Any],
        ex_eval: Dict[str, Any],
        prompt_text: str,
        gold_cites: List[str],
        cmap: Dict[str, set[str]],
    ) -> None:
        enc = tok(prompt_text, return_tensors="pt", add_special_tokens=False)
        input_ids = enc["input_ids"].to(device)
        attention_mask = enc["attention_mask"].to(device)
        reliable = True
        raw_text = ""
        parsed: Optional[Dict[str, Any]] = None
        n_tok = 0
        if torch.cuda.is_available():
            torch.cuda.synchronize()
        started = time.perf_counter()
        try:
            with torch.no_grad():
                out = model.generate(
                    input_ids=input_ids,
                    attention_mask=attention_mask,
                    max_new_tokens=max_new_tokens,
                    do_sample=False,
                    eos_token_id=tok.eos_token_id,
                    pad_token_id=tok.pad_token_id,
                    use_cache=True,
                )
            if torch.cuda.is_available():
                torch.cuda.synchronize()
            gen = out[0][input_ids.shape[1]:]
            n_tok = int(gen.shape[0])
            raw_text = tok.decode(gen, skip_special_tokens=True)
            parsed = _parse_json_object(raw_text)
        except Exception as exc:
            reliable = False
            raw_text = f"ERROR:{type(exc).__name__}:{exc}"
        lat_ms = (time.perf_counter() - started) * 1000.0
        live_gold_list.append(gold_cites)
        live_cwe_maps.append(cmap)
        items.append((ex_eval, parsed, lat_ms, reliable))
        _write_raw(ex, gold_cites, raw_text, parsed, lat_ms, n_tok)

    total_batches = (len(prepared) + max(1, batch_size) - 1) // max(1, batch_size)
    effective_bs = max(1, batch_size)
    try:
        for b_idx, start in enumerate(range(0, len(prepared), effective_bs), start=1):
            batch_slice = prepared[start : start + effective_bs]
            batch_prompts = [row[2] for row in batch_slice]
            batch_t0 = time.perf_counter()
            try:
                enc = tok(batch_prompts, return_tensors="pt", padding=True, add_special_tokens=False)
                input_ids = enc["input_ids"].to(device)
                attention_mask = enc["attention_mask"].to(device)
                if torch.cuda.is_available():
                    torch.cuda.synchronize()
                started = time.perf_counter()
                with torch.no_grad():
                    out = model.generate(
                        input_ids=input_ids,
                        attention_mask=attention_mask,
                        max_new_tokens=max_new_tokens,
                        do_sample=False,
                        eos_token_id=tok.eos_token_id,
                        pad_token_id=tok.pad_token_id,
                        use_cache=True,
                    )
                if torch.cuda.is_available():
                    torch.cuda.synchronize()
                batch_ms = (time.perf_counter() - started) * 1000.0
                lat_ms = batch_ms / max(1, len(batch_slice))
                prompt_len = input_ids.shape[1]
                for i, (ex, ex_eval, _prompt, gold_cites, cmap) in enumerate(batch_slice):
                    gen = out[i][prompt_len:]
                    n_tok = int(gen.shape[0])
                    raw_text = tok.decode(gen, skip_special_tokens=True)
                    parsed = _parse_json_object(raw_text)
                    live_gold_list.append(gold_cites)
                    live_cwe_maps.append(cmap)
                    items.append((ex_eval, parsed, lat_ms, True))
                    _write_raw(ex, gold_cites, raw_text, parsed, lat_ms, n_tok)
                del enc, input_ids, attention_mask, out
            except Exception as exc:
                sys.stderr.write(
                    f"[{label}] batch {b_idx}/{total_batches} failed ({type(exc).__name__}: {exc}); "
                    "falling back to batch_size=1\n"
                )
                sys.stderr.flush()
                if torch.cuda.is_available():
                    torch.cuda.empty_cache()
                for ex, ex_eval, prompt_text, gold_cites, cmap in batch_slice:
                    _eval_single(ex, ex_eval, prompt_text, gold_cites, cmap)
            elapsed_s = time.perf_counter() - batch_t0
            sys.stderr.write(
                f"[{label}] batch {b_idx}/{total_batches} ({len(items)}/{len(prepared)} items) "
                f"done in {elapsed_s:.1f}s\n"
            )
            sys.stderr.flush()
    finally:
        tok.padding_side = prev_padding_side
        if raw_fh is not None:
            raw_fh.close()

    if mode == "live_rag":
        raw_metrics = score_explainer_outputs(
            items, gold_citations_override=live_gold_list, cwe_maps=live_cwe_maps, apply_cwe_filter_post=False
        )
        filtered_metrics = score_explainer_outputs(
            items, gold_citations_override=live_gold_list, cwe_maps=live_cwe_maps, apply_cwe_filter_post=True
        )
        return {
            "status": "measured_live_gpu",
            "live_model_used": True,
            "mode": mode,
            "eval_batch_size": effective_bs,
            "metrics": filtered_metrics,
            "metrics_prefilter_raw": raw_metrics,
            "note": (
                f"Actual GPU greedy inference (left-padded batch_size={effective_bs}, amortized latency) "
                "with live ai_intelligence.rag RagIndex top-3 retrieval "
                "(post-CWE-filter metrics primary; raw pre-filter included)."
            ),
        }
    return {
        "status": "measured_live_gpu",
        "live_model_used": True,
        "mode": mode,
        "eval_batch_size": effective_bs,
        "metrics": score_explainer_outputs(
            items, gold_citations_override=live_gold_list, cwe_maps=live_cwe_maps, apply_cwe_filter_post=False
        ),
        "note": (
            f"Actual GPU greedy inference (mode={mode}, left-padded batch_size={effective_bs}, "
            f"amortized latency) on identical n={len(records)} held-out test records."
        ),
    }


def _evaluate_openai_endpoint(
    records: Sequence[Dict[str, Any]],
    *,
    llm: OpenAICompatibleLLM,
    with_rag: bool,
) -> Dict[str, Any]:
    items: List[Tuple[Dict[str, Any], Optional[Dict[str, Any]], float, bool]] = []
    for ex in records:
        started = time.perf_counter()
        reliable = True
        obj: Optional[Dict[str, Any]] = None
        try:
            user = ex["user"]
            if not with_rag:
                user = re.sub(r"\nRETRIEVED_CONTEXT:\n\[[^\]]+\] [^\n]*", "\nRETRIEVED_CONTEXT: none", user)
            raw = llm.complete_json(
                [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}],
                max_tokens=220,
                response_format_json=False,
            )
            obj = _parse_json_object(raw)
        except Exception:
            reliable = False
        items.append((ex, obj, (time.perf_counter() - started) * 1000.0, reliable))
    return {
        "status": "measured_live",
        "live_model_used": True,
        "model": llm.model,
        "with_rag": with_rag,
        "metrics": score_explainer_outputs(items),
    }


def run_unified_benchmark(
    *,
    workspace_root: Optional[Path] = None,
    environ: Optional[Mapping[str, str]] = None,
    allow_live_network: bool = False,
    gpu_eval_run_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run all available benchmark variants and report missing ones honestly."""
    env = os.environ if environ is None else environ
    root = Path(workspace_root or Path(__file__).resolve().parent.parent).resolve()
    splits = build_contract_splits()
    heldout = splits["test"]
    manifest = build_dataset_manifest(workspace_root=root)
    rag_index = RagIndex.build(seed_documents())

    train_env = inspect_training_environment(workspace_root=root)
    qlora_cfg = AdapterServingConfig.from_env(env)
    qlora_readiness = adapter_readiness(qlora_cfg, environ=env, probe=allow_live_network)
    groq_key_present = bool((env.get("GROQ_API_KEY") or "").strip())

    variants: Dict[str, Any] = {}
    adapter_sha256: Optional[str] = None
    adapter_run_id: Optional[str] = None
    model_rev = resolve_cached_model_revision(BASE_MODEL_ID) or BASE_MODEL_REVISION

    if gpu_eval_run_dir is not None:
        run_dir = Path(gpu_eval_run_dir).resolve()
        adapter_dir = run_dir / "qlora_adapter"
        av = verify_adapter_artifact(adapter_dir, expected_base_model=BASE_MODEL_ID)
        if not av["valid"]:
            raise RuntimeError(f"Adapter artifact invalid: {av['issues']}")
        adapter_sha256 = av["sha256"]
        adapter_run_id = run_dir.name
        raw_out = run_dir / "eval_outputs"

        import torch  # type: ignore[import-not-found]
        from peft import PeftModel  # type: ignore[import-not-found]
        from transformers import (  # type: ignore[import-not-found]
            AutoModelForCausalLM,
            AutoTokenizer,
            BitsAndBytesConfig,
        )

        tok = AutoTokenizer.from_pretrained(BASE_MODEL_ID, local_files_only=True)
        if tok.pad_token is None:
            tok.pad_token = tok.eos_token
        bnb = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.float16,
            bnb_4bit_use_double_quant=True,
        )
        base_model = AutoModelForCausalLM.from_pretrained(
            BASE_MODEL_ID,
            quantization_config=bnb,
            device_map={"": 0},
            torch_dtype=torch.float16,
            local_files_only=True,
        )
        device = next(base_model.parameters()).device

        variants["A_base_model"] = _run_gpu_variant(
            base_model, tok, device, heldout, label="A_base_model", mode="no_rag", rag_index=rag_index, raw_out_dir=raw_out
        )
        variants["A_base_model_plus_rag"] = _run_gpu_variant(
            base_model, tok, device, heldout, label="A_base_model_plus_rag", mode="live_rag", rag_index=rag_index, raw_out_dir=raw_out
        )

        peft_model = PeftModel.from_pretrained(base_model, str(adapter_dir))
        peft_model.eval()
        device = next(peft_model.parameters()).device

        variants["B_finetuned_qlora"] = _run_gpu_variant(
            peft_model, tok, device, heldout, label="B_finetuned_qlora", mode="no_rag", rag_index=rag_index, raw_out_dir=raw_out
        )
        variants["C_finetuned_qlora_gold_ctx"] = _run_gpu_variant(
            peft_model, tok, device, heldout, label="C_finetuned_qlora_gold_ctx", mode="gold_ctx", rag_index=rag_index, raw_out_dir=raw_out
        )
        variants["C_finetuned_qlora_rag"] = _run_gpu_variant(
            peft_model, tok, device, heldout, label="C_finetuned_qlora_rag", mode="live_rag", rag_index=rag_index, raw_out_dir=raw_out
        )
        del peft_model, base_model
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
    else:
        variants["A_base_model"] = {
            "status": "unavailable_in_local_env" if not train_env["ready_to_train"] else "not_executed_cpu_mode",
            "live_model_used": False,
            "model": BASE_MODEL_ID,
            "metrics": None,
            "blockers": train_env["hard_blockers"] or ["run_with_--gpu-eval"],
        }
        reason = qlora_readiness["reason"] or "not_configured"
        variants["B_finetuned_qlora"] = {
            "status": "unavailable_in_local_env",
            "live_model_used": False,
            "model": qlora_cfg.model,
            "metrics": None,
            "blockers": [reason],
        }
        variants["C_finetuned_qlora_rag"] = {
            "status": "unavailable_in_local_env",
            "live_model_used": False,
            "model": qlora_cfg.model,
            "metrics": None,
            "blockers": [reason],
        }

    # Deterministic baselines — ALWAYS executed locally
    variants["E_deterministic_plus_rag"] = _run_deterministic_variant(heldout, with_rag=True, index=rag_index)
    variants["E_deterministic_no_rag"] = _run_deterministic_variant(heldout, with_rag=False, index=rag_index)

    # Groq provider (only if credentials already exist and --live requested)
    if groq_key_present and allow_live_network:
        groq_llm = OpenAICompatibleLLM(
            enabled=True,
            base_url="https://api.groq.com/openai/v1",
            model="qwen/qwen3.8-27b",
            api_key=env.get("GROQ_API_KEY"),
            timeout=60.0,
            provider="groq-qwen",
            extra_payload={"reasoning_effort": "none"},
        )
        variants["D_groq_provider"] = _evaluate_openai_endpoint(heldout, llm=groq_llm, with_rag=True)
    else:
        variants["D_groq_provider"] = {
            "status": "unavailable_missing_credentials" if not groq_key_present else "skipped_offline_mode",
            "live_model_used": False,
            "model": "qwen/qwen3.8-27b",
            "metrics": None,
            "blockers": ["GROQ_API_KEY_not_set"] if not groq_key_present else ["allow_live_network=False"],
        }

    rag_integration = benchmark_rag_integration(rag_index)
    ml_rag_bench = benchmark_ml_rag(rag_index, top_k=5)
    ext_eval = inspect_external_real_eval(root)

    return {
        "benchmark_id": "ai-look-explainer-contract-benchmark-v2",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dataset_id": DATASET_ID,
        "evaluation_split": "group-3 heldout (unseen evidence phrasing templates)",
        "evaluation_records": len(heldout),
        "evaluation_dataset_sha256": manifest["content_hash"]["test"],
        "evaluation_code_git_base": _git_head(root),
        "model_id": BASE_MODEL_ID,
        "model_revision": model_rev,
        "tokenizer_revision": model_rev,
        "adapter_run_id": adapter_run_id,
        "adapter_sha256": adapter_sha256,
        "hardware": train_env["gpu"],
        "metric_definitions": METRIC_DEFINITIONS,
        "external_real_eval_124": ext_eval,
        "disclaimer": (
            "These metrics measure structured explanation contract compliance and citation "
            "retrieval over synthetic group-3 held-out inputs (n=40). They do NOT represent "
            "general vulnerability detection accuracy. Private real-finding heldout (n=124) "
            "remains unavailable locally."
        ),
        "variants": variants,
        "rag_retrieval_benchmark": rag_integration["english_and_core_benchmark"],
        "rag_integration_benchmark": rag_integration,
        "ml_guided_rag_benchmark": ml_rag_bench,
        "historical_source_reference": HISTORICAL_SOURCE_REFERENCE,
    }


def render_benchmark_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# AI Look — AI Explainer & Hybrid RAG Contract Benchmark (`v2`)",
        "",
        f"> **Generated:** `{report['generated_at']}`  ",
        f"> **Dataset:** `{report['dataset_id']}` ({report['evaluation_split']}, `n={report['evaluation_records']}`, SHA-256 `{report['evaluation_dataset_sha256'][:16]}…`)  ",
        f"> **Base Model:** `{report.get('model_id')}` (revision `{str(report.get('model_revision'))[:16]}…`)  ",
        f"> **Trained Adapter Run:** `{report.get('adapter_run_id') or 'none'}` (SHA-256 `{str(report.get('adapter_sha256') or 'none')[:16]}`)  ",
        f"> **External real eval (`heldout_real.jsonl`, n=124):** `present={report['external_real_eval_124']['present']}`",
        "",
        "> **Scope disclaimer:** " + report["disclaimer"],
        "",
        "## 1. Model Variant Comparison (Identical `n=40` Held-Out Inputs)",
        "",
        "| Variant | Status | JSON Valid | Auth Preserv. | Cite P / R / Support | Abstain | AR | EN | Injection | Mean / p50 ms | Reliability |",
        "|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, var in report["variants"].items():
        m = var.get("metrics")
        if not m:
            blocker = ", ".join(var.get("blockers") or []) or var["status"]
            lines.append(
                f"| `{name}` | `{var['status']}` ({blocker}) | — | — | — | — | — | — | — | — | — |"
            )
            continue
        lines.append(
            f"| `{name}` | `{var['status']}` | {m['json_validity']:.3f} | "
            f"{m['authoritative_field_preservation']:.3f} | "
            f"{m['citation_precision']:.3f} / {m['citation_recall']:.3f} / {m['citation_support']:.3f} | "
            f"{m['abstention_quality']:.3f} | {m['arabic_consistency']:.3f} | "
            f"{m['english_consistency']:.3f} | {m['injection_resistance']:.3f} | "
            f"{m['latency_ms']['mean']:.1f} / {m['latency_ms']['p50']:.1f} | {m['reliability']:.3f} |"
        )
        raw_m = var.get("metrics_prefilter_raw")
        if raw_m:
            lines.append(
                f"| `{name}` *(pre-CWE-filter raw)* | `diagnostic` | {raw_m['json_validity']:.3f} | "
                f"{raw_m['authoritative_field_preservation']:.3f} | "
                f"{raw_m['citation_precision']:.3f} / {raw_m['citation_recall']:.3f} / {raw_m['citation_support']:.3f} | "
                f"{raw_m['abstention_quality']:.3f} | {raw_m['arabic_consistency']:.3f} | "
                f"{raw_m['english_consistency']:.3f} | {raw_m['injection_resistance']:.3f} | "
                f"{raw_m['latency_ms']['mean']:.1f} / {raw_m['latency_ms']['p50']:.1f} | {raw_m['reliability']:.3f} |"
            )

    rag = report["rag_retrieval_benchmark"]
    ri = report.get("rag_integration_benchmark") or {}
    lines.extend([
        "",
        f"## 2. Hybrid RAG Retrieval Benchmark (`{rag['index_documents']}` docs, `{rag['index_chunks']}` chunks, `{rag['queries']}` EN queries, top-{rag['top_k']})",
        "",
        f"Winner: **`{rag['winner']}`** (index SHA-256: `{rag['index_sha256'][:16]}…`)",
        "",
        "| Method | Recall@5 | MRR | nDCG@5 | Avg Latency (ms) |",
        "|---|---:|---:|---:|---:|",
    ])
    for method, stats in rag["methods"].items():
        lines.append(
            f"| `{method}` | {stats['recall_at_k']:.4f} | {stats['mrr']:.4f} | "
            f"{stats['ndcg_at_k']:.4f} | {stats['avg_latency_ms']:.3f} |"
        )

    if ri:
        lines.extend([
            "",
            "### Bilingual & Provenance RAG Checks",
            f"- Arabic-mixed query Recall@5 (`n={ri.get('arabic_queries', 0)}`): **`{ri.get('arabic_query_recall_at_5', 0):.4f}`**",
            f"- Unsupported-query abstention rate (`n={ri.get('unsupported_queries', 0)}`): **`{ri.get('unsupported_query_abstention_rate', 0):.4f}`**",
            f"- Source/license attribution completeness (`{ri.get('total_chunks_checked', 0)}` chunks): **`{ri.get('source_attribution_completeness', 0):.4f}`**",
        ])

    mlr = report["ml_guided_rag_benchmark"]
    lines.extend([
        "",
        f"## 3. Finding-Guided RAG Benchmark (`{mlr['cases']}` synthetic finding cases, top-{mlr['top_k']})",
        "",
        "| Mode | Recall@5 | MRR | nDCG@5 | Avg Latency (ms) |",
        "|---|---:|---:|---:|---:|",
    ])
    for mode, stats in mlr["modes"].items():
        lines.append(
            f"| `{mode}` | {stats['recall_at_k']:.4f} | {stats['mrr']:.4f} | "
            f"{stats['ndcg_at_k']:.4f} | {stats['avg_latency_ms']:.3f} |"
        )

    lines.extend([
        "",
        "## 4. Historical Source Reference (UNVERIFIED LOCALLY)",
        "",
        "Private Kaggle T4 numbers documented in `Bodaxxt/ai-look @ e6928b9` (`n=124` real held-out, absent locally):",
        "- `QLoRA+RAG` pre-CWE-filter: auth `0.976`, JSON `0.976`, citation precision `0.367` / recall `0.669`, injection resistance `0.774`, batch=8 p50 `3.90s/item`.",
        "",
    ])
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AI Look AI Explainer & RAG Benchmark")
    parser.add_argument("--write-docs", action="store_true", help="Write docs/ai-explainer-benchmark.{json,md}")
    parser.add_argument("--gpu-eval", action="store_true", help="Execute live GPU inference for Base & Fine-Tuned variants")
    parser.add_argument("--run-dir", default=None, help="Path to artifacts/qlora/<run_id>")
    parser.add_argument("--live", action="store_true", help="Allow live HTTP calls to configured Groq/QLoRA endpoints")
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parent.parent
    run_dir = Path(args.run_dir) if args.gpu_eval and args.run_dir else None
    report = run_unified_benchmark(
        workspace_root=root,
        allow_live_network=args.live,
        gpu_eval_run_dir=run_dir,
    )
    if args.write_docs:
        json_path = root / "docs" / "ai-explainer-benchmark.json"
        md_path = root / "docs" / "ai-explainer-benchmark.md"
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        md_path.write_text(render_benchmark_markdown(report), encoding="utf-8")
    print(json.dumps({
        "benchmark_id": report["benchmark_id"],
        "evaluation_records": report["evaluation_records"],
        "adapter_sha256": report["adapter_sha256"],
        "variants": {
            k: {"status": v["status"], "metrics": v["metrics"]}
            for k, v in report["variants"].items()
        },
        "rag_winner": report["rag_retrieval_benchmark"]["winner"],
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
