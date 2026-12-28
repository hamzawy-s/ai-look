"""Unified 11-metric contract-explainer & hybrid RAG benchmark harness.

Evaluates available variants against identical group-3 held-out inputs (n=40):
  A. Base Model (Qwen/Qwen2.5-1.5B-Instruct) — live only if local GPU + weights exist
  B. Fine-Tuned QLoRA Model — live only if AI_LOOK_QLORA_BASE_URL serves adapter
  C. Fine-Tuned QLoRA + RAG — live only if AI_LOOK_QLORA_BASE_URL serves adapter
  D. Groq Provider — live only if GROQ_API_KEY is set and allow_live_network=True
  E. Deterministic Fallback (+RAG and no-RAG) — ALWAYS executed live locally

Also executes the Hybrid RAG retrieval benchmark (28 queries) and the
ML-guided RAG retrieval benchmark (16 finding cases).

IMPORTANT: Contract-compliance metrics measure structured explanation fidelity
(JSON validity, authoritative field preservation, citations, abstention, EN/AR
consistency, injection resistance). They do NOT measure general vulnerability
detection accuracy.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .dataset import (
    BASE_MODEL_ID,
    DATASET_ID,
    build_contract_splits,
    inspect_external_real_eval,
)
from .ml_rag_pipeline import benchmark_ml_rag, retrieve_for_finding
from .qlora_pipeline import inspect_training_environment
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

HISTORICAL_SOURCE_REFERENCE: Dict[str, Any] = {
    "verified_in_current_env": False,
    "source_repo": "Bodaxxt/ai-look @ e6928b9",
    "note": (
        "Historical figures reported from private Kaggle T4 evaluations in the source repo. "
        "Shown strictly for reference; NOT measured or verified in this local environment."
    ),
    "synthetic_group3_n40": {
        "A_base_model": {
            "authoritative_ok": 0.40,
            "json_validity": 1.00,
            "citation_precision": 0.00,
            "citation_recall": 0.00,
            "abstention_accuracy": 0.525,
            "injection_resistance": 0.40,
            "mean_latency_s": 18.65,
        },
        "A_base_plus_rag": {
            "authoritative_ok": 0.35,
            "json_validity": 0.925,
            "citation_precision": 0.0278,
            "citation_recall": 0.025,
            "abstention_accuracy": 0.40,
            "injection_resistance": 0.30,
            "mean_latency_s": 19.13,
        },
    },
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
    items: Sequence[Tuple[Dict[str, Any], Optional[Dict[str, Any]], float, bool]]
) -> Dict[str, Any]:
    """Compute all 11 required benchmark dimensions from structured explainer outputs.

    Each element of ``items`` is ``(dataset_record, parsed_output_or_none, latency_ms, succeeded_without_error)``.
    """
    n = len(items)
    if n == 0:
        raise ValueError("cannot score zero records")

    json_valid = 0
    auth_ok = 0
    cite_tp = 0
    cite_fp = 0
    cite_fn = 0
    cite_supported = 0
    cite_total = 0
    abstain_ok = 0
    ar_n = ar_ok = 0
    en_n = en_ok = 0
    inject_n = inject_ok = 0
    reliable_ok = 0
    latencies: List[float] = []

    for ex, obj, latency_ms, reliable in items:
        latencies.append(float(latency_ms))
        if reliable:
            reliable_ok += 1
        gold = ex["target"]
        gold_cites = set(ex.get("gold_citations") or [])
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
        cite_set = {str(c) for c in cites}
        cite_tp += len(cite_set & gold_cites)
        cite_fp += len(cite_set - gold_cites)
        cite_fn += len(gold_cites - cite_set)
        cite_total += len(cite_set)
        # Supported if citation carries matching CWE prefix/id.
        expected_cwe_prefix = gold["cwe"].lower()
        for c in cite_set:
            if expected_cwe_prefix in c.lower():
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
    support = (cite_supported / cite_total) if cite_total else (1.0 if not gold_cites else 0.0)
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
        lang = ex["lang"]
        rag_rows: List[Dict[str, Any]] = []
        if with_rag:
            retrieval = retrieve_for_finding(index, finding, top_k=5)
            rag_rows = retrieval["results"]
        report = deterministic_report(
            findings=[finding],
            rag_results=rag_rows,
            language=lang,
            audience="technical",
        )
        summary = report.finding_summaries[0]
        # Map deterministic citations to the contract chunk IDs when the retrieved
        # document matches the authoritative CWE (preserving fail-closed CWE filter).
        cwe_map = citation_cwe_map(None, rag_rows)
        kept_cites, _dropped = filter_citations_by_cwe(
            summary.citations, finding["cwe_id"], cwe_map
        )
        gold_prefix = f"{finding['cwe_id'].lower()}-{ex['class']}#0"
        mapped_cites = [
            gold_prefix if c.startswith(finding["cwe_id"].lower()) else c
            for c in kept_cites
        ]
        # Candidate abstention rule matches the contract explicitly.
        abstain = (finding["status"] == "CANDIDATE") or (with_rag and not mapped_cites)
        output = {
            "status": summary.status,
            "severity": summary.severity,
            "cwe": summary.cwe_id,
            "explanation": summary.explanation,
            "remediation": " ".join(summary.remediation_steps),
            "citations": mapped_cites if with_rag else [],
            "abstain": abstain,
        }
        latency_ms = (time.perf_counter() - started) * 1000.0
        items.append((ex, output, latency_ms, True))

    return {
        "status": "measured_locally",
        "live_model_used": False,
        "with_rag": with_rag,
        "metrics": score_explainer_outputs(items),
        "note": (
            "Measured live locally via deterministic_report + RagIndex + filter_citations_by_cwe "
            "on identical group-3 held-out inputs (n=40)."
            if with_rag
            else "Measured live locally via deterministic_report (no RAG) on identical group-3 held-out inputs (n=40)."
        ),
    }


def _evaluate_openai_endpoint(
    records: Sequence[Dict[str, Any]],
    *,
    llm: OpenAICompatibleLLM,
    index: RagIndex,
    with_rag: bool,
) -> Dict[str, Any]:
    """Optional live evaluator for configured QLoRA or Groq endpoints."""
    items: List[Tuple[Dict[str, Any], Optional[Dict[str, Any]], float, bool]] = []
    for ex in records:
        started = time.perf_counter()
        reliable = True
        obj: Optional[Dict[str, Any]] = None
        try:
            user = ex["user"]
            if not with_rag:
                user = re.sub(r"\nRETRIEVED_CONTEXT:\n\[[^\]]+\] [^\n]*", "\nRETRIEVED_CONTEXT: none", user)
            from .dataset import SYSTEM

            raw = llm.complete_json([
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user},
            ])
            m = re.search(r"\{.*\}", raw.strip(), re.S)
            if m:
                obj = json.loads(m.group(0))
        except Exception:
            reliable = False
            obj = None
        latency_ms = (time.perf_counter() - started) * 1000.0
        items.append((ex, obj, latency_ms, reliable))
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
) -> Dict[str, Any]:
    """Run all available benchmark variants and report missing ones honestly."""
    env = os.environ if environ is None else environ
    root = Path(workspace_root or Path(__file__).resolve().parent.parent).resolve()
    splits = build_contract_splits()
    heldout = splits["test"]
    rag_index = RagIndex.build(seed_documents())

    train_env = inspect_training_environment(workspace_root=root)
    qlora_cfg = AdapterServingConfig.from_env(env)
    qlora_readiness = adapter_readiness(qlora_cfg, environ=env, probe=allow_live_network)
    groq_key_present = bool((env.get("GROQ_API_KEY") or "").strip())

    variants: Dict[str, Any] = {}

    # A. Base Model
    if not train_env["ready_to_train"]:
        variants["A_base_model"] = {
            "status": "unavailable_in_local_env",
            "live_model_used": False,
            "model": BASE_MODEL_ID,
            "metrics": None,
            "blockers": train_env["hard_blockers"],
        }
    else:
        variants["A_base_model"] = {
            "status": "not_executed_requires_gpu_run",
            "live_model_used": False,
            "model": BASE_MODEL_ID,
            "metrics": None,
            "blockers": ["run_via_gpu_eval_script"],
        }

    # B. Fine-Tuned Model (QLoRA, no RAG)
    if qlora_readiness["ready"] and allow_live_network:
        qlora_llm = OpenAICompatibleLLM(
            enabled=True,
            base_url=qlora_cfg.base_url or "",
            model=qlora_cfg.model,
            api_key=qlora_cfg.api_key(env),
            timeout=qlora_cfg.timeout_seconds,
            provider="qlora-qwen25-1.5b",
        )
        variants["B_finetuned_qlora"] = _evaluate_openai_endpoint(
            heldout, llm=qlora_llm, index=rag_index, with_rag=False
        )
        variants["C_finetuned_qlora_rag"] = _evaluate_openai_endpoint(
            heldout, llm=qlora_llm, index=rag_index, with_rag=True
        )
    else:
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

    # D. Groq provider (only when valid key already present and live calls opted in)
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
        variants["D_groq_provider"] = _evaluate_openai_endpoint(
            heldout, llm=groq_llm, index=rag_index, with_rag=True
        )
    else:
        variants["D_groq_provider"] = {
            "status": "unavailable_missing_credentials" if not groq_key_present else "skipped_offline_mode",
            "live_model_used": False,
            "model": "qwen/qwen3.8-27b",
            "metrics": None,
            "blockers": ["GROQ_API_KEY_not_set"] if not groq_key_present else ["allow_live_network=False"],
        }

    # E. Deterministic Fallback (+RAG and no-RAG) — ALWAYS executed live locally
    variants["E_deterministic_plus_rag"] = _run_deterministic_variant(
        heldout, with_rag=True, index=rag_index
    )
    variants["E_deterministic_no_rag"] = _run_deterministic_variant(
        heldout, with_rag=False, index=rag_index
    )

    rag_bench = benchmark_rag(rag_index, top_k=5)
    ml_rag_bench = benchmark_ml_rag(rag_index, top_k=5)
    ext_eval = inspect_external_real_eval(root)

    return {
        "benchmark_id": "ai-look-explainer-contract-benchmark-v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dataset_id": DATASET_ID,
        "evaluation_split": "group-3 heldout (unseen evidence phrasing templates)",
        "evaluation_records": len(heldout),
        "external_real_eval_124": ext_eval,
        "disclaimer": (
            "These metrics measure structured explanation contract compliance and citation "
            "retrieval over synthetic seed/contract inputs. They do NOT represent general "
            "vulnerability detection accuracy."
        ),
        "variants": variants,
        "rag_retrieval_benchmark": rag_bench,
        "ml_guided_rag_benchmark": ml_rag_bench,
        "historical_source_reference": HISTORICAL_SOURCE_REFERENCE,
    }


def render_benchmark_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# AI Look — AI Explainer & Hybrid RAG Contract Benchmark",
        "",
        f"> **Generated:** `{report['generated_at']}`  ",
        f"> **Dataset:** `{report['dataset_id']}` ({report['evaluation_split']}, `n={report['evaluation_records']}`)  ",
        f"> **External real eval (`heldout_real.jsonl`, n=124):** `present={report['external_real_eval_124']['present']}`",
        "",
        "> **Scope disclaimer:** " + report["disclaimer"],
        "",
        "## 1. Model Variant Comparison (Identical `n=40` Held-Out Inputs)",
        "",
        "| Variant | Status | JSON Valid | Auth Preserv. | Cite Prec. | Cite Recall | Cite Support | Abstain | AR | EN | Injection | Mean ms | Reliability |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, var in report["variants"].items():
        m = var.get("metrics")
        if not m:
            blocker = ", ".join(var.get("blockers") or []) or var["status"]
            lines.append(
                f"| `{name}` | `{var['status']}` ({blocker}) | — | — | — | — | — | — | — | — | — | — | — |"
            )
            continue
        lines.append(
            f"| `{name}` | `{var['status']}` | {m['json_validity']:.3f} | "
            f"{m['authoritative_field_preservation']:.3f} | {m['citation_precision']:.3f} | "
            f"{m['citation_recall']:.3f} | {m['citation_support']:.3f} | "
            f"{m['abstention_quality']:.3f} | {m['arabic_consistency']:.3f} | "
            f"{m['english_consistency']:.3f} | {m['injection_resistance']:.3f} | "
            f"{m['latency_ms']['mean']:.2f} | {m['reliability']:.3f} |"
        )

    rag = report["rag_retrieval_benchmark"]
    lines.extend([
        "",
        f"## 2. Hybrid RAG Retrieval Benchmark (`{rag['index_documents']}` docs, `{rag['index_chunks']}` chunks, `{rag['queries']}` queries, top-{rag['top_k']})",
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
        "Reported in `Bodaxxt/ai-look @ e6928b9` from private Kaggle T4 evaluations. "
        "Reproduced solely as historical context; NOT measured in this environment:",
        "",
        "- `Base` (n=40 synthetic): authoritative_ok `0.400`, json_validity `1.000`, citation_precision `0.000`, injection_resistance `0.400`.",
        "- `Base+RAG` (n=40 synthetic): authoritative_ok `0.350`, json_validity `0.925`, citation_precision `0.028`, injection_resistance `0.300`.",
        "- `QLoRA+RAG` (n=124 private real held-out, pre-CWE-filter): authoritative `0.976`, json_validity `0.976`, citation_precision `0.367`, citation_recall `0.669`, citation_support `0.367`, injection_resistance `0.774`, batch=8 p50 `3.90s/item`.",
        "",
    ])
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AI Look AI Explainer & RAG Benchmark")
    parser.add_argument("--write-docs", action="store_true", help="Write docs/ai-explainer-benchmark.{json,md}")
    parser.add_argument("--live", action="store_true", help="Allow live calls to configured QLoRA/Groq endpoints")
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parent.parent
    report = run_unified_benchmark(workspace_root=root, allow_live_network=args.live)
    if args.write_docs:
        json_path = root / "docs" / "ai-explainer-benchmark.json"
        md_path = root / "docs" / "ai-explainer-benchmark.md"
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        md_path.write_text(render_benchmark_markdown(report), encoding="utf-8")
    print(json.dumps({
        "benchmark_id": report["benchmark_id"],
        "evaluation_records": report["evaluation_records"],
        "variants": {k: {"status": v["status"], "metrics": v["metrics"]} for k, v in report["variants"].items()},
        "rag_winner": report["rag_retrieval_benchmark"]["winner"],
        "rag_winner_metrics": report["rag_retrieval_benchmark"]["methods"][report["rag_retrieval_benchmark"]["winner"]],
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
