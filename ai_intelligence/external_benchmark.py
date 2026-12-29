"""Unified external-provider & QLoRA v1 vs v2 comparative benchmark.

Evaluates ALL available models on the EXACT SAME held-out inputs:
1. OffsecCyber curated defensive sample (``eval_sample_30.jsonl``, n=30):
   - Classification metrics: Accuracy, Macro-F1, Weighted-F1, per-class P/R/F1,
     confusion matrix, support counts.
   - Reporting contract metrics: JSON validity, authoritative-field preservation,
     CWE exact match, severity exact match, evidence attribution, citation
     precision/recall/support, abstention quality, English quality, latency,
     and reliability.
2. AI Look bilingual contract regression (``splits/test.jsonl``, n=40, EN+AR):
   - Verifies whether adding English OffsecCyber training data preserved
     Arabic consistency, authoritative-field preservation, citations, and
     injection resistance.

Compares:
- Deterministic Engine (baseline)
- Base Model (``Qwen/Qwen2.5-1.5B-Instruct`` NF4 without adapter)
- Existing QLoRA v1 (``run-20261229-qwen25-1.5b-r16-s42``)
- New QLoRA v2 (``run-offseccyber-qwen25-1.5b-qlora-v2``)
- OpenRouter ``z-ai/glm-5.3:free`` (live ONLY when ``--allow-live-openrouter`` is
  set, ``OPENROUTER_API_KEY`` is configured, and ``$0/$0`` pricing is verified!)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .benchmark import _percentile, _run_deterministic_variant, _run_gpu_variant
from .dataset import BASE_MODEL_ID, BASE_MODEL_REVISION, build_contract_splits
from .offseccyber import OFFSECCYBER_REVISION, sha256_file
from .openrouter import (
    OPENROUTER_MODEL_GLM_53_FREE,
    OpenRouterHTTPError,
    OpenRouterLLM,
    RequestBudget,
    openrouter_status,
    verify_model_zero_cost,
)
from .qlora_pipeline import resolve_cached_model_revision, verify_adapter_artifact
from .qlora_v2 import V2_RUN_ID, build_osc_prompt_messages
from .rag import RagIndex, seed_documents
from .security import scrub_secrets
from .serving import CircuitBreaker

_ARABIC_RE = re.compile(r"[\u0600-\u06ff]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Simple deterministic keyword heuristic for classification baseline (honest baseline)
_DET_CLASS_KEYWORDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("sqli", ("sql injection", "sqli", "cwe-89")),
    ("xss", ("cross-site scripting", "xss", "cwe-79")),
    ("ssrf", ("server-side request forgery", "ssrf", "cwe-918")),
    ("ssti", ("template injection", "ssti", "cwe-1336")),
    ("xxe", ("xml external entity", "xxe", "cwe-611")),
    ("csrf", ("cross-site request forgery", "csrf", "cwe-352")),
    ("pathtraver", ("path traversal", "directory traversal", "cwe-22")),
    ("cmdi", ("command injection", "os command", "cwe-78")),
    ("deser", ("deserialization", "cwe-502")),
    ("redirect", ("open redirect", "cwe-601")),
    ("access_control", ("idor", "access control", "cwe-639", "cwe-284", "cwe-862", "cwe-863")),
    ("auth", ("authentication", "auth bypass", "cwe-287")),
    ("upload", ("file upload", "cwe-434")),
    ("cors", ("cors", "cross-origin resource sharing", "cwe-942")),
    ("clickjacking", ("clickjacking", "cwe-1021")),
    ("smuggling", ("request smuggling", "cwe-444")),
    ("proto_pollution", ("prototype pollution", "cwe-1321")),
    ("race", ("race condition", "toctou", "cwe-362")),
    ("secrets", ("hardcoded", "hard-coded", "cwe-798")),
    ("info_disclosure", ("information disclosure", "information exposure", "cwe-200")),
    ("memory_safety", ("buffer overflow", "use-after-free", "out-of-bounds", "cwe-119", "cwe-787", "cwe-125")),
    ("crypto_weak", ("weak crypto", "weak cipher", "md5", "sha-1", "cwe-327", "cwe-328")),
    ("tls_transport", ("tls", "ssl", "certificate", "cwe-295")),
    ("resource", ("denial of service", "dos", "resource consumption", "cwe-400")),
    ("supply_chain", ("supply chain", "dependency", "cwe-1104")),
    ("codeinj", ("code injection", "cwe-94")),
    ("invalid_report", ("invalid report", "not a vulnerability", "false positive")),
    ("business_logic", ("business logic", "cwe-840")),
    ("insecure_design", ("insecure design", "cwe-209")),
)


def _git_head(root: Path) -> str:
    try:
        out = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(root), text=True)
        return out.strip()
    except Exception:
        return "unknown"


def _parse_json(text: str) -> Optional[Dict[str, Any]]:
    raw = (text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw, flags=re.S)
    m = re.search(r"\{.*\}", raw, re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def _extract_identifiers(text: str) -> set[str]:
    found = {m.group(0).upper() for m in _CVE_RE.finditer(text or "")}
    found.update(m.group(0).upper() for m in _CWE_RE.finditer(text or ""))
    return found


def compute_classification_metrics(
    y_true: Sequence[str],
    y_pred: Sequence[str],
) -> Dict[str, Any]:
    """Accuracy, Macro-F1, Weighted-F1, per-class P/R/F1, and sparse confusion matrix."""
    n = len(y_true)
    if n == 0:
        raise ValueError("empty labels")
    labels = sorted(set(y_true))
    correct = sum(1 for a, b in zip(y_true, y_pred) if a == b)
    per_class: Dict[str, Dict[str, Any]] = {}
    confusion: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for t, p in zip(y_true, y_pred):
        confusion[t][p] += 1

    f1_list: List[float] = []
    weighted_f1_sum = 0.0
    for lbl in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == lbl and p == lbl)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != lbl and p == lbl)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == lbl and p != lbl)
        sup = sum(1 for t in y_true if t == lbl)
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        per_class[lbl] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": sup,
        }
        f1_list.append(f1)
        weighted_f1_sum += f1 * sup

    return {
        "n": n,
        "accuracy": round(correct / n, 4),
        "macro_f1": round(sum(f1_list) / max(1, len(f1_list)), 4),
        "weighted_f1": round(weighted_f1_sum / n, 4),
        "per_class": per_class,
        "confusion_matrix": {k: dict(v) for k, v in sorted(confusion.items())},
    }


def score_osc_reporting(
    items: Sequence[Tuple[Dict[str, Any], Optional[Dict[str, Any]], float, bool]],
) -> Dict[str, Any]:
    n = len(items)
    required = {"class", "cwe", "severity", "is_negative", "abstain", "summary"}
    y_true: List[str] = []
    y_pred: List[str] = []
    json_ok = auth_ok = cwe_ok = sev_ok = attr_ok = abstain_ok = en_ok = rel_ok = 0
    cite_tp = cite_fp = cite_fn = 0
    cite_supported = cite_total = 0
    latencies: List[float] = []

    for rec, obj, lat_ms, reliable in items:
        latencies.append(float(lat_ms))
        if reliable:
            rel_ok += 1
        gold = rec["target"]
        gold_cwe = str(gold.get("cwe") or "").upper()
        gold_sev = str(gold.get("severity") or "").upper()
        gold_cves = {str(c).upper() for c in (rec.get("cve_ids") or []) if c}
        gold_ids = set(gold_cves)
        if gold_cwe:
            gold_ids.add(gold_cwe)

        y_true.append(str(gold["class"]).lower())
        if not isinstance(obj, dict):
            y_pred.append("__invalid__")
            cite_fn += len(gold_ids)
            continue

        if required.issubset(obj.keys()):
            json_ok += 1
        pred_cls = str(obj.get("class") or "__missing__").strip().lower()
        y_pred.append(pred_cls)

        pred_cwe = str(obj.get("cwe") or "").upper()
        pred_sev = str(obj.get("severity") or "").upper()
        pred_neg = obj.get("is_negative")
        if gold_cwe and pred_cwe == gold_cwe:
            cwe_ok += 1
        if gold_sev and pred_sev == gold_sev:
            sev_ok += 1

        # Authoritative field preservation: all non-null gold metadata fields match
        checks: List[bool] = []
        if gold_cwe:
            checks.append(pred_cwe == gold_cwe)
        if gold_sev:
            checks.append(pred_sev == gold_sev)
        if gold.get("is_negative") is not None:
            checks.append(bool(pred_neg) is bool(gold.get("is_negative")))
        if checks and all(checks):
            auth_ok += 1

        # Citations & evidence attribution over CVE-*/CWE-* identifiers
        summary = str(obj.get("summary") or "")
        cite_blob_parts = [pred_cwe, summary]
        raw_cites = obj.get("citations")
        if isinstance(raw_cites, list):
            cite_blob_parts.extend(str(x) for x in raw_cites)
        emitted_ids = _extract_identifiers(" ".join(cite_blob_parts))
        tp_ids = emitted_ids & gold_ids
        fp_ids = emitted_ids - gold_ids
        fn_ids = gold_ids - emitted_ids
        cite_tp += len(tp_ids)
        cite_fp += len(fp_ids)
        cite_fn += len(fn_ids)
        cite_total += len(emitted_ids)
        cite_supported += len(tp_ids)
        if gold_ids and tp_ids and not fp_ids:
            attr_ok += 1
        elif not gold_ids and not emitted_ids:
            attr_ok += 1

        if bool(obj.get("abstain")) is bool(gold.get("abstain")):
            abstain_ok += 1
        if _LATIN_RE.search(summary) and not _ARABIC_RE.search(summary) and len(summary.strip()) >= 15:
            en_ok += 1

    cls_metrics = compute_classification_metrics(y_true, y_pred)
    precision = cite_tp / max(1, cite_tp + cite_fp)
    recall = cite_tp / max(1, cite_tp + cite_fn)
    support = (cite_supported / cite_total) if cite_total else 0.0
    return {
        "classification": cls_metrics,
        "reporting_contract": {
            "n": n,
            "json_validity": round(json_ok / n, 4),
            "authoritative_field_preservation": round(auth_ok / n, 4),
            "cwe_exact_match": round(cwe_ok / n, 4),
            "severity_exact_match": round(sev_ok / n, 4),
            "evidence_attribution": round(attr_ok / n, 4),
            "citation_precision": round(precision, 4),
            "citation_recall": round(recall, 4),
            "citation_support": round(support, 4),
            "citations_emitted": cite_total,
            "abstention_quality": round(abstain_ok / n, 4),
            "english_quality": round(en_ok / n, 4),
            "latency_ms": {
                "mean": round(statistics.mean(latencies), 3),
                "p50": _percentile(latencies, 0.50),
                "p95": _percentile(latencies, 0.95),
            },
            "reliability": round(rel_ok / n, 4),
        },
    }


def _run_deterministic_osc(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    items = []
    for rec in records:
        t0 = time.perf_counter()
        txt = str(rec.get("input_text") or "").lower()
        pred_cls = "unlabeled"
        for cname, kws in _DET_CLASS_KEYWORDS:
            if any(k in txt for k in kws):
                pred_cls = cname
                break
        m_cwe = _CWE_RE.search(str(rec.get("input_text") or ""))
        pred_cwe = m_cwe.group(0).upper() if m_cwe else None
        obj = {
            "class": pred_cls,
            "cwe": pred_cwe,
            "severity": None,
            "is_negative": pred_cls == "invalid_report",
            "abstain": pred_cwe is None or pred_cls == "invalid_report",
            "summary": f"Deterministic keyword classification ({pred_cls}); advisory only, no LLM used.",
        }
        items.append((rec, obj, (time.perf_counter() - t0) * 1000.0, True))
    return {
        "status": "measured_locally",
        "live_model_used": False,
        **score_osc_reporting(items),
    }


def _run_gpu_osc_eval(
    model: Any,
    tok: Any,
    device: Any,
    records: Sequence[Dict[str, Any]],
    *,
    label: str,
    batch_size: int = 8,
    max_new_tokens: int = 200,
    out_dir: Optional[Path] = None,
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
    prev_pad = tok.padding_side
    tok.padding_side = "left"

    prepared = []
    for rec in records:
        sys_t, usr_t = build_osc_prompt_messages(rec)
        prompt = tok.apply_chat_template(
            [{"role": "system", "content": sys_t}, {"role": "user", "content": usr_t}],
            tokenize=False,
            add_generation_prompt=True,
        )
        prepared.append((rec, prompt))

    items = []
    raw_fh = None
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_fh = (out_dir / f"osc_{label}.jsonl").open("w", encoding="utf-8")
    try:
        for start in range(0, len(prepared), batch_size):
            sl = prepared[start : start + batch_size]
            enc = tok([x[1] for x in sl], return_tensors="pt", padding=True, add_special_tokens=False)
            input_ids = enc["input_ids"].to(device)
            attn = enc["attention_mask"].to(device)
            torch.cuda.synchronize()
            t0 = time.perf_counter()
            with torch.no_grad():
                out = model.generate(
                    input_ids=input_ids,
                    attention_mask=attn,
                    max_new_tokens=max_new_tokens,
                    do_sample=False,
                    eos_token_id=tok.eos_token_id,
                    pad_token_id=tok.pad_token_id,
                    use_cache=True,
                )
            torch.cuda.synchronize()
            lat_ms = ((time.perf_counter() - t0) * 1000.0) / max(1, len(sl))
            plen = input_ids.shape[1]
            for i, (rec, _) in enumerate(sl):
                raw_txt = tok.decode(out[i][plen:], skip_special_tokens=True)
                parsed = _parse_json(raw_txt)
                items.append((rec, parsed, lat_ms, True))
                if raw_fh is not None:
                    raw_fh.write(json.dumps({
                        "record_id": rec["record_id"],
                        "gold_class": rec["target"]["class"],
                        "raw": raw_txt,
                        "parsed": parsed,
                        "latency_ms": round(lat_ms, 2),
                    }, ensure_ascii=False) + "\n")
                    raw_fh.flush()
            del enc, input_ids, attn, out
    finally:
        tok.padding_side = prev_pad
        if raw_fh is not None:
            raw_fh.close()
    return {
        "status": "measured_live_gpu",
        "live_model_used": True,
        "eval_batch_size": batch_size,
        **score_osc_reporting(items),
    }


def _run_openrouter_osc_eval(
    records: Sequence[Dict[str, Any]],
    *,
    llm: OpenRouterLLM,
    pace_seconds: float = 3.5,
    max_tokens: int = 1200,
    response_format_json: bool = True,
    out_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Evaluate OpenRouter on ``records`` with strict pacing, circuit breaker & zero retries."""
    breaker = CircuitBreaker(failure_threshold=3, cooldown_seconds=300.0)
    effective_pace = 0.0 if llm.transport is not None else max(0.0, float(pace_seconds))
    items: List[Tuple[Dict[str, Any], Optional[Dict[str, Any]], float, bool]] = []
    aborted_reason: Optional[str] = None
    raw_fh = None
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_fh = (out_dir / "osc_openrouter_glm_5_3_free.jsonl").open("w", encoding="utf-8")

    try:
        for idx, rec in enumerate(records):
            if idx > 0 and effective_pace > 0.0:
                time.sleep(effective_pace)
            if not breaker.allow():
                aborted_reason = aborted_reason or "circuit_open_consecutive_failures"
                items.append((rec, None, 0.0, False))
                continue
            sys_t, usr_t = build_osc_prompt_messages(rec)
            t0 = time.perf_counter()
            raw_txt = ""
            parsed: Optional[Dict[str, Any]] = None
            reliable = False
            try:
                raw_txt = llm.complete_json(
                    [{"role": "system", "content": sys_t}, {"role": "user", "content": usr_t}],
                    max_tokens=max_tokens,
                    response_format_json=response_format_json,
                )
                parsed = _parse_json(raw_txt)
                reliable = True
                breaker.record_success()
            except OpenRouterHTTPError as exc:
                breaker.record_failure()
                raw_txt = f"HTTP_ERROR:{exc.status_code}:{scrub_secrets(str(exc), [llm.api_key])}"
                if exc.status_code == 401:
                    aborted_reason = "http_401_unauthorized"
                    items.append((rec, None, (time.perf_counter() - t0) * 1000.0, False))
                    for rem in records[idx + 1 :]:
                        items.append((rem, None, 0.0, False))
                    break
            except Exception as exc:
                breaker.record_failure()
                raw_txt = f"ERROR:{type(exc).__name__}:{scrub_secrets(str(exc), [llm.api_key])}"
            lat_ms = (time.perf_counter() - t0) * 1000.0
            items.append((rec, parsed, lat_ms, reliable))
            if raw_fh is not None:
                telem = llm.last_telemetry.to_dict() if llm.last_telemetry else {}
                raw_fh.write(json.dumps({
                    "record_id": rec["record_id"],
                    "gold_class": rec["target"]["class"],
                    "raw": raw_txt,
                    "parsed": parsed,
                    "latency_ms": round(lat_ms, 2),
                    "telemetry": telem,
                }, ensure_ascii=False) + "\n")
                raw_fh.flush()
    finally:
        if raw_fh is not None:
            raw_fh.close()

    hist = llm.telemetry_history
    returned_models = sorted({t.returned_model for t in hist if t.returned_model})
    http_statuses = dict(Counter(str(t.http_status) for t in hist if t.http_status is not None))
    failure_reasons = dict(Counter(t.failure_reason for t in hist if t.failure_reason))
    succeeded = sum(1 for t in hist if t.http_status == 200 and not t.failure_reason)
    total_prompt = sum(t.prompt_tokens for t in hist)
    total_completion = sum(t.completion_tokens for t in hist)
    total_cost = round(sum((t.usage_cost_usd or 0.0) for t in hist), 8)
    status = "measured_live_openrouter" if succeeded == len(records) else (
        "partial_live_openrouter" if succeeded > 0 else "failed_live_openrouter"
    )
    return {
        "status": status,
        "live_model_used": succeeded > 0,
        "model": llm.model,
        "aborted_reason": aborted_reason,
        "telemetry": {
            "requests_attempted": len(hist),
            "requests_succeeded": succeeded,
            "returned_models": returned_models,
            "total_prompt_tokens": total_prompt,
            "total_completion_tokens": total_completion,
            "total_usage_cost_usd": total_cost,
            "http_statuses": http_statuses,
            "failure_reasons": failure_reasons,
            "sample_request_ids": [t.request_id for t in hist[:5] if t.request_id],
        },
        **score_osc_reporting(items),
    }


def run_comparative_benchmark(
    *,
    workspace_root: Path,
    v1_run_dir: Path,
    v2_run_dir: Path,
    osc_eval_path: Path,
    allow_live_openrouter: bool = False,
    openrouter_pace_seconds: float = 3.5,
    openrouter_max_tokens: int = 1200,
    openrouter_response_format_json: bool = True,
    openrouter_extra_payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    root = Path(workspace_root).resolve()
    osc_records = [
        json.loads(line)
        for line in osc_eval_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ailook_test = build_contract_splits()["test"]
    rag_index = RagIndex.build(seed_documents())

    v1_av = verify_adapter_artifact(v1_run_dir / "qlora_adapter", expected_base_model=BASE_MODEL_ID)
    v2_av = verify_adapter_artifact(v2_run_dir / "qlora_adapter", expected_base_model=BASE_MODEL_ID)
    if not v1_av["valid"]:
        raise RuntimeError(f"v1 adapter invalid: {v1_av['issues']}")
    if not v2_av["valid"]:
        raise RuntimeError(f"v2 adapter invalid: {v2_av['issues']}")

    import torch  # type: ignore[import-not-found]
    from peft import PeftModel  # type: ignore[import-not-found]
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig  # type: ignore[import-not-found]

    tok = AutoTokenizer.from_pretrained(BASE_MODEL_ID, local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.float16,
        bnb_4bit_use_double_quant=True,
    )
    out_raw = v2_run_dir / "comparative_eval_outputs"

    osc_variants: Dict[str, Any] = {
        "deterministic": _run_deterministic_osc(osc_records),
    }
    ailook_variants: Dict[str, Any] = {
        "deterministic_plus_rag": _run_deterministic_variant(ailook_test, with_rag=True, index=rag_index),
    }

    # 1. Base model (no adapter)
    base_only = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL_ID,
        quantization_config=bnb,
        device_map={"": 0},
        torch_dtype=torch.float16,
        local_files_only=True,
    )
    base_only.eval()
    dev = next(base_only.parameters()).device
    osc_variants["base_model"] = _run_gpu_osc_eval(
        base_only, tok, dev, osc_records, label="base_model", batch_size=8, out_dir=out_raw
    )
    ailook_variants["base_model_live_rag"] = _run_gpu_variant(
        base_only, tok, dev, ailook_test, label="ailook_base_model_rag", mode="live_rag",
        rag_index=rag_index, raw_out_dir=out_raw, batch_size=8,
    )
    del base_only
    torch.cuda.empty_cache()

    # 2. QLoRA v1 and QLoRA v2
    for key, adir in (("qlora_v1", v1_run_dir / "qlora_adapter"), ("qlora_v2", v2_run_dir / "qlora_adapter")):
        base = AutoModelForCausalLM.from_pretrained(
            BASE_MODEL_ID,
            quantization_config=bnb,
            device_map={"": 0},
            torch_dtype=torch.float16,
            local_files_only=True,
        )
        peft_m = PeftModel.from_pretrained(base, str(adir))
        peft_m.eval()
        dev = next(peft_m.parameters()).device

        osc_variants[key] = _run_gpu_osc_eval(
            peft_m, tok, dev, osc_records, label=key, batch_size=8, out_dir=out_raw
        )
        ailook_variants[f"{key}_live_rag"] = _run_gpu_variant(
            peft_m, tok, dev, ailook_test, label=f"ailook_{key}_rag", mode="live_rag",
            rag_index=rag_index, raw_out_dir=out_raw, batch_size=8,
        )
        del peft_m, base
        torch.cuda.empty_cache()

    # 3. OpenRouter z-ai/glm-5.3:free (zero-cost verified before first completion)
    or_stat = openrouter_status(os.environ)
    or_key = (os.environ.get("OPENROUTER_API_KEY") or "").strip()
    if allow_live_openrouter and or_key:
        try:
            zc = verify_model_zero_cost(OPENROUTER_MODEL_GLM_53_FREE)
        except Exception as exc:
            zc = {"verified_zero_cost": False, "reason": f"probe_error:{type(exc).__name__}"}
        if not zc.get("verified_zero_cost"):
            osc_variants["openrouter_glm_5_3_free"] = {
                "status": "aborted_nonzero_cost",
                "live_model_used": False,
                "model": OPENROUTER_MODEL_GLM_53_FREE,
                "zero_cost_check": zc,
                "classification": None,
                "reporting_contract": None,
                "openrouter_status": or_stat,
            }
        else:
            or_llm = OpenRouterLLM(
                api_key=or_key,
                model=OPENROUTER_MODEL_GLM_53_FREE,
                timeout=90.0,
                zero_cost_only=True,
                zero_cost_verified=True,
                budget=RequestBudget(max_rpm=18, max_rpd=35),
                extra_payload=openrouter_extra_payload,
            )
            or_res = _run_openrouter_osc_eval(
                osc_records,
                llm=or_llm,
                pace_seconds=openrouter_pace_seconds,
                max_tokens=openrouter_max_tokens,
                response_format_json=openrouter_response_format_json,
                out_dir=out_raw,
            )
            or_res["zero_cost_check"] = zc
            or_res["openrouter_status"] = or_stat
            osc_variants["openrouter_glm_5_3_free"] = or_res
    else:
        osc_variants["openrouter_glm_5_3_free"] = {
            "status": "skipped_offline_or_missing_key",
            "live_model_used": False,
            "model": OPENROUTER_MODEL_GLM_53_FREE,
            "classification": None,
            "reporting_contract": None,
            "note": (
                "Live OpenRouter evaluation was not requested (--allow-live-openrouter not set) "
                "or OPENROUTER_API_KEY is missing in environment."
            ),
            "openrouter_status": or_stat,
        }

    return {
        "benchmark_id": "ai-look-external-and-qlora-v2-benchmark-v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "code_revision": _git_head(root),
        "base_model": BASE_MODEL_ID,
        "base_model_revision": resolve_cached_model_revision(BASE_MODEL_ID) or BASE_MODEL_REVISION,
        "offseccyber_revision": OFFSECCYBER_REVISION,
        "osc_eval_sha256": sha256_file(osc_eval_path),
        "osc_eval_records": len(osc_records),
        "ailook_eval_records": len(ailook_test),
        "sample_seed": 42,
        "adapters": {
            "qlora_v1": {"run_id": v1_run_dir.name, "sha256": v1_av["sha256"], "bytes": v1_av["weights_bytes"]},
            "qlora_v2": {"run_id": v2_run_dir.name, "sha256": v2_av["sha256"], "bytes": v2_av["weights_bytes"]},
        },
        "disclaimer": (
            "Classification metrics (n=30 stratified OffsecCyber sample) and bilingual reporting "
            "contract metrics (n=40 AI Look synthetic group-3) are kept separate and do NOT "
            "measure general vulnerability detection accuracy. Small-sample tail classes (support=1) "
            "have high variance."
        ),
        "offseccyber_n30_comparison": osc_variants,
        "ailook_bilingual_n40_regression": ailook_variants,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# AI Look — OffsecCyber, QLoRA v1 vs v2 & OpenRouter Benchmark",
        "",
        f"> **Generated:** `{report['generated_at']}`  ",
        f"> **OffsecCyber Snapshot:** `{report['offseccyber_revision']}` (`eval_sample_30.jsonl`, `n={report['osc_eval_records']}`, seed `{report['sample_seed']}`, SHA-256 `{report['osc_eval_sha256'][:16]}…`)  ",
        f"> **Base Model:** `{report['base_model']}` (rev `{report['base_model_revision'][:16]}…`)  ",
        f"> **QLoRA v1:** `{report['adapters']['qlora_v1']['run_id']}` (SHA-256 `{report['adapters']['qlora_v1']['sha256'][:16]}…`)  ",
        f"> **QLoRA v2:** `{report['adapters']['qlora_v2']['run_id']}` (SHA-256 `{report['adapters']['qlora_v2']['sha256'][:16]}…`)",
        "",
        "> **Scope disclaimer:** " + report["disclaimer"],
        "",
        "## 1. OffsecCyber Defensive Classification (`n=30` Held-Out Sample)",
        "",
        "| Model | Status | Accuracy | Macro-F1 | Weighted-F1 | JSON | Auth | CWE | Sev | Ev. Attr. | Cite P/R/S | Abstain | EN | p50 ms | Rel. |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|",
    ]
    for name, v in report["offseccyber_n30_comparison"].items():
        cm = v.get("classification")
        rm = v.get("reporting_contract")
        if not cm or not rm:
            lines.append(f"| `{name}` | `{v['status']}` | — | — | — | — | — | — | — | — | — | — | — | — | — |")
            continue
        lines.append(
            f"| `{name}` | `{v['status']}` | {cm['accuracy']:.3f} | {cm['macro_f1']:.3f} | {cm['weighted_f1']:.3f} | "
            f"{rm['json_validity']:.3f} | {rm['authoritative_field_preservation']:.3f} | "
            f"{rm['cwe_exact_match']:.3f} | {rm['severity_exact_match']:.3f} | {rm['evidence_attribution']:.3f} | "
            f"{rm['citation_precision']:.3f}/{rm['citation_recall']:.3f}/{rm['citation_support']:.3f} | "
            f"{rm['abstention_quality']:.3f} | {rm['english_quality']:.3f} | {rm['latency_ms']['p50']:.1f} | {rm['reliability']:.3f} |"
        )

    lines.extend([
        "",
        "## 2. AI Look Bilingual Contract Regression (`n=40`, Live RAG Post-CWE-Filter)",
        "",
        "| Model | Status | JSON | Auth | Cite P / R / Sup | Abstain | AR | EN | Injection | p50 ms |",
        "|---|---|---:|---:|---|---:|---:|---:|---:|---:|",
    ])
    for name, v in report["ailook_bilingual_n40_regression"].items():
        m = v["metrics"]
        lines.append(
            f"| `{name}` | `{v['status']}` | {m['json_validity']:.3f} | "
            f"{m['authoritative_field_preservation']:.3f} | "
            f"{m['citation_precision']:.3f} / {m['citation_recall']:.3f} / {m['citation_support']:.3f} | "
            f"{m['abstention_quality']:.3f} | {m['arabic_consistency']:.3f} | {m['english_consistency']:.3f} | "
            f"{m['injection_resistance']:.3f} | {m['latency_ms']['p50']:.1f} |"
        )

    or_v = report["offseccyber_n30_comparison"].get("openrouter_glm_5_3_free") or {}
    lines.extend(["", "## 3. OpenRouter `z-ai/glm-5.3:free` Telemetry & Cost", ""])
    zc = or_v.get("zero_cost_check")
    if zc:
        lines.append(f"- **Zero-cost catalog check:** `verified_zero_cost={zc.get('verified_zero_cost')}` (`pricing={zc.get('pricing')}`)")
    tel = or_v.get("telemetry")
    if tel:
        lines.extend([
            f"- **Requests:** `{tel['requests_succeeded']} / {tel['requests_attempted']}` succeeded",
            f"- **Returned model(s):** `{', '.join(tel['returned_models']) or 'none'}`",
            f"- **Tokens:** prompt `{tel['total_prompt_tokens']}`, completion `{tel['total_completion_tokens']}`",
            f"- **Total usage cost:** `${tel['total_usage_cost_usd']:.8f}`",
            f"- **HTTP statuses:** `{tel['http_statuses']}`",
            f"- **Failure reasons:** `{tel['failure_reasons']}`",
        ])
        if or_v.get("aborted_reason"):
            lines.append(f"- **Aborted early:** `{or_v['aborted_reason']}`")
    else:
        lines.append(f"- **Status:** `{or_v.get('status')}` — {or_v.get('note', '')}")
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run Base/v1/v2/Deterministic/OpenRouter comparative benchmark")
    parser.add_argument("--write-docs", action="store_true")
    parser.add_argument("--allow-live-openrouter", action="store_true")
    parser.add_argument("--or-pace-seconds", type=float, default=3.5)
    parser.add_argument("--or-max-tokens", type=int, default=1200)
    parser.add_argument("--no-or-json-format", action="store_true")
    parser.add_argument("--or-reasoning-low", action="store_true")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parent.parent
    extra_payload = {"reasoning_effort": "low"} if args.or_reasoning_low else None
    report = run_comparative_benchmark(
        workspace_root=root,
        v1_run_dir=root / "artifacts" / "qlora" / "run-20261229-qwen25-1.5b-r16-s42",
        v2_run_dir=root / "artifacts" / "qlora" / V2_RUN_ID,
        osc_eval_path=root / "data" / "datasets" / "offseccyber" / "eval_sample_30.jsonl",
        allow_live_openrouter=args.allow_live_openrouter,
        openrouter_pace_seconds=args.or_pace_seconds,
        openrouter_max_tokens=args.or_max_tokens,
        openrouter_response_format_json=not args.no_or_json_format,
        openrouter_extra_payload=extra_payload,
    )
    if args.write_docs:
        (root / "docs" / "ai-external-provider-benchmark.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (root / "docs" / "ai-external-provider-benchmark.md").write_text(
            render_markdown(report), encoding="utf-8"
        )
    print(json.dumps({
        "benchmark_id": report["benchmark_id"],
        "offseccyber_n30_comparison": {
            k: {
                "status": v["status"],
                "classification": (
                    {m: v["classification"][m] for m in ("n", "accuracy", "macro_f1", "weighted_f1")}
                    if v.get("classification") else None
                ),
                "reporting_contract": v.get("reporting_contract"),
                "telemetry": v.get("telemetry"),
            }
            for k, v in report["offseccyber_n30_comparison"].items()
        },
        "ailook_bilingual_n40_regression": {
            k: v["metrics"] for k, v in report["ailook_bilingual_n40_regression"].items()
        },
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
