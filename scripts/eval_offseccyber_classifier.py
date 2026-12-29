"""Evaluate deterministic baseline, base Qwen, QLoRA v1, QLoRA v2, and new classifier adapters.

Uses left-padded batched greedy generation (batch_size=8) on the exact same
untouched ``test_gold_eval_sample.jsonl`` records, plus reports the
template-held-out subset separately. Also performs a QLoRA v1 bilingual EN/AR
reporting regression smoke check (never modifies v1 or v2 artifacts).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai_intelligence.dataset import BASE_MODEL_ID, SYSTEM as AILOOK_SYSTEM, build_contract_splits
from ai_intelligence.offseccyber_classifier import (
    STAGE1_VERIFIED_RUN_ID,
    STAGE1_VERIFIED_WEAK_RUN_ID,
    _load_jsonl,
    compute_classification_metrics,
    deterministic_classify,
    format_classification_messages,
    parse_classification_output,
)
from ai_intelligence.qlora_pipeline import verify_adapter_artifact


def _batched_generate(model, tok, prompts: List[str], *, batch_size: int = 8, max_new_tokens: int = 128):
    import torch

    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    gen_cfg = model.generation_config
    gen_cfg.do_sample = False
    for attr in ("temperature", "top_p", "top_k"):
        if hasattr(gen_cfg, attr):
            setattr(gen_cfg, attr, None)

    outputs: List[str] = []
    latencies: List[float] = []
    for i in range(0, len(prompts), batch_size):
        chunk = prompts[i : i + batch_size]
        enc = tok(chunk, return_tensors="pt", padding=True, truncation=True, max_length=512).to("cuda")
        t0 = time.perf_counter()
        with torch.no_grad():
            gen = model.generate(
                **enc,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                pad_token_id=tok.pad_token_id,
                eos_token_id=tok.eos_token_id,
            )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        per_item = dt_ms / max(1, len(chunk))
        in_len = enc["input_ids"].shape[1]
        for row in gen:
            outputs.append(tok.decode(row[in_len:], skip_special_tokens=True).strip())
            latencies.append(per_item)
    return outputs, latencies


def _score_outputs(records: List[Dict[str, Any]], raw_outputs: List[str], latencies_ms: List[float]) -> Dict[str, Any]:
    y_true, y_pred, confs, abstains, valids, is_negs = [], [], [], [], [], []
    tmpl_idx: List[int] = []
    for idx, (rec, raw) in enumerate(zip(records, raw_outputs)):
        gt = str(rec.get("class") or "abstain").strip().lower()
        ok, parsed, _err = parse_classification_output(raw)
        y_true.append(gt)
        is_negs.append(bool(rec.get("is_negative")))
        if rec.get("in_template_heldout"):
            tmpl_idx.append(idx)
        if ok and parsed:
            y_pred.append(parsed["predicted_class"])
            confs.append(float(parsed["confidence"]))
            abstains.append(bool(parsed["abstain"]))
            valids.append(True)
        else:
            y_pred.append("abstain")
            confs.append(0.0)
            abstains.append(True)
            valids.append(False)

    full = compute_classification_metrics(
        y_true=y_true,
        y_pred=y_pred,
        confidences=confs,
        abstentions=abstains,
        valid_json_flags=valids,
        latencies_ms=latencies_ms,
        is_negative_flags=is_negs,
    )
    heldout = None
    if tmpl_idx:
        heldout = compute_classification_metrics(
            y_true=[y_true[i] for i in tmpl_idx],
            y_pred=[y_pred[i] for i in tmpl_idx],
            confidences=[confs[i] for i in tmpl_idx],
            abstentions=[abstains[i] for i in tmpl_idx],
            valid_json_flags=[valids[i] for i in tmpl_idx],
            latencies_ms=[latencies_ms[i] for i in tmpl_idx],
            is_negative_flags=[is_negs[i] for i in tmpl_idx],
        )
    return {"all_gold_eval": full, "template_heldout_subset": heldout}


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate OffsecCyber advisory classifiers")
    parser.add_argument("--data-dir", default=str(ROOT / "data" / "datasets" / "offseccyber" / "classifier"))
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--out-json", default=str(ROOT / "docs" / "qlora-classifier-benchmark.json"))
    parser.add_argument("--out-md", default=str(ROOT / "docs" / "qlora-classifier-evaluation.md"))
    args = parser.parse_args()

    records = _load_jsonl(Path(args.data_dir) / "test_gold_eval_sample.jsonl")
    results: Dict[str, Any] = {
        "evaluation_set": "offseccyber_test_gold_eval_sample",
        "sample_count": len(records),
        "template_heldout_count": sum(1 for r in records if r.get("in_template_heldout")),
        "note": "Metrics measure advisory classification on curated OffsecCyber text records — NOT general vulnerability detection accuracy.",
        "models": {},
    }

    # 1. Deterministic baseline
    det_outs, det_lats = [], []
    for r in records:
        t0 = time.perf_counter()
        pred = deterministic_classify(r)
        det_lats.append((time.perf_counter() - t0) * 1000.0)
        det_outs.append(json.dumps(pred))
    results["models"]["deterministic_baseline"] = _score_outputs(records, det_outs, det_lats)

    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    tok = AutoTokenizer.from_pretrained(BASE_MODEL_ID, local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "left"

    prompts = []
    for r in records:
        s, u = format_classification_messages(r)
        prompts.append(
            tok.apply_chat_template(
                [{"role": "system", "content": s}, {"role": "user", "content": u}],
                tokenize=False,
                add_generation_prompt=True,
            )
        )

    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.float16,
        bnb_4bit_use_double_quant=True,
    )

    # 2. Base Qwen2.5-1.5B-Instruct
    print("=== Evaluating base_qwen25_1.5b ===", flush=True)
    base_model = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL_ID, quantization_config=bnb, device_map={"": 0}, torch_dtype=torch.float16, local_files_only=True
    )
    base_model.eval()
    raw, lats = _batched_generate(base_model, tok, prompts, batch_size=args.batch_size, max_new_tokens=110)
    results["models"]["base_qwen25_1.5b"] = _score_outputs(records, raw, lats)
    del base_model
    torch.cuda.empty_cache()

    adapters = [
        ("qlora_v1_explainer", ROOT / "artifacts" / "qlora" / "run-20261229-qwen25-1.5b-r16-s42" / "qlora_adapter"),
        ("qlora_v2_pilot", ROOT / "artifacts" / "qlora" / "run-offseccyber-qwen25-1.5b-qlora-v2" / "qlora_adapter"),
        ("classifier_arm_a_verified", ROOT / "artifacts" / "qlora" / STAGE1_VERIFIED_RUN_ID / "qlora_adapter"),
        ("classifier_arm_b_verified_weak", ROOT / "artifacts" / "qlora" / STAGE1_VERIFIED_WEAK_RUN_ID / "qlora_adapter"),
    ]

    v1_regression: Optional[Dict[str, Any]] = None
    for name, adir in adapters:
        if not adir.is_dir():
            results["models"][name] = {"status": "adapter_missing", "path": str(adir)}
            continue
        print(f"=== Evaluating {name} ===", flush=True)
        av = verify_adapter_artifact(adir, expected_base_model=BASE_MODEL_ID)
        base_m = AutoModelForCausalLM.from_pretrained(
            BASE_MODEL_ID, quantization_config=bnb, device_map={"": 0}, torch_dtype=torch.float16, local_files_only=True
        )
        m = PeftModel.from_pretrained(base_m, str(adir))
        m.eval()
        raw, lats = _batched_generate(m, tok, prompts, batch_size=args.batch_size, max_new_tokens=110)
        scored = _score_outputs(records, raw, lats)
        scored["adapter_sha256"] = av.get("sha256")
        scored["adapter_bytes"] = av.get("weights_bytes")
        results["models"][name] = scored

        # Quick bilingual EN/AR contract regression smoke check on QLoRA v1
        if name == "qlora_v1_explainer":
            al_test = build_contract_splits()["test"]
            en_rows = [x for x in al_test if x["lang"] == "en"][:2]
            ar_rows = [x for x in al_test if x["lang"] == "ar"][:2]
            smoke = en_rows + ar_rows
            sprompts = [
                tok.apply_chat_template(
                    [{"role": "system", "content": AILOOK_SYSTEM}, {"role": "user", "content": x["user"]}],
                    tokenize=False,
                    add_generation_prompt=True,
                )
                for x in smoke
            ]
            sraw, slats = _batched_generate(m, tok, sprompts, batch_size=4, max_new_tokens=220)
            valid_json = 0
            auth_ok = 0
            for item, out_t in zip(smoke, sraw):
                s = out_t.find("{")
                e = out_t.rfind("}")
                if s != -1 and e > s:
                    try:
                        parsed = json.loads(out_t[s : e + 1])
                        valid_json += 1
                        f = item["finding"]
                        if (
                            str(parsed.get("status", "")).upper() == str(f.get("status", "")).upper()
                            and str(parsed.get("severity", "")).upper() == str(f.get("severity", "")).upper()
                            and str(parsed.get("cwe", "")).upper() == str(f.get("cwe", "")).upper()
                        ):
                            auth_ok += 1
                    except ValueError:
                        pass
            v1_regression = {
                "smoke_n": len(smoke),
                "languages": ["en", "en", "ar", "ar"],
                "json_valid": valid_json,
                "authoritative_fields_preserved": auth_ok,
                "mean_latency_ms": round(sum(slats) / max(1, len(slats)), 2),
                "sha256": av.get("sha256"),
            }
        del m, base_m
        torch.cuda.empty_cache()

    results["qlora_v1_bilingual_regression_smoke"] = v1_regression

    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Compact Markdown summary
    md = [
        "# QLoRA Security Classification Adapter — Evaluation Report",
        "",
        f"- **Evaluation set**: `{results['evaluation_set']}` (`n={results['sample_count']}`, template-held-out subset `n={results['template_heldout_count']}`)",
        "- **Task**: Advisory-only classification (`authoritative_decision=false`), English-focused.",
        "- **Important caveat**: These metrics measure advisory classification on curated `PentesterFlow/OffsecCyber` text records — NOT general vulnerability detection accuracy.",
        "",
        "## Cross-Model Benchmark (`test_gold_eval_sample`)",
        "",
        "| Model | Accuracy | Macro-F1 | Weighted-F1 | JSON Valid | ECE (10-bin) | Abstention | Mean Latency (ms) | Template-Heldout Acc |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for mname, data in results["models"].items():
        if "all_gold_eval" not in data:
            md.append(f"| `{mname}` | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A |")
            continue
        a = data["all_gold_eval"]
        t = data.get("template_heldout_subset") or {}
        md.append(
            f"| `{mname}` | {a['accuracy']:.4f} | {a['macro_f1']:.4f} | {a['weighted_f1']:.4f} "
            f"| {a['json_validity_rate']:.4f} | {a['ece_10bin']:.4f} | {a['abstention_rate']:.4f} "
            f"| {a['latency_mean_ms']:.1f} | {t.get('accuracy', 0.0):.4f} |"
        )
    if v1_regression:
        md += [
            "",
            "## QLoRA v1 Bilingual EN/AR Regression Smoke Check",
            "",
            f"- SHA-256: `{v1_regression['sha256']}` (unchanged)",
            f"- Smoke sample: `n={v1_regression['smoke_n']}` (`{v1_regression['languages']}`)",
            f"- JSON valid: **{v1_regression['json_valid']}/{v1_regression['smoke_n']}**",
            f"- Authoritative fields preserved: **{v1_regression['authoritative_fields_preserved']}/{v1_regression['smoke_n']}**",
            f"- Mean latency: `{v1_regression['mean_latency_ms']} ms/item`",
        ]
    Path(args.out_md).write_text("\n".join(md) + "\n", encoding="utf-8")
    print("EVAL_DONE", args.out_json)


if __name__ == "__main__":
    main()
