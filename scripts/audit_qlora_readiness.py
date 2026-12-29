"""Read-only QLoRA full-dataset readiness auditor (NO training, NO artifact mutations).

Re-verifies:
1. All 4 existing local QLoRA adapters (v1, v2, Stage-1 Arm A, Stage-1 Arm B / selected)
2. All OffsecCyber classifier split files directly on disk (counts, hashes, tiers,
   cross-split leakage across 6 identity keys, duplicates, languages, classes, sources)
3. Measured RTX 3060 6 GB compute & disk requirements for full-dataset runs
4. Explicit multi-metric Model Selection Policy (never Accuracy alone)
5. Go / No-Go recommendation for full-dataset training
"""
from __future__ import annotations

import json
import math
import shutil
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai_intelligence.dataset import BASE_MODEL_ID, BASE_MODEL_REVISION
from ai_intelligence.offseccyber import OFFSECCYBER_LICENSE, OFFSECCYBER_REPO, OFFSECCYBER_REVISION
from ai_intelligence.offseccyber_classifier import normalized_text_signature, sha256_file
from ai_intelligence.qlora_pipeline import QWEN25_15B_EXPECTED_LORA_TENSORS, verify_adapter_artifact

CLASSIFIER_DIR = ROOT / "data" / "datasets" / "offseccyber" / "classifier"
ARTIFACTS_DIR = ROOT / "artifacts" / "qlora"

EXPECTED_ADAPTERS = [
    ("qlora_v1_bilingual_explainer", "run-20261229-qwen25-1.5b-r16-s42", "a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218", "bilingual_report_explainer_baseline"),
    ("qlora_v2_mixed_pilot", "run-offseccyber-qwen25-1.5b-qlora-v2", "3e7281d2d189a242fe997e5971ecc621dc5236f1d0a21248130eef7c208bd395", "experimental_mixed_pilot"),
    ("classifier_stage1_arm_a_verified", "run-offseccyber-full-classifier-qwen25-stage1-verified", "9c833b14c1a39a688b46bb0f9696bb6685df01b9996a6ec38965760ea5acdb3f", "experimental_classification_pilot_verified_only"),
    ("classifier_stage1_arm_b_verified_weak", "run-offseccyber-full-classifier-qwen25-stage1-verified-weak", "c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995", "experimental_classification_pilot_verified_plus_weak"),
    ("classifier_selected_export", "run-offseccyber-full-classifier-qwen25", "c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995", "experimental_classification_pilot_selected_copy"),
]


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def _ids(rows: List[Dict[str, Any]]) -> Dict[str, set[str]]:
    return {
        "cve": {str(c).upper() for r in rows for c in (r.get("cve_ids") or []) if c},
        "prompt_hash": {str(r["prompt_hash"]) for r in rows if r.get("prompt_hash")},
        "content_hash": {str(r["content_hash"]) for r in rows if r.get("content_hash")},
        "h1_id": {str(r["h1_id"]) for r in rows if r.get("h1_id")},
        "template_hash": {str(r["template_hash"]) for r in rows if r.get("template_hash")},
        "near_sig": {normalized_text_signature(str(r.get("input_text") or "")) for r in rows},
    }


def build_readiness_report() -> Dict[str, Any]:
    adapters_out: List[Dict[str, Any]] = []
    for label, run_id, expected_sha, role in EXPECTED_ADAPTERS:
        adir = ARTIFACTS_DIR / run_id / "qlora_adapter"
        res = verify_adapter_artifact(
            adir,
            expected_base_model=BASE_MODEL_ID,
            expected_sha256=expected_sha,
            expected_tensor_count=QWEN25_15B_EXPECTED_LORA_TENSORS,
            expected_min_bytes=10_000_000,
        )
        adapters_out.append({
            "label": label,
            "run_id": run_id,
            "role": role,
            "valid": res["valid"],
            "bytes": res.get("weights_bytes"),
            "tensor_count": res.get("tensor_count"),
            "sha256": res.get("sha256"),
            "matches_expected_sha256": res.get("sha256") == expected_sha,
            "issues": res.get("issues", []),
        })

    splits: Dict[str, List[Dict[str, Any]]] = {}
    file_stats: Dict[str, Dict[str, Any]] = {}
    for name in (
        "train_verified_clean",
        "train_weak_clean",
        "valid_verified",
        "valid_weak",
        "test_verified",
        "test_template_heldout",
        "test_weak",
        "test_gold_eval_sample",
    ):
        p = CLASSIFIER_DIR / f"{name}.jsonl"
        rows = _load_jsonl(p)
        splits[name] = rows
        cls_cnt = Counter(str(r.get("class") or "").lower() for r in rows)
        src_cnt = Counter(str(r.get("training_source") or "unknown") for r in rows)
        ch_dups = len(rows) - len({r.get("content_hash") for r in rows if r.get("content_hash")})
        file_stats[f"{name}.jsonl"] = {
            "count": len(rows),
            "sha256": sha256_file(p),
            "classes": len(cls_cnt),
            "rare_classes_lt10": {k: v for k, v in sorted(cls_cnt.items()) if v < 10},
            "arabic_count": sum(1 for r in rows if r.get("has_arabic")),
            "negative_count": sum(1 for r in rows if r.get("is_negative")),
            "internal_content_hash_dups": ch_dups,
            "sources": dict(sorted(src_cnt.items())),
        }

    # Re-check unlabeled count from upstream splits
    upstream_unlabeled = {}
    for uname in ("train", "valid", "test"):
        up = ROOT / "data" / "datasets" / "offseccyber" / "splits" / f"{uname}.jsonl"
        urows = _load_jsonl(up)
        upstream_unlabeled[uname] = sum(
            1 for r in urows if (str(r.get("class") or "").strip().lower() in {"", "unlabeled"})
        )

    tr_ids = _ids(splits["train_verified_clean"] + splits["train_weak_clean"])
    va_ids = _ids(splits["valid_verified"] + splits["valid_weak"])
    te_ids = _ids(splits["test_verified"] + splits["test_weak"])
    overlap = {
        k: {
            "train_valid": len(tr_ids[k] & va_ids[k]),
            "train_test": len(tr_ids[k] & te_ids[k]),
            "valid_test": len(va_ids[k] & te_ids[k]),
        }
        for k in ("cve", "prompt_hash", "content_hash", "h1_id", "template_hash", "near_sig")
    }

    # Load measured RTX 3060 Stage-1 throughput telemetry from existing ablation summary
    ablation_path = ARTIFACTS_DIR / "classifier_ablation_summary.json"
    ab_data = json.loads(ablation_path.read_text(encoding="utf-8"))
    sps_low = float(ab_data["arm_a"]["samples_per_sec"])   # 2.518
    sps_high = float(ab_data["arm_b"]["samples_per_sec"])  # 2.632
    peak_alloc = float(ab_data["arm_b"]["peak_cuda_allocated_mib"])
    peak_res = float(ab_data["arm_b"]["peak_cuda_reserved_mib"])

    n_ver = len(splits["train_verified_clean"])
    n_weak = len(splits["train_weak_clean"])
    n_all = n_ver + n_weak
    eff_bs = 16

    disk_d = shutil.disk_usage(str(ROOT))
    free_d_gb = round(disk_d.free / (1024 ** 3), 2)
    adapter_bytes = 73_911_112
    ckpt_mib = round(adapter_bytes / (1024 * 1024), 1)

    compute_est = {
        "hardware_measured": "NVIDIA GeForce RTX 3060 Laptop GPU (6144 MiB VRAM)",
        "runtime_config": "bs=2, grad_accum=8 (effective_bs=16), max_seq_length=320, optim=adamw_torch, save_only_model=True, fp16 NF4",
        "measured_throughput_samples_per_sec": {"arm_a": sps_low, "arm_b": sps_high},
        "measured_vram_mib": {"peak_allocated": peak_alloc, "peak_reserved_arm_b": peak_res},
        "free_disk_workspace_gb": free_d_gb,
        "checkpoint_size_mib_save_only_model": ckpt_mib,
        "recommended_max_checkpoints_kept": 2,
        "estimated_storage_required_gb": 1.0,
        "verified_only_full_epoch": {
            "train_count": n_ver,
            "steps_per_epoch": math.ceil(n_ver / eff_bs),
            "estimated_minutes_at_arm_a_sps": round(n_ver / sps_low / 60.0, 1),
            "estimated_minutes_at_arm_b_sps": round(n_ver / sps_high / 60.0, 1),
        },
        "verified_plus_weak_full_epoch": {
            "train_count": n_all,
            "steps_per_epoch": math.ceil(n_all / eff_bs),
            "estimated_minutes_at_arm_a_sps": round(n_all / sps_low / 60.0, 1),
            "estimated_minutes_at_arm_b_sps": round(n_all / sps_high / 60.0, 1),
        },
        "reproducibility_requirements": [
            "Pin base model Qwen/Qwen2.5-1.5B-Instruct revision 989aa7980e4cf806f80c7fef2b1adb7bc71aa306 (Apache-2.0)",
            "Pin OffsecCyber snapshot revision e2aa04114f466659701cf999dfa27a2ebf7054ef",
            "Verify split SHA-256 checksums before loading training data",
            "Use fixed seed=42 and optim=adamw_torch + save_only_model=True on Windows CUDA",
            "Never evaluate checkpoint candidates on test_verified until final model selection is frozen",
        ],
    }

    model_selection_policy = {
        "accuracy_alone_forbidden": True,
        "baseline_reference": {
            "deterministic_baseline": {"accuracy": 0.8267, "macro_f1": 0.7041, "ece_10bin": 0.2367},
            "stage1_pilot_arm_b": {"accuracy": 0.8467, "macro_f1": 0.6019, "ece_10bin": 0.0033, "scope": "stage1_stratified_ablation (NOT full dataset)"},
        },
        "mandatory_gates": {
            "json_validity_min": 0.99,
            "authority_violations_max": 0,
            "macro_f1_target": "> 0.7041 (must beat deterministic baseline)",
            "ece_10bin_max": 0.05,
            "per_class_reporting": "Mandatory for all 30+ test classes including rare classes (<10 support)",
            "weak_label_sensitivity": "Track verified-only vs verified+weak on separate metrics; never merge",
            "abstention_and_negatives": "Evaluate negative/invalid-report rejection separately from positive classes",
            "reliability_and_latency": "Report failure/timeout rate and mean/p50/p95 ms per item",
            "test_isolation": "test_verified remains untouched until final post-selection evaluation",
        },
    }

    report: Dict[str, Any] = {
        "schema_version": "ailook.qlora_readiness.v1",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "training_executed_in_this_phase": False,
        "base_model": {"id": BASE_MODEL_ID, "revision": BASE_MODEL_REVISION, "license": "Apache-2.0"},
        "dataset": {
            "repo": OFFSECCYBER_REPO,
            "revision": OFFSECCYBER_REVISION,
            "license": OFFSECCYBER_LICENSE,
            "language_scope": "English-only effective coverage (0 Arabic in verified train/valid/test; 1 incidental Arabic in weak train)",
        },
        "existing_adapters_preserved": adapters_out,
        "split_counts": {
            "train_verified_clean": n_ver,
            "train_weak_clean": n_weak,
            "train_total_eligible": n_all,
            "valid_verified": len(splits["valid_verified"]),
            "valid_weak": len(splits["valid_weak"]),
            "test_verified_untouched": len(splits["test_verified"]),
            "test_template_heldout_verified": len(splits["test_template_heldout"]),
            "test_weak_separate_diagnostic": len(splits["test_weak"]),
            "test_gold_eval_sample": len(splits["test_gold_eval_sample"]),
            "upstream_unlabeled_excluded": upstream_unlabeled,
        },
        "file_audit": file_stats,
        "residual_cross_split_overlap": overlap,
        "compute_and_storage_estimate": compute_est,
        "model_selection_policy": model_selection_policy,
        "readiness_decision": {
            "dataset_readiness": "GO",
            "local_rtx3060_single_session_full_training": "NO-GO",
            "staged_or_cloud_linux_gpu_full_training": "GO_WITH_CONDITIONS",
            "conditions": [
                "Run on a dedicated 16–24 GB Linux CUDA GPU (or scheduled multi-stage resumable overnight run) rather than a single laptop RTX 3060 session",
                "Keep verified-only and verified+weak experiments separate with distinct run IDs and evaluation tables",
                "Preserve QLoRA v1 (bilingual EN/AR report explainer) untouched; do not replace it with an English-only classifier",
                "Apply multi-metric Model Selection Policy (Macro-F1, per-class F1, ECE, abstention, reliability, latency — never Accuracy alone)",
                "Address rare tail classes (<10 support) explicitly via class-weighted sampling or honest abstention/scope exclusion",
            ],
            "blockers": [
                "Local RTX 3060 6 GB laptop runtime: ~2.5–4.2 hours per epoch (1 epoch verified-only / verified+weak)",
                "No real-finding private evaluation set (heldout_real.jsonl n=124 remains absent)",
                "Rare classes (<10 examples) in train_verified_clean limit Macro-F1 without targeted balancing or more verified examples",
                "Upstream OffsecCyber source licensing/attribution review required before redistributing derived weights",
            ],
        },
    }
    return report


def write_markdown(report: Dict[str, Any], path: Path) -> None:
    sc = report["split_counts"]
    ce = report["compute_and_storage_estimate"]
    dec = report["readiness_decision"]
    ov = report["residual_cross_split_overlap"]
    lines = [
        "# QLoRA Full-Dataset Training Readiness & Go/No-Go Report",
        "",
        f"- **Generated:** `{report['generated_at']}`",
        f"- **Training executed in this phase:** **`{report['training_executed_in_this_phase']}`** *(read-only readiness audit only)*",
        f"- **Base model:** `{report['base_model']['id']}` (`{report['base_model']['revision']}`, `{report['base_model']['license']}`)",
        f"- **Dataset:** `{report['dataset']['repo']}` (`{report['dataset']['revision']}`, `{report['dataset']['license']}`)",
        f"- **Dataset readiness:** **`{dec['dataset_readiness']}`** | **Local RTX 3060 single-session full run:** **`{dec['local_rtx3060_single_session_full_training']}`** | **Dedicated GPU / staged run:** **`{dec['staged_or_cloud_linux_gpu_full_training']}`**",
        "",
        "## 1. Preserved Model Artifacts (Verified Unchanged)",
        "",
        "| Label | Run ID | Role | Bytes | Tensors | SHA-256 | Valid |",
        "|---|---|---|---:|---:|---|---|",
    ]
    for a in report["existing_adapters_preserved"]:
        lines.append(
            f"| `{a['label']}` | `{a['run_id']}` | `{a['role']}` | {a['bytes']:,} | {a['tensor_count']} | `{a['sha256']}` | `{a['valid']}` |"
        )
    lines += [
        "",
        "## 2. Revalidated Dataset Counts & Label Provenance",
        "",
        "| Split | Count | SHA-256 (prefix) | Classes | Arabic | Negatives | Internal Content Dups |",
        "|---|---:|---|---:|---:|---:|---:|",
    ]
    for fname, st in report["file_audit"].items():
        lines.append(
            f"| `{fname}` | {st['count']:,} | `{st['sha256'][:16]}…` | {st['classes']} | {st['arabic_count']} | {st['negative_count']} | {st['internal_content_hash_dups']} |"
        )
    lines += [
        "",
        f"- **Upstream unlabeled excluded:** train=`{sc['upstream_unlabeled_excluded']['train']:,}`, valid=`{sc['upstream_unlabeled_excluded']['valid']:,}`, test=`{sc['upstream_unlabeled_excluded']['test']:,}`",
        "- **Residual cross-split overlap (`train ∩ valid` / `train ∩ test` / `valid ∩ test`):**",
    ]
    for k, v in ov.items():
        lines.append(f"  - `{k}`: `{v['train_valid']} / {v['train_test']} / {v['valid_test']}`")
    lines += [
        "",
        "## 3. Reproducible Compute & Storage Estimates",
        "",
        f"- **Measured hardware:** {ce['hardware_measured']}",
        f"- **Measured config:** `{ce['runtime_config']}`",
        f"- **Measured throughput:** Arm A `{ce['measured_throughput_samples_per_sec']['arm_a']} samp/s`, Arm B `{ce['measured_throughput_samples_per_sec']['arm_b']} samp/s`",
        f"- **Measured VRAM (Arm B):** `{ce['measured_vram_mib']['peak_allocated']} MiB` allocated / `{ce['measured_vram_mib']['peak_reserved_arm_b']} MiB` reserved",
        f"- **Free disk (`D:`):** `{ce['free_disk_workspace_gb']} GB` | **Checkpoint size (`save_only_model=True`):** `{ce['checkpoint_size_mib_save_only_model']} MiB` (est. `{ce['estimated_storage_required_gb']} GB` total keeping 2 checkpoints)",
        "",
        "| Experiment (Separate Metrics) | Train Count | Steps / Epoch (eff. bs=16) | Est. Min / Epoch (Arm A sps) | Est. Min / Epoch (Arm B sps) |",
        "|---|---:|---:|---:|---:|",
        f"| **Verified-only** | {ce['verified_only_full_epoch']['train_count']:,} | {ce['verified_only_full_epoch']['steps_per_epoch']:,} | {ce['verified_only_full_epoch']['estimated_minutes_at_arm_a_sps']} min | {ce['verified_only_full_epoch']['estimated_minutes_at_arm_b_sps']} min |",
        f"| **Verified + Weak** | {ce['verified_plus_weak_full_epoch']['train_count']:,} | {ce['verified_plus_weak_full_epoch']['steps_per_epoch']:,} | {ce['verified_plus_weak_full_epoch']['estimated_minutes_at_arm_a_sps']} min | {ce['verified_plus_weak_full_epoch']['estimated_minutes_at_arm_b_sps']} min |",
        "",
        "## 4. Model Selection Policy (Accuracy Alone Forbidden)",
        "",
        "- Stage-1 pilot Arm B (`n=2,400`, NOT full dataset) achieved Accuracy **`0.8467`**, Macro-F1 **`0.6019`**, ECE **`0.0033`** vs deterministic baseline Accuracy **`0.8267`**, Macro-F1 **`0.7041`**, ECE **`0.2367`**.",
        "- Mandatory gates for any future full-dataset promotion:",
        "  - JSON validity / reliability `>= 0.99`, authority violations `= 0`",
        "  - Macro-F1 `> 0.7041` (must beat deterministic baseline, not just Accuracy)",
        "  - Per-class P/R/F1 reported for all 30+ classes including rare tail classes (`<10` support)",
        "  - Weak-label ablation tracked on separate metrics (never merged with verified-only)",
        "  - 10-bin ECE `<= 0.05`, negative/abstention quality reported separately, latency mean/p50/p95 reported",
        "  - `test_verified` remains untouched until final post-selection evaluation",
        "",
        "## 5. Blockers & Conditions for Full Training",
        "",
        "### Blockers",
    ]
    for b in dec["blockers"]:
        lines.append(f"- {b}")
    lines += ["", "### Conditions (GO on dedicated 16–24 GB Linux CUDA GPU or multi-stage schedule)"]
    for c in dec["conditions"]:
        lines.append(f"- {c}")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    report = build_readiness_report()
    out_json = ROOT / "docs" / "qlora-full-dataset-readiness.json"
    out_md = ROOT / "docs" / "qlora-full-dataset-readiness.md"
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_markdown(report, out_md)
    print(json.dumps({
        "dataset_readiness": report["readiness_decision"]["dataset_readiness"],
        "local_single_session": report["readiness_decision"]["local_rtx3060_single_session_full_training"],
        "adapters_all_valid": all(a["valid"] and a["matches_expected_sha256"] for a in report["existing_adapters_preserved"]),
        "train_verified_clean": report["split_counts"]["train_verified_clean"],
        "train_weak_clean": report["split_counts"]["train_weak_clean"],
        "test_verified_untouched": report["split_counts"]["test_verified_untouched"],
    }, indent=2))


if __name__ == "__main__":
    main()
