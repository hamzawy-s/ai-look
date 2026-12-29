# QLoRA Full-Dataset Training Readiness & Go/No-Go Report

- **Generated:** `2026-12-29T16:14:14.834439Z`
- **Training executed in this phase:** **`False`** *(read-only readiness audit only)*
- **Base model:** `Qwen/Qwen2.5-1.5B-Instruct` (`989aa7980e4cf806f80c7fef2b1adb7bc71aa306`, `Apache-2.0`)
- **Dataset:** `PentesterFlow/OffsecCyber` (`e2aa04114f466659701cf999dfa27a2ebf7054ef`, `Apache-2.0`)
- **Dataset readiness:** **`GO`** | **Local RTX 3060 single-session full run:** **`NO-GO`** | **Dedicated GPU / staged run:** **`GO_WITH_CONDITIONS`**

## 1. Preserved Model Artifacts (Verified Unchanged)

| Label | Run ID | Role | Bytes | Tensors | SHA-256 | Valid |
|---|---|---|---:|---:|---|---|
| `qlora_v1_bilingual_explainer` | `run-20261229-qwen25-1.5b-r16-s42` | `bilingual_report_explainer_baseline` | 73,911,112 | 392 | `a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218` | `True` |
| `qlora_v2_mixed_pilot` | `run-offseccyber-qwen25-1.5b-qlora-v2` | `experimental_mixed_pilot` | 73,911,112 | 392 | `3e7281d2d189a242fe997e5971ecc621dc5236f1d0a21248130eef7c208bd395` | `True` |
| `classifier_stage1_arm_a_verified` | `run-offseccyber-full-classifier-qwen25-stage1-verified` | `experimental_classification_pilot_verified_only` | 73,911,112 | 392 | `9c833b14c1a39a688b46bb0f9696bb6685df01b9996a6ec38965760ea5acdb3f` | `True` |
| `classifier_stage1_arm_b_verified_weak` | `run-offseccyber-full-classifier-qwen25-stage1-verified-weak` | `experimental_classification_pilot_verified_plus_weak` | 73,911,112 | 392 | `c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995` | `True` |
| `classifier_selected_export` | `run-offseccyber-full-classifier-qwen25` | `experimental_classification_pilot_selected_copy` | 73,911,112 | 392 | `c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995` | `True` |

## 2. Revalidated Dataset Counts & Label Provenance

| Split | Count | SHA-256 (prefix) | Classes | Arabic | Negatives | Internal Content Dups |
|---|---:|---|---:|---:|---:|---:|
| `train_verified_clean.jsonl` | 23,297 | `b87d4013fdb3cbe1…` | 35 | 0 | 42 | 0 |
| `train_weak_clean.jsonl` | 14,952 | `0ff8330862207dba…` | 27 | 1 | 0 | 0 |
| `valid_verified.jsonl` | 1,372 | `4633ed6d7c6763d3…` | 30 | 0 | 2 | 0 |
| `valid_weak.jsonl` | 898 | `50404a9c72194c09…` | 25 | 0 | 0 | 0 |
| `test_verified.jsonl` | 1,412 | `5980db992c2cdec4…` | 29 | 0 | 4 | 0 |
| `test_template_heldout.jsonl` | 1,412 | `5980db992c2cdec4…` | 29 | 0 | 4 | 0 |
| `test_weak.jsonl` | 856 | `56b8e2834d3cf30a…` | 26 | 0 | 0 | 0 |
| `test_gold_eval_sample.jsonl` | 150 | `fa2faa25685d0d0b…` | 29 | 0 | 4 | 0 |

- **Upstream unlabeled excluded:** train=`2,055`, valid=`97`, test=`90`
- **Residual cross-split overlap (`train ∩ valid` / `train ∩ test` / `valid ∩ test`):**
  - `cve`: `0 / 0 / 0`
  - `prompt_hash`: `0 / 0 / 0`
  - `content_hash`: `0 / 0 / 0`
  - `h1_id`: `0 / 0 / 0`
  - `template_hash`: `0 / 0 / 8`
  - `near_sig`: `0 / 0 / 0`

## 3. Reproducible Compute & Storage Estimates

- **Measured hardware:** NVIDIA GeForce RTX 3060 Laptop GPU (6144 MiB VRAM)
- **Measured config:** `bs=2, grad_accum=8 (effective_bs=16), max_seq_length=320, optim=adamw_torch, save_only_model=True, fp16 NF4`
- **Measured throughput:** Arm A `2.518 samp/s`, Arm B `2.632 samp/s`
- **Measured VRAM (Arm B):** `3766.8 MiB` allocated / `5340.0 MiB` reserved
- **Free disk (`D:`):** `53.32 GB` | **Checkpoint size (`save_only_model=True`):** `70.5 MiB` (est. `1.0 GB` total keeping 2 checkpoints)

| Experiment (Separate Metrics) | Train Count | Steps / Epoch (eff. bs=16) | Est. Min / Epoch (Arm A sps) | Est. Min / Epoch (Arm B sps) |
|---|---:|---:|---:|---:|
| **Verified-only** | 23,297 | 1,457 | 154.2 min | 147.5 min |
| **Verified + Weak** | 38,249 | 2,391 | 253.2 min | 242.2 min |

## 4. Model Selection Policy (Accuracy Alone Forbidden)

- Stage-1 pilot Arm B (`n=2,400`, NOT full dataset) achieved Accuracy **`0.8467`**, Macro-F1 **`0.6019`**, ECE **`0.0033`** vs deterministic baseline Accuracy **`0.8267`**, Macro-F1 **`0.7041`**, ECE **`0.2367`**.
- Mandatory gates for any future full-dataset promotion:
  - JSON validity / reliability `>= 0.99`, authority violations `= 0`
  - Macro-F1 `> 0.7041` (must beat deterministic baseline, not just Accuracy)
  - Per-class P/R/F1 reported for all 30+ classes including rare tail classes (`<10` support)
  - Weak-label ablation tracked on separate metrics (never merged with verified-only)
  - 10-bin ECE `<= 0.05`, negative/abstention quality reported separately, latency mean/p50/p95 reported
  - `test_verified` remains untouched until final post-selection evaluation

## 5. Blockers & Conditions for Full Training

### Blockers
- Local RTX 3060 6 GB laptop runtime: ~2.5–4.2 hours per epoch (1 epoch verified-only / verified+weak)
- No real-finding private evaluation set (heldout_real.jsonl n=124 remains absent)
- Rare classes (<10 examples) in train_verified_clean limit Macro-F1 without targeted balancing or more verified examples
- Upstream OffsecCyber source licensing/attribution review required before redistributing derived weights

### Conditions (GO on dedicated 16–24 GB Linux CUDA GPU or multi-stage schedule)
- Run on a dedicated 16–24 GB Linux CUDA GPU (or scheduled multi-stage resumable overnight run) rather than a single laptop RTX 3060 session
- Keep verified-only and verified+weak experiments separate with distinct run IDs and evaluation tables
- Preserve QLoRA v1 (bilingual EN/AR report explainer) untouched; do not replace it with an English-only classifier
- Apply multi-metric Model Selection Policy (Macro-F1, per-class F1, ECE, abstention, reliability, latency — never Accuracy alone)
- Address rare tail classes (<10 support) explicitly via class-weighted sampling or honest abstention/scope exclusion
