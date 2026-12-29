# QLoRA Security Classification Adapter — Evaluation Report

- **Evaluation set**: `offseccyber_test_gold_eval_sample` (`n=150`, all `150` template-held-out relative to clean train)
- **Dataset audit**: [offseccyber-classifier-dataset-audit.md](offseccyber-classifier-dataset-audit.md)
- **Task**: Advisory-only classification (`authoritative_decision=false`), English-focused.
- **Important caveat**: These metrics measure advisory classification on curated `PentesterFlow/OffsecCyber` text records — NOT general vulnerability detection accuracy.

## 1. RTX 3060 6 GB Throughput Calibration & Compute Budget

15-step calibration (`Qwen/Qwen2.5-1.5B-Instruct`, `989aa7980e4cf806f80c7fef2b1adb7bc71aa306`, NF4 double-quant, LoRA `r=16, alpha=32`, 7 modules, `optim=adamw_torch`, `save_only_model=True`, `max_seq_length=320`, `bs=4, ga=4`):

- Measured throughput: **`1.898 samples/sec`** (`8.43s/step`, loss `0.5482 → 0.1237 → 0.0934`)
- VRAM at `bs=4`: `4,734.5 MiB` allocated / `8,800.0 MiB` reserved (WDDM shared-RAM spill) → switched to `bs=2, ga=8` for ablation stability & speed!
- Full 1-epoch projection at calibration rate:
  - `train_verified_clean` (`23,297` rows): **~204.6 minutes (~3.4 hours)**
  - `train_verified_clean + train_weak_clean` (`38,249` rows): **~335.9 minutes (~5.6 hours)**

Because single-session full-dataset training exceeds practical local laptop wall time, we completed a real **Stage-1 Stratified Weak-Label Ablation** (`training_scope="stage1_stratified_ablation"`) — NOT full-dataset training — and shipped resumable staged CLI support in `scripts/train_offseccyber_classifier.py` (`--max-train-samples`, `--resume-from-checkpoint`).

## 2. Stage-1 Weak-Label Ablation (`valid_verified` Selection Only)

| Arm | Run ID | Training Scope | Train `n` | Steps | Mean Train Loss | Final Train Loss | `valid_verified` Loss | Throughput | Peak Alloc / Reserved VRAM | Size / Tensors | SHA-256 |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Arm A** | `run-offseccyber-full-classifier-qwen25-stage1-verified` | `stage1_stratified_ablation` (`verified_only`) | 1,600 | 100 | 0.0620 | 0.0083 | 0.0163 | 2.518 samp/s | 3,672.5 / 8,832.0 MiB | 73,911,112 B / 392 | `9c833b14c1a39a688b46bb0f9696bb6685df01b9996a6ec38965760ea5acdb3f` |
| **Arm B (Selected)** | `run-offseccyber-full-classifier-qwen25-stage1-verified-weak` | `stage1_stratified_ablation` (`verified_plus_weak`) | 2,400 | 150 | 0.0584 | 0.0074 | **0.0138** | 2.632 samp/s | 3,766.8 / **5,340.0 MiB** | 73,911,112 B / 392 | `c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995` |

Arm B was selected strictly by lowest `valid_verified` loss (`0.0138` vs `0.0163`; test split untouched) and exported to `artifacts/qlora/run-offseccyber-full-classifier-qwen25/qlora_adapter/`. Both `QLoRA v1` and `QLoRA v2` remained untouched.

## 3. Cross-Model Benchmark (`test_gold_eval_sample`, `n=150`)

| Model | Accuracy | Macro-F1 | Weighted-F1 | JSON Valid | ECE (10-bin) | Abstention | Mean Latency (ms) | Template-Heldout Acc |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `deterministic_baseline` | 0.8267 | 0.7041 | 0.8344 | 1.0000 | 0.2367 | 0.0667 | 0.0 | 0.8267 |
| `base_qwen25_1.5b` | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1429.4 | 0.0000 |
| `qlora_v1_explainer` | 0.0067 | 0.0115 | 0.0111 | 0.0067 | 0.0033 | 0.9933 | 2168.7 | 0.0067 |
| `qlora_v2_pilot` | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 2252.1 | 0.0000 |
| `classifier_arm_a_verified` | 0.7867 | 0.5189 | 0.7593 | 1.0000 | 0.0633 | 0.0000 | 1718.1 | 0.7867 |
| **`classifier_arm_b_verified_weak`** | **0.8467** | 0.6019 | 0.8212 | **1.0000** | **0.0033** | 0.0000 | 1715.2 | **0.8467** |

Key observations:
- `classifier_arm_b_verified_weak` improved Accuracy (`+6.0 pts`), Macro-F1 (`+8.3 pts`), Weighted-F1 (`+6.2 pts`), and 10-bin ECE calibration (`0.0633 → 0.0033`) over `classifier_arm_a_verified`, and beat the deterministic keyword baseline on Accuracy (`0.8467` vs `0.8267`) and calibration (`0.0033` vs `0.2367`).
- Deterministic baseline still retains higher Macro-F1 (`0.7041` vs `0.6019`) due to rare tail classes with low Stage-1 training support — full-dataset staged training on a higher-VRAM GPU is required before production opt-in.
- `base_qwen25_1.5b`, `qlora_v1_explainer`, and `qlora_v2_pilot` use different prompt/output schemas and are not task-matched classifiers (shown honestly rather than excluded).

## 4. QLoRA v1 Bilingual EN/AR Regression Smoke Check

- SHA-256: `a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218` (unchanged)
- Smoke sample: `n=4` (`['en', 'en', 'ar', 'ar']`) from AI Look synthetic contract test set
- Schema checked: `status+severity+cwe` (7-key QLoRA v1 contract)
- JSON valid: **4/4**
- Authoritative fields preserved: **4/4**
- Mean latency: `5392.99 ms/item`

QLoRA v1 remains the preserved bilingual EN/AR report-explainer baseline.
