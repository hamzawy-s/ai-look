# AI Look — AI Model Governance & Training History

**Publication Scope:** Metadata, architecture, training history, evaluation records, verified SHA-256 checksums, and known limitations **only**.  
**Excluded from GitHub:** Model weight binaries (`.safetensors`, `.bin`, `.pt`), checkpoints, raw datasets, curated training/evaluation JSONLs, private evaluation data, credentials, and tokens.

> **Authority Boundary:** Every model documented here is **strictly advisory** (`authoritative_security_decision=false`). No LLM, QLoRA adapter, classifier, RAG retrieval, or classical ML model may independently confirm findings, alter `status`/`severity`/`cwe_id`/`cvss_score`/`fingerprint`, expand authorized scope, or override deterministic Core Engine verification.

---

## 1. Model Inventory

All four locally trained QLoRA adapter artifacts reside under gitignored `D:\AI Look\artifacts\qlora\` and were re-verified on disk (`73,911,112` bytes, `392` `lora_A`/`lora_B` tensors each).

### Base Model (Shared Across All 4 Artifacts)

| Field | Value |
|---|---|
| Base Model | `Qwen/Qwen2.5-1.5B-Instruct` |
| Pinned Revision | `989aa7980e4cf806f80c7fef2b1adb7bc71aa306` |
| License | `Apache-2.0` |
| Fine-Tuning Method | QLoRA 4-bit NF4 double quantization, LoRA `r=16`, `alpha=32`, `dropout=0.05`, 7 target modules (`q_proj`, `k_proj`, `v_proj`, `o_proj`, `gate_proj`, `up_proj`, `down_proj`), `fp16` compute |
| Local Hardware | `NVIDIA GeForce RTX 3060 Laptop GPU` (`6,144 MiB` VRAM), Python `3.10.11`, isolated `D:\AI Look\.venv-qlora` (`torch==2.6.0+cu124`, `transformers==4.53.3`, `peft==0.16.0`, `bitsandbytes==0.48.2`) |

### Artifact Comparison Matrix

| Field | QLoRA v1 (Baseline) | QLoRA v2 (Experimental) | Classifier Arm A (Experimental) | Classifier Arm B (Experimental) |
|---|---|---|---|---|
| **Role** | Bilingual EN/AR report-explainer **baseline** | Mixed-data **experimental** pilot | Stage-1 **experimental** classifier (`verified_only`) | Stage-1 **experimental** classifier (`verified_plus_weak`) |
| **Artifact Identity (`run_id`)** | `run-20261229-qwen25-1.5b-r16-s42` | `run-offseccyber-qwen25-1.5b-qlora-v2` | `run-offseccyber-full-classifier-qwen25-stage1-verified` | `run-offseccyber-full-classifier-qwen25-stage1-verified-weak` *(selected copy at `run-offseccyber-full-classifier-qwen25`)* |
| **Bytes / Tensors** | `73,911,112 B` / `392` | `73,911,112 B` / `392` | `73,911,112 B` / `392` | `73,911,112 B` / `392` |
| **Verified SHA-256** | `a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218` | `3e7281d2d189a242fe997e5971ecc621dc5236f1d0a21248130eef7c208bd395` | `9c833b14c1a39a688b46bb0f9696bb6685df01b9996a6ec38965760ea5acdb3f` | `c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995` |
| **Dataset Lineage** | `ai-look-qlora-explainer-contract-v2` (`200` train / `100` valid / `40` held-out test, EN+AR) | `240` curated `OffsecCyber` + `200` bilingual AI Look replay (`440` train / `120` valid; `34` leaked rows excluded) | `OffsecCyber` clean `train_verified_clean.jsonl` (`n=1,600` stratified subset of `23,297`) | `OffsecCyber` clean `train_verified_clean` (`1,600`) + `train_weak_clean` (`800`) = `n=2,400` |
| **Training Record** | `75` steps, `3` epochs, train loss `2.0944 -> 0.0411`, val loss `0.4724 -> 0.0442` | `110` steps, `2` epochs, `optim=adamw_torch`, `942.18s`, train loss `1.9243 -> 0.5760`, val loss `1.0786 -> 0.9761` | `100` steps, `1` epoch, `667.44s`, mean/final train loss `0.0620 / 0.0083`, `valid_verified` loss `0.0163`, `2.518 samp/s` | `150` steps, `1` epoch, `923.66s`, mean/final train loss `0.0584 / 0.0074`, `valid_verified` loss `0.0138`, `2.632 samp/s`, peak `3,766.8 MiB` alloc / `5,340.0 MiB` reserved |
| **Evaluation Status** | Evaluated on `n=40` synthetic group-3 holdout & `n=4` bilingual smoke check | Evaluated on `n=30` OffsecCyber sample & `n=40` contract regression | Evaluated on `n=150` untouched template-held-out gold sample | Evaluated on `n=150` untouched template-held-out gold sample |
| **Key Limitations** | Synthetic contract set only (`n=40`); missing `heldout_real.jsonl` (`n=124`). Opt-in endpoint required. | Small pilot (`240` OSC rows); regressed OSC JSON (`0.833`) & EvAttr (`0.067`). Not recommended over v1. | Stage-1 pilot only (not full `23,297` dataset); English-only; lower Macro-F1 (`0.5189`) than deterministic baseline (`0.7041`). | Stage-1 pilot only (not full `38,249` dataset); English-only; Macro-F1 (`0.6019`) still trails deterministic baseline (`0.7041`) due to rare tail classes. |
| **Recommendation** | **Keep as bilingual EN/AR explainer baseline (opt-in only)** | **Retain for experiment history only; do not promote** | **Retain as ablation reference** | **Retain as experimental Stage-1 checkpoint; disabled by default** |
| **Classification** | **Baseline (Opt-In)** | **Experimental** | **Experimental** | **Experimental** |

### Other Tracked AI Artifacts / Providers

- **Historical v4 adapter (`f0158ade…`):** Absent from both repositories and this local workspace.
- **Classical ML Triage (`models/ml_triage.json`):** Runtime ([`ai_intelligence/ml_triage.py`](../ai_intelligence/ml_triage.py)) verified with synthetic tests; production artifact excluded from Git pending source/licensing review.
- **OpenRouter (`openrouter-glm-5.3-free`):** Opt-in external benchmark provider (`z-ai/glm-5.3:free`, `$0/$0` verified in public catalog). Live completion probes returned upstream `HTTP 429` (`0/3` succeeded, circuit breaker opened cleanly, `$0.00` spent). See [`openrouter-provider.md`](openrouter-provider.md).
- **Groq (`groq-qwen`):** Wired into `ExplainerChain`; unmeasured locally because `GROQ_API_KEY` is unset.

---

## 2. Training History & Metric Taxonomy

> **Critical Distinction:** The five metric families below measure **different properties** and must never be conflated. None of them represents general real-world vulnerability detection accuracy.

| Metric Family | What It Measures | Available Evidence |
|---|---|---|
| **1. Training Loss** | Optimization fit on training examples | Measured across all 4 runs (listed above) |
| **2. Validation Loss** | Fit on held-out validation split used for checkpoint/arm selection | Measured (`v1`: `0.0442`, `v2`: `0.9761`, `Arm A`: `0.0163`, `Arm B`: `0.0138`) |
| **3. Contract Compliance** | JSON schema validity, authoritative-field copying, CWE-filtered citations, abstention, EN/AR consistency, prompt-injection resistance | `n=40` synthetic group-3 holdout ([`ai-explainer-benchmark.md`](ai-explainer-benchmark.md)) |
| **4. Advisory Classification** | Categorizing curated text records into vulnerability classes with calibration (ECE) | `n=30` sample ([`ai-external-provider-benchmark.md`](ai-external-provider-benchmark.md)) & `n=150` template-held-out gold sample ([`qlora-classifier-evaluation.md`](qlora-classifier-evaluation.md)) |
| **5. Real-World Performance** | Generalization on independent real-world security findings | **UNMEASURED** (`heldout_real.jsonl`, `n=124`, `e6eaa86d…` is absent) |

### 2.1 Dataset Sources, Filtering & Leakage Audits

1. **Synthetic Bilingual Contract Set (`ai-look-qlora-explainer-contract-v2`):**
   - Reconciled `300 + 40 = 340` unique records (`200` train / `100` validation / `40` held-out test, `170 EN / 170 AR`).
   - `0` cross-split ID, prompt-hash, content-hash, template-group, or 3-gram near-duplicate overlap.
   - Full audit: [`qlora-dataset-audit.md`](qlora-dataset-audit.md), [`qlora-dataset-manifest.json`](qlora-dataset-manifest.json).

2. **`PentesterFlow/OffsecCyber` (Pinned Snapshot `e2aa04114f466659701cf999dfa27a2ebf7054ef`):**
   - Raw JSONL lines parsed: **`60,517`** (`60,496` `after_all_fixes` + `21` `gapfill_synthetic`; `0` malformed).
   - Defensive content curation: **`47,440` accepted**, **`13,077` rejected** (`4,826` offensive procedure, `2,929` exploit/payload, `2,821` reference dump, `2,224` secret/PII, `214` too long, `48` tool trajectory, `15` think trace).
   - Effectively English-only (`1` incidental Arabic match in `train`, `0` in `valid`/`test`).
   - Full audit: [`offseccyber-dataset-audit.md`](offseccyber-dataset-audit.md).

3. **Classifier Clean Leakage-Free Partitions (`ailook.advisory_classifier.v1`):**
   - Excluded from `train`: `1,955` unlabeled, `30` CVE overlap, `4` prompt-hash overlap, `480` template-hash overlap, `1,997` internal near-duplicates.
   - Final clean partitions: `23,297` verified train · `14,952` weak train · `1,372` valid verified · `898` valid weak · `1,412` untouched test verified · `856` test weak · `150` template-held-out gold eval sample.
   - Residual `train ∩ valid` and `train ∩ test` overlap: **`0` across all keys** (`cve`, `prompt_hash`, `content_hash`, `h1_id`, `template_hash`, `near_sig`).
   - Full audit: [`offseccyber-classifier-dataset-audit.md`](offseccyber-classifier-dataset-audit.md).

### 2.2 Benchmark Summary & Known Regressions

#### Contract Compliance (`n=40` Synthetic Group-3, Live GPU, Post-CWE Filter)

| Variant | JSON | Auth | Cite P / R / Support | Abstain | AR | EN | Injection | p50 ms |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| `E_deterministic_plus_rag` | 1.000 | 1.000 | 1.000 / 1.000 / 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.3 |
| `A_base_model_plus_rag` | 0.300 | 0.150 | 1.000 / 0.100 / 1.000 | 0.200 | 0.000 | 0.300 | 0.000 | 2820.8 |
| `C_finetuned_qlora_rag` (v1) | **1.000** | **1.000** | **1.000 / 0.850 / 1.000** | **0.975** | **1.000** | **1.000** | **1.000** | 3190.1 |
| `qlora_v2_live_rag` (v2 pilot) | 0.975 | 0.975 | 1.000 / 0.975 / 1.000 | 0.975 | 1.000 | 0.950 | 1.000 | 3026.8 |

*(Note: QLoRA v1 bilingual regression smoke check passed `4/4` JSON validity and `4/4` authoritative-field preservation across EN/AR.)*

#### Advisory Classification (`n=150` Untouched Template-Held-Out Gold Sample)

| Model | Accuracy | Macro-F1 | Weighted-F1 | JSON Valid | ECE (10-bin) | Mean Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `deterministic_baseline` | 0.8267 | **0.7041** | **0.8344** | 1.0000 | 0.2367 | 0.0 |
| `classifier_arm_a_verified` | 0.7867 | 0.5189 | 0.7593 | 1.0000 | 0.0633 | 1718.1 |
| `classifier_arm_b_verified_weak` | **0.8467** | 0.6019 | 0.8212 | 1.0000 | **0.0033** | 1715.2 |

**Known Regressions:**
- **QLoRA v2 (`n=30` OffsecCyber):** Regressed JSON validity (`0.833`) and evidence attribution (`0.067`) relative to v1 (`1.000` / `0.667`).
- **Classifier Arm B (`n=150` gold):** Beats deterministic baseline on Accuracy (`+2.0 pts`) and ECE calibration (`0.0033` vs `0.2367`), but **trails on Macro-F1 (`0.6019` vs `0.7041`)** due to low Stage-1 support for rare tail classes (`<10` records).

### 2.3 Full-Dataset Training Readiness (Read-Only Go/No-Go)

| Gate | Decision | Basis |
|---|---|---|
| Dataset Quality & Leakage Isolation | **GO** | `0` cross-split train overlap; verified/weak/unlabeled cleanly separated |
| Local RTX 3060 6 GB Single-Session Full Run | **NO-GO** | `~148–154 min/epoch` (`23,297` verified) or `~242–253 min/epoch` (`38,249` verified+weak) |
| Dedicated 16–24 GB Linux CUDA GPU (Staged) | **GO_WITH_CONDITIONS** | Must satisfy `Macro-F1 > 0.7041`, `JSON >= 0.99`, `ECE <= 0.05`, `0` authority violations, and keep verified vs weak metrics separate |

See full details in [`qlora-full-dataset-readiness.md`](qlora-full-dataset-readiness.md).

---

## 3. Publication & Legal Restrictions

1. **No binary uploads:** LoRA adapters, merged checkpoints, and base model weights are gitignored and **must never** be pushed to GitHub.
2. **No dataset uploads:** Raw and curated `OffsecCyber` files, synthetic training JSONLs, and any future real-finding evaluation sets remain strictly outside Git.
3. **Underlying source provenance:** Although `PentesterFlow/OffsecCyber` declares `Apache-2.0` at the repository level, it aggregates upstream sources (`qwen_cve`, NVD CVE 2.0 annual feeds, HackerOne reports, PortSwigger Academy labs, `web_offensive_elite_v2_sft`, and `CVEProject/cvelistV5`). Underlying source licenses and attribution requirements **must** be legally reviewed before redistributing any derived weights or model artifacts.
4. **No secret leakage:** Serving URLs (`AI_LOOK_QLORA_BASE_URL`) and provider keys (`GROQ_API_KEY`, `OPENROUTER_API_KEY`) must be stored only in backend environment variables or the encrypted `ModelProviderManager` vault.
