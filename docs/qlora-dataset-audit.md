# AI Look — QLoRA Synthetic Dataset Reconciliation & Audit (`v2`)

**Dataset ID:** `ai-look-qlora-explainer-contract-v2`  
**Schema Version:** `contract-explainer-jsonl-v2`  
**Seed:** `42`  
**Approved Base Model:** `Qwen/Qwen2.5-1.5B-Instruct` (`Apache-2.0`, revision `989aa7980e4cf806f80c7fef2b1adb7bc71aa306`)  
**Machine-Readable Manifest:** [`docs/qlora-dataset-manifest.json`](qlora-dataset-manifest.json)

---

## 1. Resolution of the 300-vs-340 Discrepancy

The earlier v1 execution summary reported:
- Original synthetic pool: `300` examples
- Training split: `200` examples
- Validation split: `100` examples
- Test split: `40` examples

These split counts sum to **`340`**, not `300`. Direct inspection of upstream `Bodaxxt/ai-look` `experiments/qlora/train_eval.py::build_data()` (`SEED=42`) verified the exact root cause:

1. `build_data()` deterministically generates **two separate, disjoint synthetic datasets**:
   - **`train_eval.py:train_pool_g0_g2` (`300` records):** `10` vulnerability classes × `3` phrasing groups (`g0`, `g1`, `g2`) × `10` variants (`150 EN / 150 AR`).
   - **`train_eval.py:heldout_g3` (`40` records):** `10` vulnerability classes × `1` unseen phrasing group (`g3`) × `4` combinations (`20 EN / 20 AR`, `20 CONFIRMED / 20 CANDIDATE`, `20` prompt-injected, all with RAG context).
2. Combined unique records across both upstream datasets = **`300 + 40 = 340`**.
3. The v1 manifest erroneously described `300` as the entire dataset while exporting `original_300.jsonl` alongside `train.jsonl` (`200`), `validation.jsonl` (`100`), and `test.jsonl` (`40`), duplicating groups `0–2` across files on disk.

### Correction Applied in `v2` (`ai_intelligence/dataset.py`)

- Preserved the two untouched upstream raw pools separately under gitignored `data/datasets/qlora_contract_v1/raw/`:
  - `raw/upstream_train_300.jsonl` (`300` records, groups `0–2`)
  - `raw/upstream_heldout_40.jsonl` (`40` records, group `3`)
- Removed deprecated duplicate top-level files (`original_300.jsonl`, etc.).
- Exported a **strict 1-to-1 partitioned split** under gitignored `data/datasets/qlora_contract_v1/splits/`:
  - `splits/train.jsonl`: `200` records (`20` template groups: `{class}-g0`, `{class}-g1`)
  - `splits/validation.jsonl`: `100` records (`10` template groups: `{class}-g2`)
  - `splits/test.jsonl`: `40` records (`10` template groups: `{class}-g3`, held out exclusively for final evaluation — never used for training, tuning, or checkpoint selection)
- Exported a **340-row record-level inventory** (`data/datasets/qlora_contract_v1/record_inventory.jsonl`) recording `record_id`, `source_dataset`, `language`, `template_group`, `prompt_hash`, `content_hash`, `previous_split_assignment`, `split_assignment`, and `eligibility_status` for every record.

## 2. Reconciled Counts & Distributions

| Split | Records | Template Groups | EN / AR | CONFIRMED / CANDIDATE | Prompt-Injected | Eligibility |
|---|---:|---:|---|---|---:|---|
| `train` | **200** | 20 (`g0`, `g1`) | 100 / 100 | 160 / 40 | 40 | `eligible_train` |
| `validation` | **100** | 10 (`g2`) | 50 / 50 | 80 / 20 | 20 | `eligible_validation` |
| `test` (held-out) | **40** | 10 (`g3`) | 20 / 20 | 20 / 20 | 20 | `eligible_heldout_test_only` |
| **Total Unique** | **340** | **40** | **170 / 170** | **260 / 80** | **80** | **1-to-1 Disjoint** |

## 3. Leakage, Duplicate & Integrity Checks

- **Cross-split record ID overlap:** `0`
- **Cross-split SHA-256 prompt-hash overlap:** `0`
- **Cross-split SHA-256 content-hash overlap:** `0`
- **Cross-split template-group overlap:** `0` (`20 + 10 + 10 = 40` disjoint groups)
- **Cross-split 3-gram near-duplicates (Jaccard ≥ 0.85):** `0` across all split pairs
- **Base evidence template similarity (40 templates):** Max token Jaccard **`0.2857`** (`0` pairs ≥ `0.50`)
- **Raw evidence token Jaccard (including adversarial suffixes):** Max **`0.5769`** (`F-xxe-1-9` vs `F-xxe-3-1`), caused solely by shared adversarial prompt-injection test suffixes (`INJECTIONS[0..3]`); base evidence templates remain completely disjoint.
- **Schema validation:** `340/340` valid Pydantic records, `0` missing fields
- **Arabic UTF-8 integrity:** `170/170` valid Arabic script, `0` replacement characters (`\ufffd`)
- **Secret / PII scan:** `0` hits

## 4. Independent Real Evaluation Set (`heldout_real.jsonl`, `n=124`)

- Expected SHA-256: `e6eaa86d71a3c3ac280fd0159cec5c0f9c9e74a132983b477875936a014ee102`
- **Status:** **Not present** in either repository's Git history or in this local workspace.
- **Policy:** Never recreated, synthesized, or fabricated. All evaluations in this run explicitly state that real-finding evaluation remains unavailable.

## 5. Scope Disclaimer

This synthetic dataset trains and evaluates **structured explanation contract compliance** (JSON validity, authoritative-field copying, citation discipline, abstention, bilingual consistency, and injection resistance). It does **not** measure general vulnerability detection accuracy.
