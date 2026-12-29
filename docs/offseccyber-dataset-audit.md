# AI Look — OffsecCyber Dataset Audit & Defensive Curation

**Dataset:** `PentesterFlow/OffsecCyber`  
**Source URL:** https://huggingface.co/datasets/PentesterFlow/OffsecCyber  
**Pinned Snapshot Revision:** `e2aa04114f466659701cf999dfa27a2ebf7054ef` (`lastModified: 2026-11-03T20:19:14Z`)  
**Declared License:** `Apache-2.0` (`LICENSE`, `11,358` bytes, SHA-256 `cfc7749b96f63bd3…`)  
**Local Storage (Gitignored):** `D:\AI Look\data\datasets\offseccyber\`  
**Curation Script:** [`ai_intelligence/offseccyber.py`](../ai_intelligence/offseccyber.py)

---

## 1. Raw File Verification & Viewer Casting Issue

Every downloaded file is pinned to the single commit `e2aa04114f466659701cf999dfa27a2ebf7054ef`:

| File | Bytes | SHA-256 |
|---|---:|---|
| `README.md` | 9,868 | `5f38dd088dd4caf7ce7ffecfa1ee2764ad75f75dc531de9b3f3279af44f2a6af` |
| `LICENSE` | 11,358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `manifest.json` | 7,470 | `2b20795d8cb8401cd14f12e2f3c60d1e4e1c40dfc14727c6bc99105fe0c056b3` |
| `train.jsonl` | 109,410,121 | `d6971b0d5eb9d17a69314ad4c3040441da0dff10104406f26d402cda66f5269c` |
| `valid.jsonl` | 6,120,122 | `ed1f6bdb95e3121c381d7388a577b0d9dce8b11d056c51a933cdce98083fbd66` |
| `test.jsonl` | 6,070,883 | `994d921d52080aa44dede5b8c96b165d47e9d2704420f5aa4281f23cb11bbcb8` |

**Dataset Viewer Error Cause:** Hugging Face's Dataset Viewer fails Arrow schema casting because `6` records in `train.jsonl` include a top-level `tools` array (`0` in `valid`/`test`) and `43 / 3 / 2` records contain `tool_calls` / `role="tool"` turns. Our line-by-line JSONL parser processed **all `60,517` records with `0` malformed lines**.

## 2. Exact Resolution of `60,517` vs `60,496` Discrepancy

- `manifest.json` `fixes.after_all_fixes`: **`60,496`** (count **before** merging `gapfill_synthetic`)
- `manifest.json` `gapfill_merged.records`: **`21`** (`17 train + 2 valid + 2 test`)
- **`60,496 + 21 = 60,517`**, matching actual JSONL line counts (`54,484 + 3,017 + 3,016 = 60,517`) identically.

## 3. Defensive Curation Filter & Rejection Audit

Records are audited **by content and purpose** (never accepted/rejected solely by source name):

| Metric | Count | Notes |
|---|---:|---|
| Raw records parsed | **60,517** | `0` malformed |
| Accepted (curated defensive) | **47,440** | `42,715 train` · `2,367 valid` · `2,358 test` |
| Rejected (excluded from training) | **13,077** | `11,769 train` · `650 valid` · `658 test` |
| Negative / `invalid_report` (kept) | **73** | `67 train` · `2 valid` · `4 test` |
| `class_backfilled: true` (kept) | **18,941** | `17,187 train` · `898 valid` · `856 test` |
| Unlabeled (kept for audit) | **2,242** | `2,055 train` · `97 valid` · `90 test` |
| Arabic script matches | **1** | Incidental match in `train`; `0` in `valid`/`test` (dataset is effectively **English-only**) |

### Rejection Reasons (Audited)

| Reason | Rejected Count |
|---|---:|
| `rejected_offensive_procedure` | 4,826 |
| `rejected_exploit_or_payload` | 2,929 |
| `rejected_reference_dump` | 2,821 |
| `rejected_secret_or_pii` | 2,224 |
| `rejected_too_long_for_reporting` | 214 |
| `rejected_tool_trajectory` | 48 |
| `rejected_think_trace` | 15 |

### Source Distribution (Raw → Accepted / Rejected)

| `training_source` | Raw | Accepted | Rejected |
|---|---:|---:|---:|
| `qwen_cve` | 30,956 | 25,542 | 5,414 |
| `NVD CVE 2.0 annual feed` | 21,228 | 16,691 | 4,537 |
| `web_offensive_elite_v2_sft` | 5,673 | 4,480 | 1,193 |
| `h1` (HackerOne reports) | 2,350 | 715 | 1,635 |
| `portswigger_labs_sft` | 273 | 3 | 270 |
| `gapfill_synthetic` | 21 | 0 | 21 |
| `Official CVE Program record (CVEProject/cvelistV5)` | 16 | 9 | 7 |

## 4. Class Distribution & Imbalance

- **Unique classes (accepted):** `36`
- **Most common:** `xss` (`6,444`), `access_control` (`5,581`), `cmdi` (`5,193`), `info_disclosure` (`5,160`), `auth` (`4,804`), `pathtraver` (`3,865`)
- **Long-tail imbalance:** smallest class has `6` records; `3` classes have `<10` records. Stratified sampling (`eval_sample_30.jsonl`, `seed=42`) covers `29` classes (`24 qwen_cve`, `6 h1`, SHA-256 `0c3f79be469f7898…`).

## 5. Cross-Split Leakage Findings (Measured on Curated Splits)

The dataset README asserts "0 cross-split CVE leakage," but direct measurement over the curated accepted records found minor residual overlap:

| Leakage Check | `train vs valid` | `train vs test` | `valid vs test` |
|---|---:|---:|---:|
| Cross-split CVE ID overlap | **5** | **3** | 0 |
| Cross-split H1 report ID overlap | 0 | 0 | 0 |
| Cross-split exact prompt-hash overlap | 0 | **1** | 0 |
| Cross-split exact content-hash overlap | 0 | 0 | 0 |
| Normalized-template overlap | 154 | 153 | 9 |

**Mitigation in QLoRA v2 (`ai_intelligence/qlora_v2.py`):** During mixed pilot construction (`440` train / `120` valid), **`34`** OffsecCyber `train` rows whose `cve_ids` or `prompt_hash` appeared in `valid` or `test` were automatically excluded before sampling. See [`docs/ai-external-provider-benchmark.md`](ai-external-provider-benchmark.md) for the resulting measured evaluation.

## 6. Language & Provenance Notice

- **Arabic Coverage:** OffsecCyber adds **no usable Arabic training coverage** (`1` incidental row in `train`, `0` in `valid`/`test`). QLoRA v2 explicitly replays AI Look's `200` bilingual (`100 EN + 100 AR`) training examples to prevent Arabic regression.
- **License & Provenance Review:** Although the repository declares `Apache-2.0`, it aggregates upstream sources (`qwen_cve`, NVD CVE 2.0, HackerOne reports, PortSwigger Academy, `web_offensive_elite_v2_sft`, `CVEProject/cvelistV5`). Underlying source terms and attribution must be reviewed before redistributing any derived model weights.
- **Git Policy:** All raw and curated OffsecCyber files stay strictly outside Git (`data/datasets/`).
