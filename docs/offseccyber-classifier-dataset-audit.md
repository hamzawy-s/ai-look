# OffsecCyber Security Classifier — Dataset Quality & Leakage Audit

- **Source dataset**: `PentesterFlow/OffsecCyber` (`e2aa04114f466659701cf999dfa27a2ebf7054ef`)
- **License**: `Apache-2.0`
- **Schema**: `ailook.advisory_classifier.v1`
- **Language scope**: English-focused (Arabic retained via QLoRA v1 replay/regression only)
- **Seed**: `42`

## Label-Quality Partition Counts

| Split | Verified Source | Backfilled (Weak) | Unlabeled (Excluded) | Notes |
|---|---:|---:|---:|---|
| Train (clean) | 23,297 | 14,952 | 1,955 | Internal near-dups removed: 1,997 |
| Valid (upstream untouched) | 1,372 | 898 | 97 | Model selection uses verified only |
| Test (upstream untouched) | 1,412 | 856 | 90 | Template-held-out: 1,412; Gold eval sample: 150 |

## Train Removal Reasons (Leakage & Governance)

| Reason | Removed Count |
|---|---:|
| `excluded_unlabeled` | 1,955 |
| `leak_cve_overlap` | 30 |
| `leak_prompt_hash` | 4 |
| `leak_template_hash` | 480 |
| `train_internal_near_dup` | 1,997 |

## Residual Cross-Split Overlap Check

| Identity Key | Train ∩ Valid | Train ∩ Test | Valid ∩ Test |
|---|---:|---:|---:|
| `cve` | 0 | 0 | 0 |
| `prompt_hash` | 0 | 0 | 0 |
| `content_hash` | 0 | 0 | 0 |
| `h1_id` | 0 | 0 | 0 |
| `template_hash` | 0 | 0 | 8 |
| `near_sig` | 0 | 0 | 0 |

## Language & Negative Examples

- Arabic records in `train_verified_clean`: **0** (QLoRA v1 remains the bilingual EN/AR report explainer).
- Negative/invalid-report examples: train=42, valid=2, test=4, gold_eval=4.
- Rare classes (<10 examples) in `train_verified_clean`: `{'graphql': 6, 'ldapi': 5, 'misconfig': 7, 'oauth': 8, 'race': 8}`.
- Rare classes (<10 examples) in `test_verified`: `{'business_logic': 1, 'codeinj': 8, 'cors': 2, 'crypto_weak': 7, 'insecure_design': 1, 'invalid_report': 4, 'memory_safety': 6, 'race': 1, 'secrets': 6, 'supply_chain': 1, 'tls_transport': 1}`.

## Split File SHA-256 Checksums

| Split File | SHA-256 |
|---|---|
| `train_verified_clean.jsonl` | `b87d4013fdb3cbe1f42a42011b6f2fecea8a30b4b2f9852e0b91a5b0c6fed1c5` |
| `train_weak_clean.jsonl` | `0ff8330862207dba57b7fbce084d3576f63a11e0c83097441326607d03725b5e` |
| `valid_verified.jsonl` | `4633ed6d7c6763d39dcd2f88a39cf9da332f997b2210ee57a321606ce6155b1d` |
| `valid_weak.jsonl` | `50404a9c72194c093eae725f4d6d74157a6946ed934d31f610892f870cb13a32` |
| `test_verified.jsonl` | `5980db992c2cdec42dc083b13ecb561158856365b3b6286111e96d0b50c8a258` |
| `test_template_heldout.jsonl` | `5980db992c2cdec42dc083b13ecb561158856365b3b6286111e96d0b50c8a258` |
| `test_weak.jsonl` | `56b8e2834d3cf30a145c367759379a394a38b72e67130aa6936b28b59326d985` |
| `test_gold_eval_sample.jsonl` | `fa2faa25685d0d0b87403cb4a4ed47cfc88678f405b50f3df15d303ee8a3f21c` |

> **Scope Note:** All classification metrics measure advisory categorization on curated `PentesterFlow/OffsecCyber` text records — NOT general vulnerability detection accuracy.
