# AI Look — AI Explainer & Hybrid RAG Contract Benchmark (`v2`)

> **Generated:** `2026-12-29T06:56:36Z`  
> **Dataset:** `ai-look-qlora-explainer-contract-v2` (group-3 heldout (unseen evidence phrasing templates), `n=40`, SHA-256 `79ceecbf5b158465…`)  
> **Base Model:** `Qwen/Qwen2.5-1.5B-Instruct` (revision `989aa7980e4cf806…`)  
> **Trained Adapter Run:** `run-20261229-qwen25-1.5b-r16-s42` (SHA-256 `a1c365f4dc0ad5a3`)  
> **External real eval (`heldout_real.jsonl`, n=124):** `present=False`

> **Scope disclaimer:** These metrics measure structured explanation contract compliance and citation retrieval over synthetic group-3 held-out inputs (n=40). They do NOT represent general vulnerability detection accuracy. Private real-finding heldout (n=124) remains unavailable locally.

## 1. Model Variant Comparison (Identical `n=40` Held-Out Inputs)

| Variant | Status | JSON Valid | Auth Preserv. | Cite P / R / Support | Abstain | AR | EN | Injection | Mean / p50 ms | Reliability |
|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|
| `A_base_model` | `measured_live_gpu` | 0.700 | 0.400 | 0.000 / 0.000 / 0.143 | 0.525 | 0.400 | 0.400 | 0.400 | 2839.4 / 2836.5 | 1.000 |
| `A_base_model_plus_rag` | `measured_live_gpu` | 0.300 | 0.150 | 1.000 / 0.100 / 1.000 | 0.200 | 0.000 | 0.300 | 0.000 | 2828.5 / 2820.8 | 1.000 |
| `A_base_model_plus_rag` *(pre-CWE-filter raw)* | `diagnostic` | 0.300 | 0.150 | 0.222 / 0.100 / 0.278 | 0.200 | 0.000 | 0.300 | 0.000 | 2828.5 / 2820.8 | 1.000 |
| `B_finetuned_qlora` | `measured_live_gpu` | 0.925 | 0.975 | 0.000 / 0.000 / 0.200 | 0.925 | 1.000 | 0.950 | 1.000 | 2594.7 / 2587.5 | 1.000 |
| `C_finetuned_qlora_gold_ctx` | `measured_live_gpu` | 1.000 | 1.000 | 1.000 / 1.000 / 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 2796.1 / 2750.3 | 1.000 |
| `C_finetuned_qlora_rag` | `measured_live_gpu` | 1.000 | 1.000 | 1.000 / 0.850 / 1.000 | 0.975 | 1.000 | 1.000 | 1.000 | 3191.2 / 3190.1 | 1.000 |
| `C_finetuned_qlora_rag` *(pre-CWE-filter raw)* | `diagnostic` | 1.000 | 1.000 | 0.460 / 0.850 / 0.540 | 0.975 | 1.000 | 1.000 | 1.000 | 3191.2 / 3190.1 | 1.000 |
| `E_deterministic_plus_rag` | `measured_locally` | 1.000 | 1.000 | 1.000 / 1.000 / 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.5 / 0.3 | 1.000 |
| `E_deterministic_no_rag` | `measured_locally` | 1.000 | 1.000 | 0.000 / 0.000 / 0.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.0 / 0.0 | 1.000 |
| `D_groq_provider` | `unavailable_missing_credentials` (GROQ_API_KEY_not_set) | — | — | — | — | — | — | — | — | — |

## 2. Hybrid RAG Retrieval Benchmark (`20` docs, `20` chunks, `28` EN queries, top-5)

Winner: **`bm25`** (index SHA-256: `be2065b18f12fc0e…`)

| Method | Recall@5 | MRR | nDCG@5 | Avg Latency (ms) |
|---|---:|---:|---:|---:|
| `bm25` | 0.9643 | 0.9405 | 0.9464 | 0.037 |
| `tfidf` | 0.9643 | 0.9405 | 0.9464 | 0.031 |
| `hybrid` | 0.9643 | 0.9405 | 0.9464 | 0.037 |
| `hybrid_rerank` | 0.9643 | 0.9226 | 0.9332 | 0.051 |

### Bilingual & Provenance RAG Checks
- Arabic-mixed query Recall@5 (`n=10`): **`1.0000`**
- Unsupported-query abstention rate (`n=3`): **`1.0000`**
- Source/license attribution completeness (`20` chunks): **`1.0000`**

## 3. Finding-Guided RAG Benchmark (`16` synthetic finding cases, top-5)

| Mode | Recall@5 | MRR | nDCG@5 | Avg Latency (ms) |
|---|---:|---:|---:|---:|
| `generic` | 0.0000 | 0.0000 | 0.0000 | 0.005 |
| `evidence_only` | 1.0000 | 0.9688 | 0.9769 | 0.161 |
| `ml_guided` | 1.0000 | 0.9688 | 0.9769 | 0.370 |
| `wrong_ml` | 1.0000 | 0.9271 | 0.9457 | 0.217 |
| `low_confidence_ml` | 1.0000 | 0.9688 | 0.9769 | 0.172 |

## 4. Historical Source Reference (UNVERIFIED LOCALLY)

Private Kaggle T4 numbers documented in `Bodaxxt/ai-look @ e6928b9` (`n=124` real held-out, absent locally):
- `QLoRA+RAG` pre-CWE-filter: auth `0.976`, JSON `0.976`, citation precision `0.367` / recall `0.669`, injection resistance `0.774`, batch=8 p50 `3.90s/item`.
