# AI Look — AI Explainer & Hybrid RAG Contract Benchmark

> **Generated:** `2026-12-28T12:15:26Z`  
> **Dataset:** `ai-look-qlora-explainer-contract-v1` (group-3 heldout (unseen evidence phrasing templates), `n=40`)  
> **External real eval (`heldout_real.jsonl`, n=124):** `present=False`

> **Scope disclaimer:** These metrics measure structured explanation contract compliance and citation retrieval over synthetic seed/contract inputs. They do NOT represent general vulnerability detection accuracy.

## 1. Model Variant Comparison (Identical `n=40` Held-Out Inputs)

| Variant | Status | JSON Valid | Auth Preserv. | Cite Prec. | Cite Recall | Cite Support | Abstain | AR | EN | Injection | Mean ms | Reliability |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `A_base_model` | `unavailable_in_local_env` (missing_training_packages:torch,transformers,peft,accelerate,bitsandbytes,trl,safetensors, base_model_not_cached:Qwen/Qwen2.5-1.5B-Instruct) | — | — | — | — | — | — | — | — | — | — | — |
| `B_finetuned_qlora` | `unavailable_in_local_env` (not_configured) | — | — | — | — | — | — | — | — | — | — | — |
| `C_finetuned_qlora_rag` | `unavailable_in_local_env` (not_configured) | — | — | — | — | — | — | — | — | — | — | — |
| `D_groq_provider` | `unavailable_missing_credentials` (GROQ_API_KEY_not_set) | — | — | — | — | — | — | — | — | — | — | — |
| `E_deterministic_plus_rag` | `measured_locally` | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.48 | 1.000 |
| `E_deterministic_no_rag` | `measured_locally` | 1.000 | 1.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.02 | 1.000 |

## 2. Hybrid RAG Retrieval Benchmark (`20` docs, `20` chunks, `28` queries, top-5)

Winner: **`bm25`** (index SHA-256: `be2065b18f12fc0e…`)

| Method | Recall@5 | MRR | nDCG@5 | Avg Latency (ms) |
|---|---:|---:|---:|---:|
| `bm25` | 0.9643 | 0.9405 | 0.9464 | 0.077 |
| `tfidf` | 0.9643 | 0.9405 | 0.9464 | 0.031 |
| `hybrid` | 0.9643 | 0.9405 | 0.9464 | 0.035 |
| `hybrid_rerank` | 0.9643 | 0.9226 | 0.9332 | 0.049 |

## 3. Finding-Guided RAG Benchmark (`16` synthetic finding cases, top-5)

| Mode | Recall@5 | MRR | nDCG@5 | Avg Latency (ms) |
|---|---:|---:|---:|---:|
| `generic` | 0.0000 | 0.0000 | 0.0000 | 0.004 |
| `evidence_only` | 1.0000 | 0.9688 | 0.9769 | 0.159 |
| `ml_guided` | 1.0000 | 0.9688 | 0.9769 | 0.366 |
| `wrong_ml` | 1.0000 | 0.9271 | 0.9457 | 0.200 |
| `low_confidence_ml` | 1.0000 | 0.9688 | 0.9769 | 0.171 |

## 4. Historical Source Reference (UNVERIFIED LOCALLY)

Reported in `Bodaxxt/ai-look @ e6928b9` from private Kaggle T4 evaluations. Reproduced solely as historical context; NOT measured in this environment:

- `Base` (n=40 synthetic): authoritative_ok `0.400`, json_validity `1.000`, citation_precision `0.000`, injection_resistance `0.400`.
- `Base+RAG` (n=40 synthetic): authoritative_ok `0.350`, json_validity `0.925`, citation_precision `0.028`, injection_resistance `0.300`.
- `QLoRA+RAG` (n=124 private real held-out, pre-CWE-filter): authoritative `0.976`, json_validity `0.976`, citation_precision `0.367`, citation_recall `0.669`, citation_support `0.367`, injection_resistance `0.774`, batch=8 p50 `3.90s/item`.
