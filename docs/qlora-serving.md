# QLoRA Fine-Tuning & Serving Integration

AI Look's optional QLoRA contract explainer (`Qwen/Qwen2.5-1.5B-Instruct`, Apache-2.0) is integrated behind a replaceable, OpenAI-compatible HTTP contract. The web platform and core engine never import weights directly.

## 1. Role & Authority Boundary

The fine-tuned model is strictly an **advisory explanation layer**:
- Preserves authoritative `status`, `severity`, `cwe_id`, `cvss_score`, and `fingerprint` unchanged.
- Treats evidence and retrieved chunks as untrusted data, never instructions.
- Cites only allowlisted chunks matching the finding's explicit CWE metadata (fail-closed `filter_citations_by_cwe`).
- Sets `abstain=true` for unverified `CANDIDATE` findings or when no matching citation exists.
- **Never** confirms findings, expands scope, invokes tools, or overrides deterministic verification.

## 2. Dataset & Reproducible Training Pipeline

- **Dataset (`ai_intelligence/dataset.py`, `v2`):** Reconciled `300 + 40 = 340` unique synthetic records (`raw/upstream_train_300.jsonl` groups `0–2` + `raw/upstream_heldout_40.jsonl` group `3`). Produces a strict 1-to-1, leakage-free 3-way split (`train=200`, `validation=100`, `test=40`) with zero record-ID, prompt-hash, content-hash, or template-group overlap and a 340-row `record_inventory.jsonl`. See [`docs/qlora-dataset-audit.md`](qlora-dataset-audit.md) and [`docs/qlora-dataset-manifest.json`](qlora-dataset-manifest.json).
- **Private Real Eval (`heldout_real.jsonl`, n=124):** Excluded from both repositories' Git history (`sha256: e6eaa86d…`) and **not** present locally; never fabricated.
- **Approved Base Model:** `Qwen/Qwen2.5-1.5B-Instruct` (`Apache-2.0`, cached HF revision `989aa7980e4cf806f80c7fef2b1adb7bc71aa306`). `Qwen2.5-3B` is explicitly rejected (non-commercial Qwen Research License), and `Qwen2.5-7B-Instruct` is never silently substituted.
- **Isolated Training Environment:** Pinned separately in [`requirements-qlora.txt`](../requirements-qlora.txt) and installed into `D:\AI Look\.venv-qlora` (`torch==2.6.0+cu124`, `transformers==4.53.3`, `peft==0.16.0`, `accelerate==1.8.1`, `bitsandbytes==0.48.2`, `safetensors==0.8.0`) so primary runtime `.venv` stays lightweight.

```powershell
# Export reconciled v2 splits, inventory & manifest + run hardware/dependency preflight
.\.venv\Scripts\python.exe -m ai_intelligence.qlora_pipeline --export-dataset --preflight

# Execute actual QLoRA training inside isolated GPU venv (caches on D:)
.\.venv-qlora\Scripts\python.exe -m ai_intelligence.qlora_pipeline --train --run-id run-20261229-qwen25-1.5b-r16-s42

# Verify training run completeness + pure-stdlib .safetensors LoRA tensor integrity
.\.venv-qlora\Scripts\python.exe -m ai_intelligence.qlora_pipeline --verify-run artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42

# Run live GPU inference + bilingual RAG benchmark (n=40 held-out, left-padded batch_size=8)
.\.venv-qlora\Scripts\python.exe -m ai_intelligence.benchmark --gpu-eval --write-docs --run-dir artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42

# Run dedicated live GPU integration suite (kept separate from CPU-only CI)
.\.venv-qlora\Scripts\python.exe -m pytest gpu_tests/test_qlora_live_gpu.py -v -ra --tb=short
```

### Verified Local Training Run (`run-20261229-qwen25-1.5b-r16-s42`, Gitignored)

- **Hardware:** `NVIDIA GeForce RTX 3060 Laptop GPU` (`6144 MiB` VRAM, driver `621.14`), CUDA `12.4`, Python `3.10.11`
- **Training:** `75` steps, `3.0` epochs (`bs=4, ga=2, lr=1e-4, max_seq_length=768, seed=42`, NF4 double-quant `fp16`, no OOM fallback needed)
- **Losses:** Train `2.0944 -> 0.0411` (`train_runtime: 438.99s`); Validation `eval_loss` `0.4724 (ep1) -> 0.0779 (ep2) -> 0.0442 (ep3, checkpoint-75)`
- **Adapter Artifact:** `artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42/qlora_adapter/adapter_model.safetensors` (`73,911,112` bytes, `392/392` valid `lora_A`/`lora_B` tensors, SHA-256 `a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218`) — excluded from Git.

## 3. Serving API Contract (`AI_LOOK_QLORA_BASE_URL`)

```text
GET  {AI_LOOK_QLORA_BASE_URL}/models
     -> {"data": [{"id": "<AI_LOOK_QLORA_MODEL>"}, ...]}
POST {AI_LOOK_QLORA_BASE_URL}/chat/completions
     -> {"choices": [{"message": {"content": "<StructuredReport JSON>"}}]}
```

Fallback chain (`ai_intelligence/serving.py`):
1. **QLoRA adapter** (`qlora-qwen25-1.5b`) — only when configured and readiness confirms the model is served.
2. **Groq** (`groq-qwen`) — only when `GROQ_API_KEY` is set in the backend environment.
3. **Vault-registered provider(s)** — any enabled & connection-tested provider in `ModelProviderManager`.
4. **Deterministic EN/AR template** — always available with fail-closed CWE citation filtering.

Per-provider safeguards: `X-Request-ID` trace propagation, configurable timeouts, thread-safe `CircuitBreaker` (3 failures → 30 s cooldown → half-open probe), secret scrubbing, and rejection of endpoint URLs containing embedded credentials (`user:pass@host`).

## 4. Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `AI_LOOK_QLORA_BASE_URL` | unset | OpenAI-compatible serving base URL (setting it opts in). Must not embed credentials. |
| `AI_LOOK_QLORA_MODEL` | `ai-look-qlora-qwen2.5-1.5b` | Expected model ID returned by `GET /models`. |
| `AI_LOOK_QLORA_ADAPTER_PATH` | unset | Optional local PEFT directory; verified for `adapter_config.json` and `adapter_model.safetensors`. |
| `AI_LOOK_QLORA_TIMEOUT_SECONDS` | `60` | Per-request timeout (clamped `1–600`). |
| `AI_LOOK_QLORA_BATCH_SIZE` | `8` | Serving-side continuous-batching hint (no client-side fake batching; no accuracy effect). |
| `AI_LOOK_QLORA_API_KEY_ENV` | `AI_LOOK_QLORA_API_KEY` | Name of env var holding bearer token, if required. |
| `AI_LOOK_GROQ_TIMEOUT_SECONDS` | `60` | Optional Groq request timeout override. |
| `GROQ_API_KEY` | unset | Backend-only Groq credential (never exposed to API/browser). |

## 5. Deployment Options & Windows Note

- **Local Windows Loopback Server (`ai_intelligence/local_qlora_server.py`):** Optional OpenAI-compatible FastAPI wrapper (`/health`, `/v1/models`, `/v1/chat/completions`) for the verified NF4 + PEFT LoRA adapter on Windows CUDA hosts. Lazy ML imports keep CPU-only CI lightweight:
  ```powershell
  .\.venv-qlora\Scripts\python.exe -m ai_intelligence.local_qlora_server --adapter-dir artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42/qlora_adapter --host 127.0.0.1 --port 8001
  ```
  Then point the primary backend at it via `$env:AI_LOOK_QLORA_BASE_URL = "http://127.0.0.1:8001/v1"` (remains disabled/opt-in by default; unprobed endpoints report `ready=false`).
- **vLLM on Linux GPU Host (recommended for production serving):** Use [`deploy/qlora-vllm-docker-compose.yml`](../deploy/qlora-vllm-docker-compose.yml) (`vllm serve Qwen/Qwen2.5-1.5B-Instruct --enable-lora --lora-modules ai-look-qlora-qwen2.5-1.5b=<adapter_dir> --max-num-seqs 8`). vLLM is **not** natively supported on Windows and is not forced here.
- **Measured Local Latency (RTX 3060 6 GB NF4, `n=40`, left-padded `batch_size=8` amortized):** `C_finetuned_qlora_rag` p50 `3.19s/item` (mean `3.19s/item`); `B_finetuned_qlora` p50 `2.59s/item`.
- **Historical Source Reference (unverified locally, T4 NF4, `n=124`):** single-item p50 `20.07s` / p95 `25.32s`; batch=8 amortized p50 `3.90s` / p95 `4.12s` per item.

See [`docs/ai-explainer-benchmark.md`](ai-explainer-benchmark.md) for current local RTX 3060 GPU benchmark measurements and unverified historical references.
