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

- **Dataset (`ai_intelligence/dataset.py`):** Recovers the 300-example deterministic synthetic contract corpus (`groups 0–2`, EN/AR, 10 classes) plus the 40-example unseen-template group-3 held-out evaluation set. Produces a leakage-free 3-way split (`train=200`, `validation=100`, `test=40`) with zero prompt-hash or template-group overlap. See [`docs/qlora-dataset-manifest.json`](qlora-dataset-manifest.json).
- **Private Real Eval (`heldout_real.jsonl`, n=124):** Excluded from both repositories' Git history (`sha256: e6eaa86d…`) and **not** present locally; never fabricated.
- **Approved Base Model:** `Qwen/Qwen2.5-1.5B-Instruct` (`Apache-2.0`). `Qwen2.5-3B` is explicitly rejected (non-commercial Qwen Research License), and `Qwen2.5-7B-Instruct` is never silently substituted.
- **Optional Training Dependencies:** Pinned separately in [`requirements-qlora.txt`](../requirements-qlora.txt) so runtime Python `3.10.11` installs stay lightweight.

```powershell
# Export deterministic splits & manifest + run hardware/dependency preflight
.\.venv\Scripts\python.exe -m ai_intelligence.qlora_pipeline --export-dataset --preflight

# Run QLoRA training (only executes when CUDA, packages, and cached base model are present)
.\.venv\Scripts\python.exe -m ai_intelligence.qlora_pipeline --train --output-dir models/adapters/qlora_contract_v1

# Pure-stdlib integrity check of a PEFT LoRA adapter directory
.\.venv\Scripts\python.exe -m ai_intelligence.qlora_pipeline --verify-adapter path/to/qlora_adapter
```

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

- **vLLM on Linux GPU host (recommended for serving):** `vllm serve Qwen/Qwen2.5-1.5B-Instruct --enable-lora --lora-modules ai-look-qlora-qwen2.5-1.5b=<adapter_dir> --max-num-seqs 8`. vLLM is **not** natively supported on Windows and is not forced here.
- **llama.cpp / Custom FastAPI wrapper:** Supported as long as the OpenAI-compatible `/models` and `/chat/completions` contract is honored.
- **Latency Guidance (historical source experiment, T4 NF4, `n=124`):** single-item p50 `20.07s` / p95 `25.32s`; batch=8 amortized p50 `3.90s` / p95 `4.12s` per item. Re-measure after deploying on target hardware.

See [`docs/ai-explainer-benchmark.md`](ai-explainer-benchmark.md) for current local benchmark measurements and unverified historical references.
