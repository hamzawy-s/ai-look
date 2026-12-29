# AI Look — OpenRouter Zero-Cost Provider Integration

AI Look integrates OpenRouter as an **optional, opt-in external benchmark provider** built directly on top of the existing `ModelProviderManager` (`openrouter` preset), `ai_intelligence/providers.py`, and `OpenAICompatibleLLM` — no duplicate provider registry or secret store is created.

## 1. Configuration & Model Selection

| Setting | Value |
|---|---|
| Provider Profile ID | `openrouter-glm-5.3-free` |
| Base URL | `https://openrouter.ai/api/v1` |
| Chat Completions Endpoint | `https://openrouter.ai/api/v1/chat/completions` |
| Pinned Benchmark Model | `z-ai/glm-5.3:free` (`$0` prompt / `$0` completion verified via public `GET /api/v1/models`) |
| Default Provider? | **No** (deterministic template remains default; OpenRouter is opt-in only) |
| Router Fallback (`openrouter/free`) | Preserved as secondary profile, **not** used for reproducible primary benchmarks |
| Credential Env Var | `OPENROUTER_API_KEY` (placeholder only in [`.env.example`](../.env.example)) |

## 2. Credential Security Rules

> **Security Notice:** Any API key pasted into chat or logs must be treated as **compromised** and rotated at https://openrouter.ai/keys before making live calls. AI Look refuses to reuse, log, print, commit, or expose credentials.

- **Preferred storage:** Encrypted `ModelProviderManager` / `EncryptedSecretStore` vault (`openrouter` preset in AI Orchestration UI).
- **Fallback storage:** Process/user environment variable `OPENROUTER_API_KEY`.
- Never sent to frontend JavaScript, never returned by API endpoints, never embedded in URLs, and scrubbed from all error/telemetry strings via `scrub_secrets()`.

## 3. Zero-Cost & Rate-Limit Safeguards (`ai_intelligence/openrouter.py`)

1. **Mandatory Zero-Cost Verification (`verify_model_zero_cost`):** Calls public `GET /api/v1/models` and verifies exact model ID plus `pricing.prompt == "0"` and `pricing.completion == "0"`. Missing or non-zero-priced models are rejected with `ZeroCostVerificationError`.
2. **Free-Tier Request Budget (`RequestBudget`):** Thread-safe sliding window defaulting to **`20` RPM / `50` RPD**. Quota is reserved **before** sending requests so failed calls count honestly against the budget.
3. **Zero Automatic Retries:** HTTP `401` and `429` raise `OpenRouterHTTPError` immediately (`1` HTTP call, zero retry amplification), trip the existing `CircuitBreaker`, and fall back cleanly to the deterministic EN/AR template.
4. **Telemetry Tracking (`OpenRouterTelemetry`):** Records `provider`, `requested_model`, `returned_model`, `request_id`, `prompt_tokens`, `completion_tokens`, `usage_cost_usd`, `latency_ms`, `http_status`, and redacted `failure_reason` (never prompt bodies or secrets).
5. **Authority Boundary:** `authoritative_security_decision = false`. OpenRouter outputs are strictly advisory, validated against JSON schema, forbidden from emitting `tool_calls`, and never allowed to alter official `status`, `severity`, `cwe_id`, `cvss_score`, or `fingerprint`.

## 4. Verified Live Status & Probe Results (2026-12-29)

- **Catalog check (`GET https://openrouter.ai/api/v1/models`):** `HTTP 200`, `491` models total, `14` `:free` variants. **`z-ai/glm-5.3:free`** confirmed `pricing = {"prompt": "0", "completion": "0"}`, `context_length = 1048576`, `supports_response_format = true`, `supports_structured_outputs = true`.
- **Credential check (`GET https://openrouter.ai/api/v1/auth/key`):** `HTTP 200` with rotated `OPENROUTER_API_KEY` from local Windows environment (`is_free_tier: true`, `usage_daily: 0`). Key value never printed, logged, or stored in repo files.
- **Vault registration check:** `ModelProviderManager.register_from_preset("openrouter", model_id="or-glm53-free", model_identifier="z-ai/glm-5.3:free", ...)` passed in temporary SQLite vault (`has_secret: true`).
- **Live completion probe & benchmark (`external_benchmark.py --allow-live-openrouter`):**
  - 1-request synthetic format probe: `HTTP 429` (`http_429_rate_limited`, `1001.33 ms`, `request_id: 095dc5a1eb68`, zero retries, cost `$0`).
  - Benchmark `eval_sample_30.jsonl`: `3` requests attempted, `0` succeeded, all `3` returned `HTTP 429` (`sample_request_ids: bc98047da4a0, a58027f91085, d4074a6150e3`), circuit breaker tripped and aborted remaining `27` items cleanly, total cost **`$0.00000000`**.
  - **Note:** Upstream shared free-tier capacity for `z-ai/glm-5.3:free` is frequently rate-limited even with `usage_daily: 0`. Re-run [`ai_intelligence/external_benchmark.py`](../ai_intelligence/external_benchmark.py) with `--allow-live-openrouter` when upstream capacity recovers.

## 5. Offline Tests (CI-Safe)

Mocked tests in [`tests/test_openrouter_provider.py`](../tests/test_openrouter_provider.py) verify registration, missing key, bearer auth header construction, zero-cost enforcement, secret redaction, HTTP `401`/`429`/timeout handling, `RequestBudget`, `CircuitBreaker`, and deterministic fallback with **zero external network calls**.
