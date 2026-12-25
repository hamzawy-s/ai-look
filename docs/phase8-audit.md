# Phase 8 Audit — Shared Model-Agnostic Provider Manager, Model Router & Fine-Tune Prep

**Status: IMPLEMENTED AND VERIFIED (Branch `phase8/model-provider-router`).**  
All 331 baseline Phase 0–7 tests plus 5 comprehensive Phase 8 tests (**`336 passed in 72.54s`**, `0` failures, `0` skips, `0` warnings).

---

## 1. Purpose & Architecture

Phase 8 builds the shared, model-agnostic AI infrastructure under `adapters/shared/ai/` (usable by Core, Adapter 1, Adapter 2, Adapter 3, and the future Security Assistant) **without modifying protected `core_engine.py`, `adapters/adapter2/scope.py`, or `adapters/adapter2/request.py`**:

- **Models & Presets (`models.py`)**: `ProviderCategory`, `ProviderProtocol` (`OPENAI_CHAT`, `ANTHROPIC_MESSAGES`, `GEMINI_GENERATE_CONTENT`, `OLLAMA_CHAT`), `AIRole` (7 configurable roles), and 10 built-in presets (OpenAI, Anthropic, Google Gemini, DeepSeek, Qwen, OpenRouter, Custom OpenAI-compatible, Ollama, `llama.cpp`, vLLM).
- **Encrypted Secret Store (`secrets.py`)**: Pure-stdlib PBKDF2-HMAC-SHA256 (200,000 iterations) + HMAC-SHA256 counter-mode stream + Encrypt-then-HMAC-SHA256 (`hmac.compare_digest`), SQLite-backed (`ai_secrets`), secret scrubbing in `repr()`, and additive registration into `adapters.adapter2.redaction`.
- **Budget, Rate & Health Accounting (`accounting.py`)**: Atomic reservation/settlement `AIBudgetTracker` (global, per-model, and per-task token/cost/request caps + context-window enforcement), `SlidingWindowRateLimiter`, and `ModelHealthTracker` circuit breaker.
- **Provider Manager (`manager.py`)**: CRUD + SQLite persistence (`ai_model_profiles`, `ai_router_settings`), safe JSON/TOML/YAML `load_ai_config()`, and **mandatory `test_connection()` activation gate** (`ProviderNotTestedError`). Editing endpoint, protocol, model identifier, or API key automatically resets `connection_tested=False` and disables the profile. Uses `httpx.AsyncClient(trust_env=False, follow_redirects=False)` — isolated from target `RequestEngine` and target `BudgetManager`.
- **Per-Role Router & Core Bridge (`router.py`)**: Per-role primary + fallback chain + global default, nonce-framed `UntrustedDataEnvelope` wrapping for untrusted context, cancellation checks, **budget-safe failover** (refuses any fallback that would exceed configured budgets), and drop-in `RoutedAIAnalysisLayer` compatible with `FindingsPipeline.ai_layer` while preserving deterministic `severity`/`confidence`/`status`/`observation_status`.
- **Fine-Tuning Prep (`finetune.py`)**: Redaction-enforced `TrajectoryDatasetRecord` JSONL export/import and `ModelEvaluationBenchmark` comparing prompting vs. RAG vs. LoRA/QLoRA candidate outputs against schema-validity, zero scope-violation, and zero authority-violation gates.

---

## 2. Files Added

- `adapters/shared/__init__.py`
- `adapters/shared/ai/__init__.py`
- `adapters/shared/ai/models.py`
- `adapters/shared/ai/secrets.py`
- `adapters/shared/ai/accounting.py`
- `adapters/shared/ai/manager.py`
- `adapters/shared/ai/router.py`
- `adapters/shared/ai/finetune.py`
- `tests/test_phase8_model_provider_router.py`
- `docs/phase8-audit.md`

**Modified:** `README.md`.

**Protected Files Verified Unchanged vs. `f938c9d`:** `core_engine.py`, `adapters/adapter2/scope.py`, `adapters/adapter2/request.py`.

---

## 3. Security Considerations

- **Encrypted secrets at rest:** Raw API keys never appear in `ai_model_profiles`, logs, `repr()`, or scrubbed error messages; Gemini keys are transmitted in the `x-goog-api-key` header rather than URL query strings.
- **No silent budget overrun on failover:** Every candidate model in the fallback chain must pass `AIBudgetTracker.reserve()` and context-window validation before an HTTP request is issued.
- **Deterministic non-authority:** `AIResponse.authoritative_security_decision` is always `False`; `RoutedAIAnalysisLayer` restores original `severity`, `confidence`, `status`, and `observation_status` in a `finally` block.
- **Untrusted context framing:** `ModelRouter._build_framed_prompt()` wraps target-derived context inside `UntrustedDataEnvelope`.
- **Offline safety:** No live external LLM APIs are contacted by tests; all 4 wire protocols are exercised against local loopback mock HTTP servers.

---

## 4. Known Limitations & Deferred Work

- Uses pure-stdlib PBKDF2 + Encrypt-then-HMAC-SHA256 instead of `AESGCM` because `cryptography` is not in `requirements.txt` (avoids adding external dependencies).
- No UI dashboard for adding/testing models yet; operators configure via Python API or config loader.
- Fine-tuning (`finetune.py`) prepares dataset schemas and evaluation benchmarks only — no model training run is executed.

---

## 5. Git Delivery

- Base `main` (Phase 7 merged): `0dd33d4ac9993a0dcec2c73fc48453b5f6a215d8` (PR #6).
- Branch: `phase8/model-provider-router`.
- Commit: `449d10b`
- Pull Request: https://github.com/hamzawy-s/ai-look/pull/7
