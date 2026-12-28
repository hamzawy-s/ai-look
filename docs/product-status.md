# AI Look — Product Status & AI Intelligence Integration Log

**Branch:** `integration/ai-finetuning`  
**Prior Quality-Governance Commit:** `2d2b065d30d502f9e48bd37c48d19420e111b093` (`integration/quality-governance`)  
**Prior UI Integration Commit:** `c71003e755fa633f9d57de62f8790f61e3f41520` (`integration/product-platform-ui`)  
**Primary Baseline:** `ea9aee4` (`hamzawy-s/ai-look` `main`)  
**Source Reference Reviewed:** `e6928b9` (`Bodaxxt/ai-look` `main`, read-only)  
**Last Updated:** 2026-12-28

> **Metric Honesty Notice:** Neither the scripted `ailook-eval-v1` reference harness, the synthetic contract-explainer benchmark ([`docs/ai-explainer-benchmark.md`](ai-explainer-benchmark.md)), nor the source repository's finding-text classification metrics measure general vulnerability detection accuracy. Deterministic verification remains the sole authority for `status`, `severity`, `cwe_id`, `cvss_score`, and `fingerprint`.

---

## 1. Component Status Matrix

| Component | Category | Status | Notes / Evidence |
|---|---|---|---|
| **Core Engine (`core_engine.py`)** | Core | **Implemented · Protected** | Unmodified baseline (`ea9aee4`). |
| **Adapter 1 — SAST / SCA / Sandbox** | Adapter 1 | **Unavailable (Stubs on `main`)** | Unmodified protected stubs; requires separate authorization. |
| **Adapter 2 — Scanners & Verifiers (Phases 0–25)** | Adapter 2 | **Implemented · Protected** | Unmodified primary architecture. Excluded from non-scanning CI. |
| **Adapter 3 — Scheduler, Regression, Monitoring SDK & Event Bus** | Adapter 3 | **Planned (Stubs)** | Unmodified stubs. |
| **Shared AI Provider Manager & Encrypted Vault (`adapters/shared/ai/`)** | AI Layer | **Implemented · Tested** | Unmodified Encrypt-then-MAC store, connection-test gate; bridged by `ai_intelligence/bridge.py`. |
| **Dataset Engineering & QLoRA Pipeline (`ai_intelligence/dataset.py`, `qlora_pipeline.py`)** | AI Layer | **Implemented · Tested (Training Blocked Locally)** | 300-example synthetic pool + group-disjoint 3-way split (`200/100/40`), schema/Arabic/PII checks, [`qlora-dataset-manifest.json`](qlora-dataset-manifest.json), pure-stdlib `.safetensors` verifier, and preflight checker. Live training blocked on missing ML packages & uncached `Qwen/Qwen2.5-1.5B-Instruct`. |
| **QLoRA Adapter Weights (`f0158ade…`, 73.9 MB)** | AI Layer | **Unavailable (Not in Git / Local)** | Historical v4 adapter excluded from both repos; never fabricated. |
| **Hybrid RAG (`ai_intelligence/rag.py`)** | AI Layer | **Implemented · Tested · Ready** | BM25 + TF-IDF + RRF + rerank, 20 MITRE-attributed seed docs, index SHA-256 versioning, bounded query cache, EN+AR tokenizer. |
| **Authoritative Knowledge Engine (`ai_intelligence/knowledge.py`)** | AI Layer | **Implemented · Tested · Ready** | Cache-first NVD/CWE/KEV/EPSS/OSV client with TTL, rate limiting, `trust_env=False`, and freshness stats. Defaults to offline cache-only under `fastest`/`balanced`. |
| **Knowledge Updater (`ai_intelligence/knowledge_update.py`)** | AI Layer | **Implemented · Tested · Optional** | Operator-triggered ONLY (`dry_run=True` default in API); quarantine, validation gate, atomic publish, and rollback. Zero background auto-updates. |
| **Classical ML Triage (`ai_intelligence/ml_triage.py`)** | AI Layer | **Runtime Ready · Artifact Unavailable** | Stdlib JSON runtime verified with synthetic test artifacts (`ready`/`failed`/`unavailable`); production `models/ml_triage.json` excluded from Git pending licensing review. |
| **AI Enrichment (`ai_intelligence/enrichment.py`)** | AI Layer | **Implemented · Tested · Ready** | Live backend `GET /api/v1/findings/{id}/enrichment` with 6-state reporting (`ready`/`available`/`unavailable`/`disabled`/`experimental`/`failed`) and CWE citation filter preview. |
| **Model Serving & Explainer Chain (`ai_intelligence/serving.py`, `providers.py`, `bridge.py`)** | AI Layer | **Implemented · Tested · Optional** | Preserves `AI_LOOK_QLORA_BASE_URL`, health vs readiness, `CircuitBreaker`, `X-Request-ID` tracing, URL-credential rejection & scrubbing, and `ManagerBackedLLM` vault bridge. Disabled by default. |
| **Structured Report Pipeline (`ai_intelligence/report_engine.py`)** | Reporting | **Implemented · Tested · Ready** | EN/AR templates + validated LLM output + fail-closed CWE citation filter + explicit `use_llm`/`llm_profile` override precedence (`2d2b065`) + HTML export escaping. |
| **Multi-Agent Orchestration & Independent Critic** | AI Layer | **Experimental · Disabled** | Never enabled by presets. |
| **New Evidence-Twin FP-Risk Model** | AI Layer | **Disabled (Not Shipped)** | Rejected in source experiments (`AUC 0.657`, `P@20 0.25` vs confidence-only `1.00`). |
| **FastAPI Loopback Backend (`api/`)** | Web Platform | **Implemented · Tested** | Preserves CSRF/Origin/Host/CSP guards; adds `/ai/serving/health`, `/ai/knowledge/{status,update,rollback}`, `/ai/rag/search`, and `/benchmarks/ai-explainer`. |
| **React 19 Obsidian Telemetry Console (`website/`)** | Web Platform | **Implemented · Tested** | Updates `EnrichmentPanel` (6-state pills), `AIOrchestrationPage` (live stack + Rollback Index button), `ReportsHistoryPage`, and `BenchmarkCenterPage` (11-metric contract + RAG panel). |
| **GitHub Actions CI (`.github/workflows/quality-gate.yml`)** | CI / Governance | **Implemented (Non-Scanning)** | Python 3.10 + Node 22 jobs including `ai_intelligence` and `tests/test_ai_intelligence_layer.py` with strict zero-skip enforcement. |
| **Docker Lab (`lab/docker-compose.yml`)** | Lab Infra | **Implemented (Unmodified)** | Preserved untouched; excluded from CI and never probed. |
| **Project `LICENSE` / `NOTICE` / SBOM** | Governance | **Planned (Pending Team Decision)** | No `LICENSE` file in repository root; reported honestly in AI Control Center. |

---

## 2. Exact Local Verification Commands

```powershell
# Dataset export, preflight & 11-metric benchmark
.\.venv\Scripts\python.exe -m ai_intelligence.qlora_pipeline --export-dataset --preflight
.\.venv\Scripts\python.exe -m ai_intelligence.benchmark --write-docs

# Python 3.10.11 compile, imports & zero-skip pytest gate
.\.venv\Scripts\python.exe -m pytest tests/test_web_platform_api.py tests/test_product_platform_contracts.py tests/test_ai_intelligence_layer.py -v -ra --tb=short

# Frontend TypeScript, Vitest & production build
Set-Location "D:\AI Look\website"
npx tsc --noEmit
npx vitest run
npm run build
```

## 3. Remaining Blockers

- **Training / Adapter Weights (Environment + Artifact):** Local `.venv` lacks `torch`, `transformers`, `peft`, `accelerate`, `bitsandbytes`, `trl`, and `safetensors`; `Qwen/Qwen2.5-1.5B-Instruct` is not cached locally (existing `Qwen2.5-7B-Instruct` cache is never substituted); historical v4 adapter (`73.9 MB`) and `heldout_real.jsonl` (`n=124`) are absent.
- **External Services:** `GROQ_API_KEY` and `AI_LOOK_QLORA_BASE_URL` are unset; vLLM is not supported natively on Windows.
- **Licensing & Governance:** No root `LICENSE`/`NOTICE`/SBOM; `models/ml_triage.json` excluded from Git pending `OffsecCyber` underlying-source review.
- **Separate Authorization Required:** Adapter 1 SAST/SCA, Adapter 2 modifications, Adapter 3 implementation, and `core_engine.py`.

See [`docs/qlora-serving.md`](qlora-serving.md), [`docs/ai-explainer-benchmark.md`](ai-explainer-benchmark.md), [`docs/web-platform-architecture.md`](web-platform-architecture.md), and [`README.md`](../README.md).
