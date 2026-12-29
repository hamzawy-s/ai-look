# AI Look — Product Status & AI Intelligence Integration Log

**Branch:** `integration/qlora-training-run`  
**Prior AI Integration Commit:** `31025c6268481fc141c18c971d73a17e94f98da4` (`integration/ai-finetuning`)  
**Prior Quality-Governance Commit:** `2d2b065d30d502f9e48bd37c48d19420e111b093` (`integration/quality-governance`)  
**Prior UI Integration Commit:** `c71003e755fa633f9d57de62f8790f61e3f41520` (`integration/product-platform-ui`)  
**Primary Baseline:** `ea9aee4` (`hamzawy-s/ai-look` `main`)  
**Source Reference Reviewed:** `e6928b9` (`Bodaxxt/ai-look` `main`, read-only)  
**Last Updated:** 2026-12-29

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
| **Dataset Engineering & QLoRA Pipeline (`ai_intelligence/dataset.py`, `qlora_pipeline.py`)** | AI Layer | **Implemented · Tested · Trained Locally** | Reconciled `v2` dataset (`300 + 40 = 340` unique records, strict 1-to-1 split `200/100/40`, 0 ID/prompt/content/template-group overlap, [`qlora-dataset-audit.md`](qlora-dataset-audit.md), [`qlora-dataset-manifest.json`](qlora-dataset-manifest.json)), pure-stdlib `.safetensors` verifier, and `--verify-run` completeness gate. Executed actual QLoRA training in isolated `D:\AI Look\.venv-qlora` on RTX 3060 (`75` steps, `3.0` epochs, train loss `2.0944 -> 0.0411`, val loss `0.4724 -> 0.0442`). |
| **QLoRA Adapter Artifact (`run-20261229-qwen25-1.5b-r16-s42`)** | AI Layer | **Trained & Verified Locally (Gitignored · Opt-In)** | `73,911,112` bytes, `392/392` valid `lora_A`/`lora_B` tensors, SHA-256 `a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218` under `artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42/qlora_adapter/` (excluded from Git). Measured on `n=40` held-out test set via [`ai-explainer-benchmark.md`](ai-explainer-benchmark.md): `C_finetuned_qlora_rag` JSON `1.000`, Auth `1.000`, Cite P/R/Sup `1.000/0.850/1.000`, Abstain `0.975`, AR `1.000`, EN `1.000`, Injection `1.000`, p50 `3.19s/item`. Historical v4 adapter (`f0158ade…`) remains absent. |
| **Hybrid RAG (`ai_intelligence/rag.py`)** | AI Layer | **Implemented · Tested · Ready** | BM25 + TF-IDF + RRF + rerank, 20 MITRE-attributed seed docs, index SHA-256 versioning, bounded query cache, EN+AR tokenizer. |
| **Authoritative Knowledge Engine (`ai_intelligence/knowledge.py`)** | AI Layer | **Implemented · Tested · Ready** | Cache-first NVD/CWE/KEV/EPSS/OSV client with TTL, rate limiting, `trust_env=False`, and freshness stats. Defaults to offline cache-only under `fastest`/`balanced`. |
| **Knowledge Updater (`ai_intelligence/knowledge_update.py`)** | AI Layer | **Implemented · Tested · Optional** | Operator-triggered ONLY (`dry_run=True` default in API); quarantine, validation gate, atomic publish, and rollback. Zero background auto-updates. |
| **Classical ML Triage (`ai_intelligence/ml_triage.py`)** | AI Layer | **Runtime Ready · Artifact Unavailable** | Stdlib JSON runtime verified with synthetic test artifacts (`ready`/`failed`/`unavailable`); production `models/ml_triage.json` excluded from Git pending licensing review. |
| **AI Enrichment (`ai_intelligence/enrichment.py`)** | AI Layer | **Implemented · Tested · Ready** | Live backend `GET /api/v1/findings/{id}/enrichment` with 6-state reporting (`ready`/`available`/`unavailable`/`disabled`/`experimental`/`failed`) and CWE citation filter preview. |
| **Model Serving & Explainer Chain (`ai_intelligence/serving.py`, `local_qlora_server.py`, `providers.py`, `bridge.py`)** | AI Layer | **Implemented · Live GPU E2E Tested · Opt-In** | Preserves `AI_LOOK_QLORA_BASE_URL`, health vs readiness (unprobed stays `ready=false`), `CircuitBreaker`, `X-Request-ID` tracing, URL-credential rejection & scrubbing, `ManagerBackedLLM` vault bridge, Windows CUDA `local_qlora_server.py`, and Linux vLLM compose [`deploy/qlora-vllm-docker-compose.yml`](../deploy/qlora-vllm-docker-compose.yml). Disabled by default until an operator starts a serving endpoint and sets `AI_LOOK_QLORA_BASE_URL`. |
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
# Dataset export, preflight & 11-metric CPU benchmark
.\.venv\Scripts\python.exe -m ai_intelligence.qlora_pipeline --export-dataset --preflight
.\.venv\Scripts\python.exe -m ai_intelligence.benchmark --write-docs

# Isolated CUDA GPU training, verification, batched benchmark & live E2E test suite
.\.venv-qlora\Scripts\python.exe -m ai_intelligence.qlora_pipeline --verify-run artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42
.\.venv-qlora\Scripts\python.exe -m ai_intelligence.benchmark --gpu-eval --write-docs --run-dir artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42
.\.venv-qlora\Scripts\python.exe -m pytest gpu_tests/test_qlora_live_gpu.py -v -ra --tb=short

# Python 3.10.11 compile, imports & zero-skip pytest gate
.\.venv\Scripts\python.exe -m pytest tests/test_web_platform_api.py tests/test_product_platform_contracts.py tests/test_ai_intelligence_layer.py -v -ra --tb=short

# Frontend TypeScript, Vitest & production build
Set-Location "D:\AI Look\website"
npx tsc --noEmit
npx vitest run
npm run build
```

## 3. Remaining Blockers

- **Real-Finding Evaluation Data:** Private `heldout_real.jsonl` (`n=124`, `sha256: e6eaa86d…`) and historical v4 adapter (`f0158ade…`) remain absent from both repos and this local workspace; all local GPU measurements reflect the `n=40` synthetic group-3 held-out contract dataset only (NOT general vulnerability detection accuracy).
- **Serving Runtime & External Services:** `GROQ_API_KEY` and `AI_LOOK_QLORA_BASE_URL` are unset by default (QLoRA remains opt-in until an operator runs `local_qlora_server.py` or Linux vLLM compose); vLLM is not supported natively on Windows.
- **Licensing & Governance:** No root `LICENSE`/`NOTICE`/SBOM; `models/ml_triage.json` excluded from Git pending `OffsecCyber` underlying-source review.
- **Separate Authorization Required:** Adapter 1 SAST/SCA, Adapter 2 modifications, Adapter 3 implementation, and `core_engine.py`.

See [`docs/qlora-dataset-audit.md`](qlora-dataset-audit.md), [`docs/qlora-serving.md`](qlora-serving.md), [`docs/ai-explainer-benchmark.md`](ai-explainer-benchmark.md), [`docs/web-platform-architecture.md`](web-platform-architecture.md), and [`README.md`](../README.md).
