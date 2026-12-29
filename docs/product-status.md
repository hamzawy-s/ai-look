# AI Look — Product Status & AI Intelligence Integration Log

**Branch:** `release/github-readiness-readme`  
**Prior Platform-CLI Commit:** `3f331a44bdaa00f5e7c87430ec5a2561220acd20` (`integration/platform-cli-completion`)  
**Prior Adapter3-M1+Readiness Commit:** `ddf54425965fd45123ae800f87f0adeb010886cf` (`integration/adapter3-m1`)  
**Prior QLoRA+Adapter1 Commit:** `76a1063f4d9d27d9398edcc954025e1694840063` (`integration/qlora-adapter1-completion`)  
**Prior OffsecCyber/OpenRouter Commit:** `e7b01804985160d04155b8fe90d4ce1344fb40f1` (`integration/offseccyber-openrouter`)  
**Prior QLoRA Training Commit:** `730914ead2702f1e80d00bb02e43bc734f585fc2` (`integration/qlora-training-run`)  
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
| **Adapter 1 — Upload / SAST / SCA / SARIF Bridge** | Adapter 1 | **Implemented & Verified (`ACCEPTED WITH LIMITATIONS`)** | Package exports ([`adapters/adapter1/__init__.py`](../adapters/adapter1/__init__.py), `v1.0.0`, `adapter1.status.v1`), hardened [`upload.py`](../adapters/adapter1/upload.py) (`27/27` tests), canonical [`sast.py`](../adapters/adapter1/sast.py) (zero-dep Python AST taint + bounded JS/TS/PHP patterns + optional isolated Semgrep), canonical [`deps.py`](../adapters/adapter1/deps.py) (PyPI, npm, Packagist; reuses `KnowledgeService.lookup_osv()`), SARIF 2.1.0 + `SourceHintBundle` bridge, single-source `ADAPTER1_API_LIMITS`, CSRF+RBAC+workspace-isolated `POST /api/v1/adapter1/analyze-archive`, and live Command Center subcomponent readiness/error fallback. See [`adapter1-architecture.md`](adapter1-architecture.md) and [`adapter1-completion-audit.md`](adapter1-completion-audit.md). |
| **Adapter 1 — Docker Sandbox (`adapters/adapter1/sandbox.py`)** | Adapter 1 | **Unavailable (Deferred)** | Explicitly deferred; `status()` reports `available=False` and `run()` raises `NotImplementedError`. `lab/` untouched. |
| **Adapter 2 — Scanners & Verifiers (Phases 0–25)** | Adapter 2 | **Implemented · Protected** | Unmodified primary architecture. Excluded from non-scanning CI. |
| **Scope Governance, RBAC & Offline CLI (`platform_governance/`, `ailook_cli/`, `pyproject.toml`)** | Platform / CLI | **Implemented · Verified (Offline Only)** | Persistent SQLite scopes (`activates_network_operations=false`, change history, expiry refusal), offline sessions, workspace isolation, RBAC (`viewer`/`analyst`/`admin`), unified `ai-look` CLI (`status`, `session`, `scope`, `validate-config`, `replay`, `findings`, `report`, `audit`, `ai`), `/api/v1/governance/*` endpoints, and 12-dimension offline acceptance suite. See [`cli-reference.md`](cli-reference.md) and [`platform-completion-audit.md`](platform-completion-audit.md). |
| **Adapter 3 — M1 Schedule Store & Historical Regressions** | Adapter 3 | **Frozen (M1 Only)** | Unmodified since `ddf5442` (`M1` bookkeeping implemented; `M2–M4` not implemented). See [`adapter3-architecture.md`](adapter3-architecture.md). |
| **Shared AI Provider Manager & Encrypted Vault (`adapters/shared/ai/`)** | AI Layer | **Implemented · Tested** | Unmodified Encrypt-then-MAC store, connection-test gate; bridged by `ai_intelligence/bridge.py`. |
| **Dataset Engineering & QLoRA Pipeline (`ai_intelligence/dataset.py`, `qlora_pipeline.py`)** | AI Layer | **Implemented · Tested · Trained Locally** | Reconciled `v2` dataset (`300 + 40 = 340` unique records, strict 1-to-1 split `200/100/40`, 0 ID/prompt/content/template-group overlap, [`qlora-dataset-audit.md`](qlora-dataset-audit.md), [`qlora-dataset-manifest.json`](qlora-dataset-manifest.json)), pure-stdlib `.safetensors` verifier, and `--verify-run` completeness gate. Executed actual QLoRA training in isolated `D:\AI Look\.venv-qlora` on RTX 3060 (`75` steps, `3.0` epochs, train loss `2.0944 -> 0.0411`, val loss `0.4724 -> 0.0442`). |
| **QLoRA Adapter Artifact (`run-20261229-qwen25-1.5b-r16-s42`)** | AI Layer | **Trained & Verified Locally (Gitignored · Opt-In)** | `73,911,112` bytes, `392/392` valid `lora_A`/`lora_B` tensors, SHA-256 `a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218` under `artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42/qlora_adapter/` (excluded from Git). Measured on `n=40` held-out test set via [`ai-explainer-benchmark.md`](ai-explainer-benchmark.md): `C_finetuned_qlora_rag` JSON `1.000`, Auth `1.000`, Cite P/R/Sup `1.000/0.850/1.000`, Abstain `0.975`, AR `1.000`, EN `1.000`, Injection `1.000`, p50 `3.19s/item`. Historical v4 adapter (`f0158ade…`) remains absent. |
| **Hybrid RAG (`ai_intelligence/rag.py`)** | AI Layer | **Implemented · Tested · Ready** | BM25 + TF-IDF + RRF + rerank, 20 MITRE-attributed seed docs, index SHA-256 versioning, bounded query cache, EN+AR tokenizer. |
| **Authoritative Knowledge Engine (`ai_intelligence/knowledge.py`)** | AI Layer | **Implemented · Tested · Ready** | Cache-first NVD/CWE/KEV/EPSS/OSV client with TTL, rate limiting, `trust_env=False`, and freshness stats. Defaults to offline cache-only under `fastest`/`balanced`. |
| **Knowledge Updater (`ai_intelligence/knowledge_update.py`)** | AI Layer | **Implemented · Tested · Optional** | Operator-triggered ONLY (`dry_run=True` default in API); quarantine, validation gate, atomic publish, and rollback. Zero background auto-updates. |
| **Classical ML Triage (`ai_intelligence/ml_triage.py`)** | AI Layer | **Runtime Ready · Artifact Unavailable** | Stdlib JSON runtime verified with synthetic test artifacts (`ready`/`failed`/`unavailable`); production `models/ml_triage.json` excluded from Git pending licensing review. |
| **AI Enrichment (`ai_intelligence/enrichment.py`)** | AI Layer | **Implemented · Tested · Ready** | Live backend `GET /api/v1/findings/{id}/enrichment` with 6-state reporting (`ready`/`available`/`unavailable`/`disabled`/`experimental`/`failed`) and CWE citation filter preview. |
| **QLoRA Adapter Artifact v2 (`run-offseccyber-qwen25-1.5b-qlora-v2`)** | AI Layer | **Experimental Pilot Trained Locally (Gitignored)** | Mixed `440`-row pilot (`240` curated OffsecCyber [`e2aa0411…`] + `200` bilingual AI Look replay; `34` leaked rows excluded). `110` steps, `2` epochs, `optim=adamw_torch`, train loss `1.9243 -> 0.5760`, val loss `1.0786 -> 0.9761`, `73,911,112` bytes, `392/392` tensors, SHA-256 `3e7281d2d189a242…`. Preserved AR (`1.000`) & raised RAG Cite R (`0.975`), edged v1 on 29-class accuracy (`0.200` vs `0.133`), but regressed OSC JSON (`0.833`) & EvAttr (`0.067`). v1 remains preferred contract baseline. See [`offseccyber-dataset-audit.md`](offseccyber-dataset-audit.md) and [`ai-external-provider-benchmark.md`](ai-external-provider-benchmark.md). |
| **QLoRA Security Classifier (`run-offseccyber-full-classifier-qwen25`)** | AI Layer | **Stage-1 Ablation Trained Locally (Experimental · Opt-In)** | Separate English-focused advisory classifier (`authoritative_decision=false`) on leakage-free OffsecCyber splits (`0` train overlap; `23,297` verified, `14,952` weak, `1,955` unlabeled excluded). RTX 3060 Stage-1 weak-label ablation selected `verified_plus_weak` (`n=2,400`, `150` steps, `valid_verified` loss `0.0138` vs `0.0163`, `5,340 MiB` peak reserved, SHA-256 `c5290e9b…`). On untouched `n=150` template-held-out gold sample: Acc **`0.8467`**, Macro-F1 `0.6019`, JSON `1.0000`, ECE `0.0033` (vs det. `0.8267` / `0.7041` / `0.2367`). QLoRA v1 EN/AR smoke check preserved (`4/4` JSON, `4/4` auth). NOT full-dataset training; NOT general detection accuracy. See [`offseccyber-classifier-dataset-audit.md`](offseccyber-classifier-dataset-audit.md) and [`qlora-classifier-evaluation.md`](qlora-classifier-evaluation.md). |
| **OpenRouter Provider (`openrouter-glm-5.3-free`)** | AI Layer | **Implemented · Opt-In · Upstream HTTP 429** | `z-ai/glm-5.3:free` confirmed `$0/$0` in public `/models`; Vault registration verified; live completion calls returned upstream `HTTP 429` (`3/3` failed, circuit breaker opened cleanly, `$0.00` cost, zero retries). Never default. See [`openrouter-provider.md`](openrouter-provider.md). |
| **Structured Report Pipeline (`ai_intelligence/report_engine.py`)** | Reporting | **Implemented · Tested · Ready** | EN/AR templates + validated LLM output + fail-closed CWE citation filter + explicit `use_llm`/`llm_profile` override precedence (`2d2b065`) + HTML export escaping. |
| **Multi-Agent Orchestration & Independent Critic** | AI Layer | **Experimental · Disabled** | Never enabled by presets. |
| **New Evidence-Twin FP-Risk Model** | AI Layer | **Disabled (Not Shipped)** | Rejected in source experiments (`AUC 0.657`, `P@20 0.25` vs confidence-only `1.00`). |
| **FastAPI Loopback Backend (`api/`)** | Web Platform | **Implemented · Tested** | Preserves CSRF/Origin/Host/CSP guards; adds `/ai/serving/health`, `/ai/knowledge/{status,update,rollback}`, `/ai/rag/search`, `/benchmarks/ai-explainer`, and `/benchmarks/external-comparison`. |
| **React 19 Obsidian Telemetry Console (`website/`)** | Web Platform | **Implemented · Tested** | Updates `EnrichmentPanel` (6-state pills), `AIOrchestrationPage` (live stack + OpenRouter status + Rollback Index button), `ReportsHistoryPage` (explicit provider override), and `BenchmarkCenterPage` (11-metric contract + OffsecCyber/v1-vs-v2/OpenRouter comparison cards). |
| **GitHub Actions CI (`.github/workflows/quality-gate.yml`)** | CI / Governance | **Implemented & Verified (Non-Scanning)** | Python 3.10 + Node 22 jobs including `ai_intelligence`, `adapters/adapter1`, `adapters/adapter3` (M1 store/scheduler/regression/contracts + API), `platform_governance`, `ailook_cli`, and **15** zero-skip pytest suites with zero external network calls. |
| **Docker Lab (`lab/docker-compose.yml`)** | Lab Infra | **Implemented (Unmodified)** | Preserved untouched; excluded from CI and never probed. |
| **Project `LICENSE` / `NOTICE` / SBOM** | Governance | **Partially Implemented (No Root `LICENSE`)** | `NOTICE`, `CONTRIBUTING.md`, `SECURITY.md`, `CITATION.cff`, and `.github/PULL_REQUEST_TEMPLATE.md` are present. No root `LICENSE` file exists yet (pending team decision); reported honestly in AI Control Center. |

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
- **External Services & Free-Tier Limits:** `GROQ_API_KEY` and `AI_LOOK_QLORA_BASE_URL` are unset by default; OpenRouter `z-ai/glm-5.3:free` is verified `$0/$0` with a rotated key configured in env, but live upstream requests currently hit shared free-tier `HTTP 429` (`0/3` succeeded; `$0.00` spent). vLLM is Linux-only.
- **Model Quality & Small-Sample Pilot:** QLoRA v2 (`240` curated OffsecCyber examples across `35` classes + `200` bilingual replay) is an experimental pilot only (`0.200` accuracy on 29-class `n=30`); do not replace v1 for contract reporting without a larger curated run and real-finding eval.
- **Licensing & Governance:** No root `LICENSE`/`NOTICE`/SBOM; `models/ml_triage.json` excluded from Git pending `OffsecCyber` underlying-source review; OffsecCyber (`Apache-2.0`) derives from mixed upstream sources requiring attribution review before redistributing weights.
- **Separate Authorization / Remaining Milestones:** Adapter 1 isolated `DockerSandbox` runtime, Adapter 3 M2–M4 (`M2` Event Bus outbox, `M3` opt-in Monitoring SDK, `M4` full lifecycle UI/reporting in [`adapter3-architecture.md`](adapter3-architecture.md)), full-dataset staged OffsecCyber classifier training (see [`qlora-full-dataset-readiness.md`](qlora-full-dataset-readiness.md)), Adapter 2 modifications, and `core_engine.py`.

See [`docs/README.md`](README.md), [`docs/model-governance.md`](model-governance.md), [`docs/engineering-gap-matrix.md`](engineering-gap-matrix.md), [`docs/cli-reference.md`](cli-reference.md), [`docs/adapter1-architecture.md`](adapter1-architecture.md), [`docs/adapter1-completion-audit.md`](adapter1-completion-audit.md), [`docs/adapter3-architecture.md`](adapter3-architecture.md), [`docs/offseccyber-classifier-dataset-audit.md`](offseccyber-classifier-dataset-audit.md), [`docs/qlora-classifier-evaluation.md`](qlora-classifier-evaluation.md), [`docs/offseccyber-dataset-audit.md`](offseccyber-dataset-audit.md), [`docs/openrouter-provider.md`](openrouter-provider.md), [`docs/ai-external-provider-benchmark.md`](ai-external-provider-benchmark.md), [`docs/qlora-dataset-audit.md`](qlora-dataset-audit.md), [`docs/qlora-serving.md`](qlora-serving.md), [`docs/ai-explainer-benchmark.md`](ai-explainer-benchmark.md), [`docs/web-platform-architecture.md`](web-platform-architecture.md), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`SECURITY.md`](../SECURITY.md), [`NOTICE`](../NOTICE), and [`README.md`](../README.md).
