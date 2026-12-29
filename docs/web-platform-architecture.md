# AI Look — Local Web Platform Architecture & Startup Guide

## Overview
The **Obsidian Telemetry** Web Platform transforms AI Look's Core Engine and Adapter 2 autonomous assessment pipeline into a loopback-bound, full-stack security command console.

```text
React 19 + TypeScript + Tailwind v4 + Framer Motion + Recharts (website/)
        │  Typed REST (/api/v1/*) + Server-Sent Events (/api/v1/events/stream)
        ▼
Loopback FastAPI Service (api/app.py, api/security.py, 127.0.0.1:8420)
        │  CSP, Host/Origin CSRF Guard, X-AILook-Client header, Error Hygiene
        ▼
AILookApplicationService (api/service.py)
        │  Calls existing Python APIs directly (zero duplicate security engine)
        ▼
Core Engine · ScopeEngine · RequestEngine · MissionController · Verifiers · Reporter
```

## Security Invariants Preserved
- **Unmodified protected files:** `core_engine.py`, `adapters/adapter2/scope.py`, `adapters/adapter2/request.py`.
- **Loopback default:** `python -m api.server` refuses non-loopback hosts without `--allow-non-loopback`.
- **CSRF & Origin protection:** Every `POST`/`PUT`/`PATCH`/`DELETE` under `/api/*` requires a loopback `Host`, loopback `Origin`/`Referer` (when present), and `X-AILook-Client: web-console`.
- **Strict CSP:** `default-src 'self'`, bundled local `@fontsource` fonts (zero external CDN calls), `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
- **Zero browser secrets:** Provider API keys are sent once to `ModelProviderManager` / `EncryptedSecretStore` and never stored in `localStorage` or echoed in responses.
- **No fake authority:** `authoritative_security_decision = false` is surfaced across AI Orchestration, Findings, and Command Center; unverified `DetectionCandidate`s remain isolated from confirmed `Finding`s.

## Local Startup Commands

### 1. Build the Frontend
```powershell
cd "D:\AI Look\website"
npm install
npm run build
```

### 2. Start the Local Full-Stack Server (serves built SPA + API + SSE)
```powershell
cd "D:\AI Look"
.\.venv\Scripts\python.exe -m api.server --host 127.0.0.1 --port 8420 --db-path data/lifecycle.db
```
Open `http://127.0.0.1:8420/` in your browser.

### 3. Optional Frontend Dev Server (with Vite `/api` proxy)
```powershell
cd "D:\AI Look\website"
npm run dev
```
Open `http://127.0.0.1:5173/` while `python -m api.server` runs on `127.0.0.1:8420`.

## Integration Status Honesty Matrix

| Area | Status | Notes |
|---|---|---|
| **Command Center** | Connected (Live DB + SSE) | Real SQLite counts, adapter separation cards, event stream |
| **Autonomous Mission Center** | Connected (Live DB + SSE) | `MissionController` create/run/pause/cancel, DAG visualization, approval queue, coverage honesty |
| **Assessment Workspace** | Connected (Live Engine) | Pre-flight `ScopeAuthorizationPolicy` check + `Adapter2PipelineRunner` jobs |
| **Application Intelligence** | Connected (Passive HAR) | Zero-network `GovernedTrafficRecorder` redaction + SQLite `ApplicationStateGraph` |
| **Findings & Evidence** | Connected + Live Enrichment | Live Core DB findings separated from Phase 18 `ARTIFACT_REPORT`s and unverified candidates; `EnrichmentPanel` displays live 6-state backend enrichment (RAG citations, CWE filter drops, ML artifact status, cache-only authoritative lookup) |
| **Multi-Identity Authz** | Connected (Validator + Artifacts) | Live `DeclarativeAuthzSpec` validation + Phase 18 crAPI BOLA artifacts |
| **AI Orchestration** | Connected (Control Center + Live Stack + Vault) | AI Control Center presets (`fastest`/`balanced`/`highest_accuracy`), 17 dynamic component states, operator-triggered Knowledge Index rollback, encrypted backend provider CRUD + test gate; experimental agents remain disabled |
| **Benchmark Center** | Scripted Reference + Live Contract/RAG | Runs `BenchmarkRunner` over `ailook-eval-v1` (formula verification, NOT detection accuracy) and renders the 11-metric AI Explainer & Hybrid RAG contract benchmark (`UNAVAILABLE` honestly reported for unconfigured GPU/Groq models) |
| **Reports & History** | Connected + RAG + Validated Bilingual Reports | Live JSON/CSV/SARIF 2.1.0/HTML exports, EN/AR reports with Hybrid RAG, fail-closed CWE citation filter, optional QLoRA/Groq/Vault chain with deterministic fallback, provenance, Phase 18 artifacts, and audit log |
| **Adapters 1, 3 & Governance Status UI** | Connected (Read-Only Status Cards) | `CommandCenterPage` displays live read-only status cards for Adapter 1 (`/api/v1/adapter1/status`, `DockerSandbox` deferred), frozen Adapter 3 M1 (`/api/v1/adapter3/status`, M2–M4 not implemented), and Offline Governance (`/api/v1/governance/status`) with graceful degradation. |

## Non-Scanning Product Integration Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/ai/control-center` | Active runtime preset and dynamic status rows for 17 platform/AI components |
| `POST` | `/api/v1/ai/preset` | Update runtime preset (`fastest`, `balanced`, `highest_accuracy`); never enables experimental agents |
| `GET` | `/api/v1/ai/stack` | Secret-free advisory AI stack status (ML triage, RAG index, Knowledge updater, Serving chain) |
| `GET` | `/api/v1/ai/serving/health` | Secret-free health vs readiness probe for `AI_LOOK_QLORA_BASE_URL` and Groq |
| `GET` | `/api/v1/ai/knowledge/status` | Operator-triggered knowledge updater and RAG index metadata |
| `POST` | `/api/v1/ai/knowledge/update` | Explicit operator-triggered knowledge feed update (defaults to `dry_run=true`; CSRF protected) |
| `POST` | `/api/v1/ai/knowledge/rollback` | Roll back RAG index to validated `.previous` snapshot (CSRF protected) |
| `POST` | `/api/v1/ai/rag/search` | Hybrid BM25+TF-IDF+RRF search over active RAG index (CSRF protected) |
| `GET` | `/api/v1/benchmarks/ai-explainer` | 11-metric explainer contract & Hybrid RAG retrieval benchmark JSON |
| `GET` | `/api/v1/benchmarks/external-comparison` | OffsecCyber (`n=30`), QLoRA v1 vs v2, and OpenRouter comparative benchmark JSON |
| `GET` | `/api/v1/findings/{finding_id}/enrichment` | Persisted or live cache-only advisory enrichment with 6-state provenance |
| `POST` | `/api/v1/reports/generate` | Bilingual (`en`/`ar`) validated report generation with RAG, CWE filter, optional QLoRA/OpenRouter/Groq/Vault chain, and deterministic fallback |
| `GET` | `/api/v1/reports/export/{project_id}?format=html` | Escaped self-contained HTML export alongside `json`, `csv`, and `sarif` |

See [`docs/product-status.md`](product-status.md), [`docs/qlora-serving.md`](qlora-serving.md), [`docs/ai-explainer-benchmark.md`](ai-explainer-benchmark.md), [`docs/offseccyber-dataset-audit.md`](offseccyber-dataset-audit.md), [`docs/openrouter-provider.md`](openrouter-provider.md), and [`docs/ai-external-provider-benchmark.md`](ai-external-provider-benchmark.md) for the complete status matrix, serving contract, and benchmark measurements.

## Report Precedence & Graceful Degradation

- **`POST /api/v1/reports/generate` precedence:** Explicit `preset` applies the preset and overrides `use_llm`/`llm_profile`. When `preset` is omitted, explicit `use_llm`/`llm_profile` are honored directly (recording honest `skipped` attempts for unavailable providers). When all three are omitted, the active runtime preset default applies (`fastest` on startup).
- **Optional endpoint degradation:** `AIOrchestrationPage` validates `/api/v1/ai/control-center` and `/api/v1/ai/stack` payload shapes at runtime (`isValidControlCenter`, `isValidAIStack`) so failed or partial responses render fallback notices without disrupting provider management.

## Verification & CI Quality Gate

Automated non-scanning CI is defined in [`.github/workflows/quality-gate.yml`](../.github/workflows/quality-gate.yml) with two independent jobs and strict zero-skip enforcement:

1. **Python 3.10 (`python-quality`):** Installs existing `requirements.txt`, `requirements-dev.txt`, and `requirements-api.txt`, runs `py_compile` and import checks, validates `config.yaml` (stdlib) and documentation links, and executes all 15 non-scanning suites (`test_web_platform_api`, `test_product_platform_contracts`, `test_ai_intelligence_layer`, `test_offseccyber_dataset`, `test_offseccyber_classifier`, `test_qlora_readiness`, `test_openrouter_provider`, `test_upload`, `test_adapter1`, `test_adapter3_contracts`, `test_adapter3_m1`, `test_adapter3_m1_api`, `test_scope_governance`, `test_cli`, `test_offline_acceptance`), failing on any failure, error, or skipped test.
2. **Frontend (`frontend-quality`, Node.js `22`):** Runs `npm ci`, `npx tsc --noEmit`, `vitest run` (failing on any failure, pending, or todo test), and `npm run build` inside `website/`.

Security scanners, vulnerability probes, and Docker Lab requests are intentionally excluded from this workflow.
