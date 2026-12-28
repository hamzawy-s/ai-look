# AI Look — Product Status & Non-Scanning Integration Log

**Branch:** `integration/quality-governance`  
**Prior Integration Commit:** `c71003e755fa633f9d57de62f8790f61e3f41520` (`integration/product-platform-ui`)  
**Primary Baseline:** `ea9aee4` (`hamzawy-s/ai-look` `main`)  
**Source Reference Reviewed:** `e6928b9` (`Bodaxxt/ai-look` `main`, read-only)  
**Last Updated:** 2026-12-28

> **Metric Honesty Notice:** Neither the scripted `ailook-eval-v1` reference harness nor the source repository's finding-text classification metrics (`merged-corpus-tfidf-classical-v2`) measure general vulnerability detection accuracy. Deterministic verification remains the sole authority for `status`, `severity`, `cwe_id`, `cvss_score`, and `fingerprint`.

---

## 1. Component Status Matrix

| Component | Category | Status | Notes / Evidence |
|---|---|---|---|
| **Core Engine (`core_engine.py`)** | Core | **Implemented · Protected** | Unmodified baseline (`ea9aee4`). Requires separate engineering authorization for changes. |
| **Adapter 1 — SAST (`adapters/adapter1/sast.py`)** | Adapter 1 | **Unavailable (Stub on `main`)** | `NotImplementedError` stub. Source Python AST implementation in `Bodaxxt/ai-look` (`e6928b9`) is excluded; requires separate authorization. |
| **Adapter 1 — SCA (`adapters/adapter1/deps.py`)** | Adapter 1 | **Unavailable (Stub on `main`)** | `NotImplementedError` stub. Source offline manifest scanner imports Python 3.11+ `tomllib` (needs `tomli` fallback on Python 3.10.11). |
| **Adapter 1 — Sandbox (`adapters/adapter1/sandbox.py`)** | Adapter 1 | **Planned (Stub)** | `NotImplementedError` stub in both repositories. |
| **Adapter 2 — Scanners & Verifiers (Phases 0–25)** | Adapter 2 | **Implemented · Protected** | Unmodified primary architecture (`ScopeAuthorizationPolicy`, `RequestEngine`, `ToolRegistry`, `MissionController`, `ApplicationStateGraph`, `AuthzIntelligenceVerifier`, etc.). Not executed in non-scanning CI. |
| **Adapter 3 — Scheduler, Regression, Monitoring SDK & Event Bus** | Adapter 3 | **Planned (Stubs)** | `ScanScheduler`, `RegressionAdapter`, `monitoring.js`, and unused `EventBus` are byte-identical starters in both repositories. |
| **Shared AI Provider Manager & Encrypted Vault (`adapters/shared/ai/`)** | AI Layer | **Implemented · Tested** | Encrypt-then-MAC `EncryptedSecretStore`, 10 presets, 4 protocols, mandatory connection test gate. |
| **Multi-Agent Orchestration & Independent Critic** | AI Layer | **Experimental · Disabled** | Never enabled by AI Control Center presets. Source live calibration aborted on HTTP 429 before evaluating repaired critic. |
| **Classical ML Triage (advisory)** | AI Layer | **Unavailable (Not Integrated)** | Excluded from this non-scanning build. Source artifact classifies finding-text descriptions (`acc 0.807 / macro-F1 0.713` on merged corpus; cross-source macro-F1 `0.369–0.433`). |
| **New Evidence-Twin FP-Risk Model** | AI Layer | **Disabled (Not Shipped)** | Rejected in source evaluation (`AUC 0.657`, `P@20 0.25` vs confidence-only `1.00`). |
| **Hybrid RAG & Authoritative Lookup (CVE/CWE/KEV/EPSS/OSV)** | AI Layer | **Unavailable (Not Integrated)** | Not integrated in primary build; zero outbound lookup calls made. |
| **Knowledge Updater** | AI Layer | **Unavailable (Not Integrated)** | Not integrated in primary build. |
| **QLoRA Explainer Serving (`qlora-qwen25-1.5b`)** | AI Layer | **Unavailable** | Adapter weights are private/outside Git; no GPU endpoint deployed or wired. |
| **Groq Report Explainer (`groq-qwen`)** | AI Layer | **Optional · Unwired** | Env var presence checked without exposing values; live report LLM invocation not wired in this build. |
| **FastAPI Loopback Backend (`api/`)** | Web Platform | **Implemented · Tested** | Preserves `SecurityMiddleware`, CSRF/Origin/Host/CSP guards, SSE, plus AI Control Center, preset, enrichment status, bilingual deterministic report (explicit `use_llm`/`llm_profile` overrides fixed), and HTML export routes. |
| **React 19 Obsidian Telemetry Console (`website/`)** | Web Platform | **Implemented · Tested** | Preserves 9-page layout and design tokens; adds AI Control Center presets & honesty table, `EnrichmentPanel`, bilingual EN/AR (RTL) report & provenance UI, HTML export link, benchmark disclosure card, and graceful handling of partial/failed optional JSON payloads. |
| **Deterministic EN/AR Report & HTML Exporter** | Reporting | **Implemented · Tested** | `reporting/report_presentation.py` and `Reporter.export_html()` (escaped untrusted fields, zero LLM/network calls). |
| **Phase 25 `ailook-eval-v1` Reference Harness** | Evaluation | **Implemented · Tested (Scripted)** | Verifies metric formulas, denominators, and `MODE_E_EXTERNAL_PLATFORM = UNAVAILABLE`; **not** live AI or general detection accuracy. |
| **Unified ML/RAG/LLM Fixture Benchmark** | Evaluation | **Unavailable** | Shown honestly as `UNAVAILABLE` in Benchmark Center pending advisory AI integration. |
| **GitHub Actions CI (`.github/workflows/quality-gate.yml`)** | CI / Governance | **Implemented (Non-Scanning)** | Two independent jobs: Python 3.10 API/contract/config/link checks and Node 22 `npm ci` + `tsc` + Vitest + Vite build. Zero-skip enforcement; no scanners or Docker execution. |
| **Docker Lab (`lab/docker-compose.yml`)** | Lab Infra | **Implemented (Unmodified)** | Two-network loopback-isolated lab preserved untouched; excluded from CI and not probed. |
| **Project `LICENSE` / `NOTICE` / SBOM** | Governance | **Planned (Pending Team Decision)** | No `LICENSE` file in repository root; reported honestly in AI Control Center. |

---

## 2. CI Workflow Behavior (`.github/workflows/quality-gate.yml`)

- **Triggers:** `push` (`main`, `integration/**`, `feature/**`), `pull_request` (`main`), and `workflow_dispatch`.
- **Permissions:** Read-only (`contents: read`) with `cancel-in-progress: true` concurrency.
- **Job 1 — `python-quality` (`ubuntu-latest`, Python `3.10`):** Installs existing `requirements.txt`, `requirements-dev.txt`, and `requirements-api.txt`; runs `py_compile` and import checks on `api.*`, `reporting.*`, and non-scanning test modules; validates `config.yaml` via stdlib (no `pyyaml`) and relative Markdown links; executes `tests/test_web_platform_api.py` and `tests/test_product_platform_contracts.py` with JUnit XML verification failing on any `failure`, `error`, `zero tests`, or **`skipped > 0`**.
- **Job 2 — `frontend-quality` (`ubuntu-latest`, Node.js `22`, `website/`):** Runs `npm ci`, `npx tsc --noEmit`, `vitest run` with JSON report verification failing on any `failure`, `zero tests`, **`numPendingTests > 0`**, or **`numTodoTests > 0`**, and `npm run build` asserting non-empty `dist/index.html`.
- **Explicit Exclusions:** No security scanners, vulnerability probes, browser E2E exploits, or Docker lab requests run in CI.

## 3. Exact Local Quality Gate Commands

```powershell
# Python 3.10.11 compile, imports, and non-scanning contract tests
.\.venv\Scripts\python.exe -m py_compile api/ai_control.py api/app.py api/schemas.py api/security.py api/server.py api/service.py reporting/reporter.py reporting/report_presentation.py reporting/sarif.py tests/test_web_platform_api.py tests/test_product_platform_contracts.py
.\.venv\Scripts\python.exe -c "import api.ai_control, api.app, api.schemas, api.security, api.server, api.service, reporting.reporter, reporting.report_presentation, reporting.sarif; print('PYTHON_IMPORTS_OK')"
.\.venv\Scripts\python.exe -m pytest tests/test_web_platform_api.py tests/test_product_platform_contracts.py -v -ra --tb=short

# Frontend TypeScript, Vitest, and production build
Set-Location "D:\AI Look\website"
npx tsc --noEmit
npx vitest run
npm run build
```

## 4. Known Environment Limitations

- `pyyaml` is absent from target `.venv` and `requirements*.txt`; `config.yaml` validation uses pure stdlib parsing.
- FastAPI emits one upstream deprecation warning (`opentelemetry._logs`).
- Runtime AI presets (`_ai_preset`) are stored in process memory and reset to `fastest` on server restart.
- Local Windows hosts running background pollers on `127.0.0.1:11434` can experience ephemeral IPv4 `TIME_WAIT` port exhaustion during full-suite loopback runs (mitigated for tests by `tests/conftest.py`).
- Full GitHub Actions execution requires pushing to GitHub, which is intentionally deferred pending team review.

## 5. Components Requiring Separate Engineering Authorization

- Protected files: `core_engine.py`, `adapters/adapter1/*`, `adapters/adapter2/*`, `adapters/adapter3/*`, `adapters/shared/*`, `notification/*`, `api/security.py`, `api/server.py`, `main.py`, `config.yaml`, `lab/*`, `requirements*.txt`, and `website/package*.json`.
- Adapter 1 SAST/SCA integration (including Python 3.10 `tomli` compatibility and reconciling unmerged Semgrep/upload branches).
- Advisory ML triage, hybrid RAG, authoritative lookup, knowledge updater, and live report LLM serving integration.
- Repository `LICENSE`, `NOTICE`, ownership/CLA, and SBOM generation.

---

## 6. Change Log

### `integration/quality-governance` (on top of `c71003e`)
- **Fixed Defect D1 (`reporting/report_presentation.py`, `api/service.py`):** `POST /api/v1/reports/generate` now honors explicit `use_llm` and `llm_profile` overrides when `preset` is omitted (recording honest skipped attempts for unavailable providers) while keeping explicit `preset` precedence intact.
- **Fixed Defect D2 (`website/src/pages/AIOrchestrationPage.tsx`, `ReportsHistoryPage.tsx`, `EnrichmentPanel.tsx`):** Added runtime shape validators (`isValidAIStack`, `isValidControlCenter`) and defensive array fallbacks so partial/malformed optional endpoint payloads degrade gracefully instead of throwing render errors.
- **Added `.github/workflows/quality-gate.yml`:** Automated non-scanning Python 3.10 + Node 22 CI quality gate with strict zero-skip enforcement.
- **Expanded regression tests (`tests/test_product_platform_contracts.py`, `website/src/__tests__/ai-control-center.test.tsx`):** Added tests for D1 overrides, secret non-leakage across AI endpoints, full HTML escaping (including `title`/`cwe_id`/`parameter`), CI workflow contract, Arabic RTL / LTR provenance directions, and graceful degradation on partial/failed optional JSON.
- **Updated documentation:** `docs/product-status.md`, [docs/web-platform-architecture.md](web-platform-architecture.md), and [README.md](../README.md).

### `integration/product-platform-ui` (`c71003e`, on top of `ea9aee4`)
- Added `api/ai_control.py`, `reporting/report_presentation.py`, `Reporter.export_html()`, 5 non-scanning API routes, `EnrichmentPanel.tsx`, AI Control Center presets/status table, bilingual EN/AR report & provenance UI, HTML export link, benchmark disclosure card, initial contract tests, and docs reconciliation.
