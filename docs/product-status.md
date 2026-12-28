# AI Look — Product Status & Non-Scanning Integration Log

**Branch:** `integration/product-platform-ui`  
**Primary Baseline:** `ea9aee4` (`hamzawy-s/ai-look` `main`)  
**Source Reference Reviewed:** `e6928b9` (`Bodaxxt/ai-look` `main`, read-only)  
**Last Updated:** 2026-12-28

> **Metric Honesty Notice:** Neither the scripted `ailook-eval-v1` reference harness nor the source repository's finding-text classification metrics (`merged-corpus-tfidf-classical-v2`) measure general vulnerability detection accuracy. Deterministic verification remains the sole authority for `status`, `severity`, `cwe_id`, `cvss_score`, and `fingerprint`.

---

## 1. Component Status Matrix

| Component | Category | Status | Notes / Evidence |
|---|---|---|---|
| **Core Engine (`core_engine.py`)** | Core | **Implemented · Tested** | Unmodified baseline preserved (`FindingsPipeline`, `DatabaseManager`, lifecycle & dedup). |
| **Adapter 1 — SAST (`adapters/adapter1/sast.py`)** | Adapter 1 | **Unavailable (Stub on `main`)** | `NotImplementedError` stub. Source Python AST implementation exists in `Bodaxxt/ai-look` (`e6928b9`); excluded from this non-scanning integration. |
| **Adapter 1 — SCA (`adapters/adapter1/deps.py`)** | Adapter 1 | **Unavailable (Stub on `main`)** | `NotImplementedError` stub. Source offline manifest scanner requires Python 3.11+ `tomllib` (or `tomli` fallback on Python 3.10.11). |
| **Adapter 1 — Sandbox (`adapters/adapter1/sandbox.py`)** | Adapter 1 | **Planned (Stub)** | `NotImplementedError` stub in both repositories. |
| **Adapter 2 — Scanners & Verifiers (Phases 0–25)** | Adapter 2 | **Implemented · Tested** | Unmodified primary architecture (`ScopeAuthorizationPolicy`, `RequestEngine`, `ToolRegistry`, `MissionController`, `ApplicationStateGraph`, `AuthzIntelligenceVerifier`, etc.). Not executed in this non-scanning task. |
| **Adapter 3 — Scheduler, Regression, Monitoring SDK & Event Bus** | Adapter 3 | **Planned (Stubs)** | `ScanScheduler`, `RegressionAdapter`, `monitoring.js`, and unused `EventBus` are byte-identical starters in both repositories. |
| **Shared AI Provider Manager & Encrypted Vault (`adapters/shared/ai/`)** | AI Layer | **Implemented · Tested** | Encrypt-then-MAC `EncryptedSecretStore`, 10 presets, 4 protocols, mandatory connection test gate. |
| **Multi-Agent Orchestration & Independent Critic** | AI Layer | **Experimental · Disabled** | Never enabled by AI Control Center presets. Source live calibration aborted on HTTP 429 before evaluating repaired critic. |
| **Classical ML Triage (advisory)** | AI Layer | **Unavailable (Not Integrated)** | Excluded from this non-scanning build. Source artifact classifies finding-text descriptions (`acc 0.807 / macro-F1 0.713` on merged corpus; cross-source macro-F1 `0.369–0.433`). |
| **New Evidence-Twin FP-Risk Model** | AI Layer | **Disabled (Not Shipped)** | Rejected in source evaluation (`AUC 0.657`, `P@20 0.25` vs confidence-only `1.00`). |
| **Hybrid RAG & Authoritative Lookup (CVE/CWE/KEV/EPSS/OSV)** | AI Layer | **Unavailable (Not Integrated)** | Not integrated in primary build; zero outbound lookup calls made. |
| **Knowledge Updater** | AI Layer | **Unavailable (Not Integrated)** | Not integrated in primary build. |
| **QLoRA Explainer Serving (`qlora-qwen25-1.5b`)** | AI Layer | **Unavailable** | Adapter weights are private/outside Git; no GPU endpoint deployed or wired. |
| **Groq Report Explainer (`groq-qwen`)** | AI Layer | **Optional · Unwired** | Env var presence checked without exposing values; live report LLM invocation not wired in this build. |
| **FastAPI Loopback Backend (`api/`)** | Web Platform | **Implemented · Tested** | Preserves `SecurityMiddleware`, CSRF/Origin/Host/CSP guards, SSE, plus new AI Control Center, preset, enrichment status, bilingual deterministic report, and HTML export routes. |
| **React 19 Obsidian Telemetry Console (`website/`)** | Web Platform | **Implemented · Tested** | Preserves 9-page layout and design tokens; adds AI Control Center presets & honesty table, `EnrichmentPanel`, bilingual EN/AR report & provenance UI, HTML export link, and benchmark disclosure card. |
| **Deterministic EN/AR Report & HTML Exporter** | Reporting | **Implemented · Tested** | `reporting/report_presentation.py` and `Reporter.export_html()` (escaped untrusted fields, zero LLM/network calls). |
| **Phase 25 `ailook-eval-v1` Reference Harness** | Evaluation | **Implemented · Tested (Scripted)** | Verifies metric formulas, denominators, and `MODE_E_EXTERNAL_PLATFORM = UNAVAILABLE`; **not** live AI or general detection accuracy. |
| **Unified ML/RAG/LLM Fixture Benchmark** | Evaluation | **Unavailable** | Shown honestly as `UNAVAILABLE` in Benchmark Center pending advisory AI integration. |
| **Docker Lab (`lab/docker-compose.yml`)** | Lab Infra | **Implemented (Unmodified)** | Two-network loopback-isolated lab preserved untouched; no assessments or HTTP probes executed against lab services. |
| **Project `LICENSE` / `NOTICE` / SBOM** | Governance | **Planned (Pending Team Decision)** | No `LICENSE` file in repository root; reported honestly in AI Control Center. |

---

## 2. Change Log (`integration/product-platform-ui`)

- **Added `api/ai_control.py`:** Runtime preset catalog (`fastest`, `balanced`, `highest_accuracy`), secret-free serving snapshot, and 15 honest component status rows reflecting actual primary-build state.
- **Added `reporting/report_presentation.py`:** Pure stdlib bilingual (`en` | `ar`) deterministic report generator with honest provenance and skipped-provider attempts.
- **Extended `reporting/reporter.py`:** Added `Reporter.export_html()` with strict HTML escaping; preserved `export_scan_result`, `export_json`, `export_csv` (9 cols), and `export_sarif` unchanged.
- **Extended `api/schemas.py`, `api/service.py`, `api/app.py`:** Added `ApplyPresetRequest`, `GenerateReportRequest`, `GET /api/v1/ai/control-center`, `POST /api/v1/ai/preset`, `GET /api/v1/ai/stack`, `GET /api/v1/findings/{finding_id}/enrichment`, `POST /api/v1/reports/generate`, and `format=html` export. Preserved `api/security.py` and all existing routes.
- **Added `website/src/components/EnrichmentPanel.tsx`:** Displays persisted advisory enrichment (ML, untrusted RAG citations, lookup, provenance) or honest unavailable notice when absent.
- **Extended `website/src/lib/types.ts`, `website/src/lib/api.ts`, `AIOrchestrationPage.tsx`, `FindingsEvidencePage.tsx`, `ReportsHistoryPage.tsx`, `BenchmarkCenterPage.tsx`, `vitest.config.ts`:** Integrated AI Control Center presets, component honesty badges, read-only AI stack status, finding enrichment drawer panel, bilingual EN/AR report & provenance UI, HTML export link, and benchmark disclosure card.
- **Added `tests/test_product_platform_contracts.py` & `website/src/__tests__/ai-control-center.test.tsx`; updated `website/src/__tests__/app.test.tsx`:** Non-scanning contract and UI tests.
- **Reconciled docs:** Added `docs/product-status.md`, updated [docs/web-platform-architecture.md](web-platform-architecture.md) and [README.md](../README.md).
