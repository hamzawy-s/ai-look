# Adapter 2 Current State Audit

**Audit Date:** 2026-12-25  
**Repository:** `https://github.com/hamzawy-s/ai-look.git`  
**Active Workspace:** `D:\AI Look`  
**Authoritative Baseline Branch/Commit:** `main` at `f938c9d1124e76ffef77b3c47c1972bd63a7fdf4` (Phase 0–6 merged)

---

## 1. Executive Summary

AI Look is an **AI-augmented, lifecycle-wide web application security assessment platform** built around one authoritative Core Engine (`core_engine.py`) and three lifecycle-separated adapters:

- **Adapter 1 (`adapters/adapter1/`)** — Pre-deployment SAST, SCA/dependency analysis, and isolated sandbox execution (currently interface stubs on `main`; two open PRs exist on remote).
- **Adapter 2 (`adapters/adapter2/`)** — Authorized live web application and API penetration testing engine (Phases 0–6 accepted and merged on `main`).
- **Adapter 3 (`adapters/adapter3/`)** — Continuous post-deployment scheduling, cross-scan regression tracking, and client-side monitoring SDK (currently interface stubs; responsibilities remain strictly separate from Adapter 2).

Before this audit, the local directory `D:\AI Look` was a **non-Git Phase 4 snapshot** (`243 passed`), while Phases 5 and 6 had been developed in a separate Git checkout and merged to GitHub `main` (`f938c9d`). During Step 1 of this engineering assignment, Git was initialized non-destructively in `D:\AI Look`, the exact pre-sync Phase 4 snapshot was preserved on local branch `backup/local-phase4-snapshot` (`be15c00`), `main` was checked out tracking `origin/main` (`f938c9d`), `playwright==1.65.2` was installed into `.venv`, and the full Phase 6 baseline (`319 passed`, Chromium `159.0.8154.6`) was reproduced cleanly before starting Phase 7 on `phase7/asset-exploration-ledger`.

---

## 2. Git State & Baseline Verification

### 2.1 Pre-Sync Local Workspace (`D:\AI Look`)

| Check | Result |
|---|---|
| `.git` directory present | **No** (`fatal: not a git repository`) |
| Python runtime | Python `3.10.11` (system and `.venv`) |
| Pre-sync `playwright` in `.venv` | **Not installed** (`ModuleNotFoundError: No module named 'playwright'`) |
| Pre-sync `%LOCALAPPDATA%\ms-playwright` | Cached `chromium-1255`, `chromium_headless_shell-1255`, `ffmpeg-1013`, `winldd-1007` |
| Protected file `report_candidate-identity.json` | **Absent** before test run; generated as an untracked artifact during Phase 5 test execution and **preserved untouched** |
| Pre-sync `compileall` | Exit `0` |
| Pre-sync `pytest tests/ -v` | **`243 passed in 4.22s`** (0 failed, 0 skipped, 0 warnings) |
| Blob comparison vs. remote Phase 4 (`6f5912a`) | 62 of 66 local files matched; `.gitignore` differed by 1 trailing newline; `adapters/adapter2/waf.py`, `tests/test_framework.py`, and `tests/test_waf.py` differed **only** in blank-line whitespace; `report_scan_1.json`–`report_scan_4.json` were missing locally |

The pre-sync snapshot is preserved on local branch `backup/local-phase4-snapshot` at commit `be15c00` (parent `6f5912aa2ae7fbc291afcb214a2560ce3c984961`), with `git diff -w` confirming zero semantic code differences against Phase 4.

### 2.2 Remote Repository Graph (`origin`)

| Ref / PR | Commit SHA | Date (UTC) | Status | Summary |
|---|---|---|---|---|
| `b60b92f` | `b60b92f` | `2026-11-11` | Merged | Initial commit |
| `1a9edf1` | `1a9edf1` | `2026-11-11` | Merged | Upload AI Look project |
| `origin/codex/phase4-sync-readme` (PR #1) | `6f5912a` → merge `e851aa2` | `2026-11-17T13:20:23Z` | Merged | Phase 4 synchronization and README upgrade |
| `origin/phase5/sqli-verification` (PR #2) | `40325f9`, `d8d270e` → merge `dbac55f` | `2026-11-17T17:43:29Z` | Merged | Safe SQL injection verification |
| `origin/phase6/reflected-xss-verification` (PR #3) | `4f53680`, `beec866` → merge `f938c9d` | `2026-11-17T20:37:16Z` | Merged | Safe reflected XSS verification (`origin/main` HEAD) |
| `origin/feature/adapter1-sast` (PR #4) | `c87d2ef` | Open | Unmerged | Semgrep-based SAST scanner (Adapter 1) |
| `origin/feature/adapter1-file-upload` (PR #5) | `3238e40` | Open | Unmerged | Adapter 1 file upload analysis |
| Git tags | *(none)* | — | — | Zero tags on remote |

### 2.3 Post-Sync Baseline on `main` (`f938c9d`)

| Check | Result |
|---|---|
| Active branch / commit | `main` at `f938c9d1124e76ffef77b3c47c1972bd63a7fdf4` |
| `requirements-dev.txt` installed in `.venv` | Yes (`playwright==1.65.2`, `greenlet==3.5.6`, `httpx==0.28.1`, `httpcore==1.0.9`, `pydantic==2.14.3`, `aiosqlite==0.22.1`, `pytest==9.2.0`, `pytest-asyncio==1.5.0`) |
| Chromium headless launch check | `chromium=159.0.8154.6`, exit `0` |
| `python -m compileall -q core_engine.py adapters reporting tests` | Exit `0` |
| `python -m pytest tests/ -q` | **`319 passed in 65.43s`** (0 failed, 0 skipped, 0 warnings) |
| Working branch created for Phase 7 | `phase7/asset-exploration-ledger` (branched from `f938c9d`) |

---

## 3. Implemented Phases (0–6)

| Phase | Title | Status on `main` | Key Modules |
|---|---|---|---|
| Phase 0 | Core Lifecycle Foundation | Accepted | `core_engine.py` (`Finding`, `DeduplicationEngine`, `RiskScoringEngine`, `DatabaseManager`, `FindingsPipeline`, `ObservationStatus`) |
| Phase 1 | Adapter Contract & Coverage | Accepted | `adapters/adapter2/models.py`, `base.py`, `coverage.py` |
| Phase 2 | Strict Scope Engine | Accepted | `adapters/adapter2/scope.py`, `context.py` |
| Phase 3 | Canonical RequestEngine | Accepted | `adapters/adapter2/request.py`, `adapters/shared/request.py` |
| Phase 4 | Unified Execution & Orchestration | Accepted | `adapters/adapter2/budget.py`, `framework.py`, `redaction.py`, `orchestrator.py`, `waf.py`, `backend.py`, `reporting/reporter.py` |
| Phase 5 | Safe SQL Injection Verification | Accepted (PR #2) | `adapters/adapter2/sqli.py` (`scan_parameter_safe`), `adapters/adapter2/sqli_verification.py` (`SQLiVerifier`), `orchestrator.py` (`assess_sqli`) |
| Phase 6 | Safe Reflected XSS Verification | Accepted (PR #3) | `adapters/adapter2/xss.py` (`scan_parameter_safe`), `adapters/adapter2/xss_verification.py` (`XSSVerifier`), `orchestrator.py` (`assess_xss`) |

---

## 4. Module-by-Module Map

| Path | Responsibility | Current State |
|---|---|---|
| `core_engine.py` | Authoritative `Finding` model, SHA-256 `DeduplicationEngine`, `RiskScoringEngine`, `AIAnalysisLayer`, `DatabaseManager` (SQLite lifecycle), `FindingsPipeline`, `ReportingEngine` | **Protected** — stable Phases 0–6 contract |
| `adapters/adapter2/models.py` | `TestOutcome`, `EXECUTED_OUTCOMES`, `CoverageRecord`, `ScopeEngineProtocol`, `AdapterContext` (includes `budget_manager`) | Active contract |
| `adapters/adapter2/context.py` | `create_context()` using `_DEFAULT` sentinel to distinguish omitted scope (deny-all) from explicit `None` | Active contract |
| `adapters/adapter2/base.py` | Phase 1 `BaseAdapter` abstract base class | Unused by Phase 4–6 detectors (see §5) |
| `adapters/adapter2/scope.py` | Strict fail-closed `ScopeEngine` (scheme, host, port, path traversal/encoding, userinfo rejection, `validate_ip`) | **Protected** — fail-closed boundary |
| `adapters/adapter2/request.py` | `RequestConfig`, `RequestResult`, `RequestEngine` (single-hop DNS resolution + IP pinning, TLS SNI/verification, manual redirect authorization, credential stripping, bounded raw+decoded streaming, per-call `follow_redirects` override, `trust_env=False`) | **Protected** — canonical transport |
| `adapters/adapter2/budget.py` | Thread-safe atomic `BudgetManager` (per-scan/per-origin reservations, canonical `target_origin`, shared `asyncio.Semaphore` per scan) | Active contract |
| `adapters/adapter2/redaction.py` | `configure_secrets`, `redact_headers`, `redact_url`, `sanitize_snippet` | Active contract (module-global secret tuple) |
| `adapters/adapter2/framework.py` | `Payload`, `TestRequest` (per-call `follow_redirects`), `TestResponse`, `Evidence`, `DetectionCandidate`, `AttemptStatus`, `RequestOutcome`, `AdapterScanResult`, `BaseVulnerabilityAdapter.execute_request()` | Active canonical execution path |
| `adapters/adapter2/coverage.py` | `CoverageCollector` with precedence `PRESENT > INCONCLUSIVE > BLOCKED > ERROR > SKIPPED > ABSENT` | Active contract |
| `adapters/adapter2/orchestrator.py` | `AssessmentOrchestrator`, `AssessmentResult`, `add_result`, `assess_sqli`, `assess_xss`, `finalize`, deterministic promotion gates rejecting direct SQLi/XSS `Finding` injection | Active orchestration hub |
| `adapters/adapter2/sqli.py` & `sqli_verification.py` | Safe 9-request interleaved `AND` screening and `SQLiVerifier` (`repeated_boolean_differential_v1`) | Narrow GET-only numeric/bare-string grammar |
| `adapters/adapter2/xss.py` & `xss_verification.py` | Safe inert `AILOOKREFLECT` marker screening and single-use isolated Chromium `XSSVerifier` routing 100% of HTTP(S) through `RequestEngine`, blocking WebSockets/service workers/downloads/DNS fallback/redirects | Narrow GET-only unauthenticated HTML body text-node context |
| `adapters/adapter2/waf.py` | Harmless baseline/query-marker/header-marker WAF vendor observation | Active (informational) |
| `adapters/adapter2/backend.py` | Passive header-based `BackendFingerprinter` (zero network access) | Active (passive) |
| `adapters/adapter2/signatures.py` | `Signature`, `SignatureMatcher`, SQL/XSS/LFI/WAF regex/substring matchers | Active helper |
| `adapters/adapter2/ssrf.py`, `lfi.py`, `cmd.py` | Safe placeholder boundaries returning `TestOutcome.SKIPPED` with zero network requests | Unimplemented |
| `adapters/shared/request.py` | Compatibility facade `AsyncRequestCore` delegating to `RequestEngine` (zero secondary HTTP client) | Active compatibility shim |
| `adapters/shared/browser.py` & `js_intel.py` | Stub interfaces for future shared browser pooling and parser-backed JS extraction | Stub |
| `adapters/adapter1/{sast,deps,sandbox}.py` | Adapter 1 pre-deployment stubs on `main` (PR #4 and PR #5 open on remote) | Stub on `main` |
| `adapters/adapter3/{scheduler,regression}.py`, `sdk/monitoring.js` | Adapter 3 scheduling, regression, and browser SDK stubs | Stub (separate lifecycle) |
| `notification/event_bus.py` | Minimal in-process async `EventBus` | Stub |
| `reporting/reporter.py` | `Reporter` exporting JSON (`findings`, `candidates`, `coverage_records`, `verification_reports`, `xss_verification_reports`, `coverage_outcome`, `reason`, `evidence_count`) and CSV | Active |
| `main.py` | Initializes Core `FindingsPipeline` only; **contains latent bug** on line 7 (`pipeline.db.connect()`) | Broken stub |
| `config.yaml` | Example defaults (`ai.enabled: false`, `http://127.0.0.1:8080/v1`, `model: local`, `max_concurrency: 3`) | Not loaded by `main.py` |

---

## 5. Architectural Risks, Duplications & Limitations

1. **Ephemeral Assessment State (Addressed in Phase 7):** Prior to Phase 7, `AssessmentOrchestrator` held all state in in-memory dictionaries for a single caller invocation, with no persistent session, asset inventory, hypothesis lifecycle, causal graph edges, or evidence integrity hashing.
2. **Dual Adapter Base Classes:** `adapters/adapter2/base.py` defines `BaseAdapter` (Phase 1), while all active Phase 4–6 detectors inherit `BaseVulnerabilityAdapter` from `adapters/adapter2/framework.py`. Keep both stable until a dedicated cleanup phase consolidates them safely.
3. **Hardcoded Single-Provider AI Layer:** `AIAnalysisLayer` in `core_engine.py` hardcodes `base_url="http://127.0.0.1:8080/v1"`, `model="local"`, `max_tokens=250`, with no provider registry, secret encryption, model routing, health checks, failover, or token/cost budget.
4. **CWD Side-Effect in Core Persistence:** `FindingsPipeline.process()` (`core_engine.py:679`) writes `report_{scan_id}.json` unconditionally into the current working directory. Tests must isolate CWD with `monkeypatch.chdir(tmp_path)`.
5. **Latent Entrypoint Bug:** `main.py:7` calls `await pipeline.db.connect()`, which raises `AttributeError` because `FindingsPipeline` defines `self.db_manager` (`core_engine.py:588`).
6. **Process-Global Redaction Secrets:** `adapters/adapter2/redaction.py` stores `_CONFIGURED_SECRETS` as a module global rather than a scan-scoped store.
7. **Narrow Verification Coverage:** SQLi verification supports only GET query parameters with conservative numeric or bare single-quoted string grammars against SQLite fixtures; XSS verification supports only unauthenticated GET query parameters reflected as a uniquely parsed HTML body text node. SSRF, LFI, CMDi, Stored XSS, DOM XSS, auth/session testing, IDOR/BOLA, CSRF, API/GraphQL, and retesting are not yet implemented.
8. **No Automated Scan Runner, Planner, Tool Registry, or CLI/API:** All Adapter 2 workflows are explicit caller-invoked methods on `AssessmentOrchestrator`.

---

## 6. Discrepancies Between Historical Documents and Actual State

| # | Discrepancy | Observed Fact |
|---|---|---|
| 1 | Local directory vs. GitHub `main` | `D:\AI Look` remained a non-Git Phase 4 snapshot (`243` tests) while Phases 5 and 6 were built in a separate checkout (`C:\Users\Hamza\Documents\Codex\...\ai-look`) and merged to GitHub `main` (`f938c9d`). |
| 2 | Phase 6 delivery statement vs. GitHub merge | `docs/phase6-audit.md` §9 (commit `beec866`, `2026-11-17T19:55:06Z`) says the branch was *"local to this branch; it was not pushed, merged, or opened as a pull request"*. Forty-two minutes later (`2026-11-17T20:37:16Z`), PR #3 merged `beec866` into `main` as `f938c9d`. |
| 3 | Stale `README.md` on remote `main` | The Testing paragraph still cites Phase 5's `294` total test count, and Current Limitations still says *"Browser verification and active SSRF, LFI, and command-injection verification remain deferred"*, even though Phase 6 browser verification for reflected HTML-body XSS is merged and passes (`319` total tests). |
| 4 | Tracked `report_scan_*.json` vs. `.gitignore` | `report_scan_1.json` through `report_scan_4.json` are committed on `main` even though `.gitignore` contains `report_scan_*.json`. They are preserved untouched. |
| 5 | `main.py` vs. `core_engine.py` | `README.md` states `main.py` initializes and closes the Core Engine, but `main.py:7` calls `pipeline.db.connect()` instead of `pipeline.db_manager.connect()`. |
