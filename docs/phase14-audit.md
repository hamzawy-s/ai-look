# Phases 14–17 — Engineering, Security & Delivery Audit

**Date:** 2026-12-26  
**Repository:** `https://github.com/hamzawy-s/ai-look`  
**Base Commit (end of Phase 13):** `cdd51d38d8b62144e678e44d52bdea056bb11054` (`350 passed`)  
**Current Branch:** `phase17/end-to-end-orchestration-and-retest` (PR #16 targeting `main`)

---

## 1. Branch & PR Sequence

| Phase | Branch | Impl Commit | PR | Merge Commit SHA | Full Suite |
|---|---|---|---|---|---|
| Phase 14 — Docker Lab Manifests & Env Audit | `phase14/docker-lab-deployment` | `48db6e8` | https://github.com/hamzawy-s/ai-look/pull/13 | `7fb1e4bc69e51660e3648d7fb09a7efba49df174` | `350` baseline + `2` manifest (`0.27s`) |
| Phase 15 — Taxonomy & Coverage Completion | `phase15/vulnerability-coverage-completion` | `63c6de0` | https://github.com/hamzawy-s/ai-look/pull/14 | `4374c476cd37062713d0a3bda9cfc0f38e4f7107` | `354 passed` (`101.17s`) |
| Phase 16 — Safe Command Injection Chain | `phase16/command-injection-integration` | `eb686a7` | https://github.com/hamzawy-s/ai-look/pull/15 | `b701b78d08bc570f57291db084fad278a94b5f83` | `355 passed` (`101.48s`) |
| Phase 17 — Unified CLI Pipeline & Retest Wiring | `phase17/end-to-end-orchestration-and-retest` | *(this PR)* | PR #16 (pending merge) | *(pending merge)* | **`357 passed`** (`112.59s`) |

*(Note: `hamzawy-s/ai-look` has `0` GitHub Actions workflows configured; checks cannot run remotely and are reported honestly.)*

---

## 2. Phase 17 Architecture & Files

### Files Added
- `adapters/adapter2/pipeline_runner.py` — `build_default_tool_registry()` registering all 24 governed capabilities + `Adapter2PipelineRunner` composing `AssessmentOrchestrator`, `AutonomousPlanner`, `ToolRegistry`, `ApprovalGate`, `WorkerCoordinator`, and optional `SourceHintBundle`.
- `tests/test_phase17_full_pipeline_cli_retest.py` — Real `main.py assess` and `main.py retest` subprocess E2E suite against a mutable in-process loopback HTTP fixture (zero OS shell calls) plus SARIF `--source-hints` test.
- `docs/phase14-e2e-results.md` — Part 8 E2E results separating blocked Docker lab targets from executed loopback HTTP + Chromium + WAF runs.
- `docs/phase14-audit.md` — This audit document.

### Files Modified
- `adapters/adapter2/planner.py` — Added `enable_lab_fixtures` and `check_exposures` options to `AutonomousPlanner` and expanded `_propose_offline()` to queue `exposure.assess`, `headers.assess`, `graphql.introspection`, `cors.assess`, `open_redirect.assess`, and loopback-gated `cmdi.assess`.
- `adapters/adapter2/retest.py` — Added `build_default_retest_runners(...)` covering 23 finding types with real deterministic verifiers. Fixed `_retest_xss()` to screen via `XSSDetector.scan_parameter_safe()` first (never passing empty-evidence candidates to `XSSVerifier`), mapping clean non-reflection and complete-telemetry `NOT_VERIFIED` to `REJECTED` so remediated XSS transitions to `FIXED`.
- `adapters/adapter2/cli.py` — Wired `assess` to `Adapter2PipelineRunner` (adding `--enable-lab-fixtures`, `--approve-tool`, `--source-hints`, `--max-cycles`) and `retest` to `build_default_retest_runners(...)` (adding `--seed-param`, `--enable-lab-fixtures`, `--allow-private-ips`, `--output-json`, `--output-csv`, `--output-sarif`).
- `docs/phase14-vulnerability-coverage-matrix.md` — Updated post-Phase-17 statuses across all 16 stages.
- `README.md` & `docs/adapter2-roadmap.md` — Updated badges, capabilities, CLI usage, test counts, and roadmap PR links.

---

## 3. Security Boundary Verification

- **Protected files unchanged vs `f938c9d`:** `git diff f938c9d1124e76ffef77b3c47c1972bd63a7fdf4 -- core_engine.py adapters/adapter2/scope.py adapters/adapter2/request.py` returned empty (`DIFF_EXIT=0`).
- **Protected local file preserved:** `report_candidate-identity.json` exists and remains untracked.
- **No secondary engine / no scope bypass:** `Adapter2PipelineRunner` delegates 100% of HTTP traffic through `AssessmentOrchestrator` -> `BaseVulnerabilityAdapter.execute_request()` -> `ScopeEngine` -> shared `BudgetManager` -> `RequestEngine`.
- **Safe lab gating preserved:** `COMMAND_INJECTION`, `SSRF`, `LOCAL_FILE_INCLUSION`, and `PATH_TRAVERSAL` remain hard-gated to `allow_lab_fixtures=True` / `allow_lab_cmdi=True` + loopback host + `LAB_FIXTURE` scope type.
- **Evidence redaction verified:** Raw synthetic canary (`AILOOK_CANARY_PHASE17_SECRET99`) did not appear in CLI stdout, JSON, CSV, or SARIF 2.1.0 output.
- **Untrusted source hints enforced:** `--source-hints` SARIF `SSTI` hint created an `OPEN` hypothesis in `ExplorationLedger`; out-of-scope hint (`http://evil.example/x`) was skipped; zero unverified findings were promoted.
- **Adapter separation preserved:** Adapter 1 remains pre-deployment analysis; Adapter 3 remains continuous scheduling/regression/monitoring SDK.

---

## 4. Verification Results

- **Compilation:** `.\.venv\Scripts\python.exe -m compileall -q core_engine.py adapters reporting tests main.py` -> exit `0`.
- **Phase 17 focused suite:** `.\.venv\Scripts\python.exe -m pytest tests/test_phase17_full_pipeline_cli_retest.py -v -s` -> **`2 passed in 8.23s`**
  - `PHASE17_ASSESS_SUMMARY={"scan_id": "scan-068c1116", "project_id": "p17-e2e", "assets": 34, "findings": 22, "candidates": 1, "tools_registered": 24, "planner_cycles": 4, "worker_traces": 62, "stop_reason": "MAX_TURNS_REACHED", "requests_used": 112, "coverage_outcome": "PRESENT"}`
  - `PHASE17_RETEST_SUMMARY={"scan_id": "retest-22a3f5ef", "present": 0, "fixed": 22, "reopened": 0, "uncertain": 0}`
- **Full regression suite:** `.\.venv\Scripts\python.exe -m pytest tests/ -q` -> **`357 passed in 112.59s (0:01:52)`** (`0` failed, `0` skipped, `0` warnings).

---

## 5. Known Limitations & Blockers

1. **Docker Lab Host Blocker:** Installing Docker Desktop / WSL2 and launching real containers (`juice-shop`, `waf-proxy`, `webgoat`, `dvwa`, `crapi`) requires administrator elevation (`IS_ADMIN=False`), enabling `VirtualMachinePlatform` + reboot (`HypervisorPresent=False`), and directing WSL2 vhdx storage to `D:\Docker\wsl` (`C:` has `7.95 GB` free vs `D:` `84.44 GB`).
2. **Design Exclusions (`BLOCKED_BY_DESIGN`):** `SESSION_MANAGEMENT_WEAKNESS` (cookie flags redacted by protected `request.py`), `WEAK_TLS_CONFIGURATION` (strict TLS enforced by protected `request.py`), and active `SSTI`/`XXE` probes (accepted as untrusted `SourceHintBundle` hypotheses only).
3. **Live External AI Providers:** Not configured in this environment; routing/failover/token accounting were tested against local mock HTTP endpoints.
4. **CLI Authz Matrix:** `authz.matrix` is registered in the 24-tool registry but requires explicit `AuthzEndpointSpec` entries / multi-role session vault configuration (not auto-guessed from unauthenticated crawling).
