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

## 5a. Docker Execution Addendum — 2026-12-26 (actual run, supersedes §5 item 1 for execution status)

Docker Desktop 4.103.0 / Engine 29.10.2 / Compose v5.8.1 was installed (per-machine, WSL2, data root `D:\Docker\wsl`) and the lab was executed for real. `docker compose config --quiet` passed (default + crAPI profile); all published ports verified bound to `127.0.0.1` only; crAPI postgres/mongo/backends verified with empty `HostConfig.PortBindings` on the `internal: true` network only. Deployment followed the documented scripts in stages (Juice Shop + ModSecurity CRS WAF → WebGoat + DVWA → crAPI optional profile), ending with `lab/setup.ps1 -IncludeCrapi` exit 0 and all 11 containers `healthy`.

**Root-caused Compose fixes applied during deployment** (each from container logs; only the affected service restarted): non-existent pinned tags corrected (`owasp/modsecurity-crs:...-202411180111` → `4.8.0-nginx-202411071011`; `vulnerables/web-dvwa:1.10.1` → `:latest`; crAPI `:v1.0.0` → consistent `1.1.6-rc8` set); Juice Shop healthcheck → `/nodejs/bin/node`; WAF `waf_logs` volume + file-log directives removed (nginx uid 101 permission failure on shadowed `/var/log/nginx`); DVWA healthcheck → PHP fetch (no curl in image, Compose `$$` escaping); crAPI env alignment the rc8 images require (`SERVER_PORT`, `TLS_ENABLED`, `JWT_SECRET`, `SMTP_*` block, workshop `SECRET_KEY`/`API_GATEWAY_URL`, Mongo credentials + authenticated Mongo root user created in-place in the fresh lab volume, `/app/health.sh` healthchecks, crAPI-web OpenResty `*_SERVICE` env with chatbot placeholder upstream).

**Real Docker E2E results** (`lab/run-docker-e2e.ps1 -IncludeCrapi`, artifacts in `artifacts/docker-e2e/` + `artifacts/docker-e2e-console.log`; these are Docker results, distinct from the Section B fixture/Chromium results in `phase14-e2e-results.md`): Juice Shop direct — 28 OPEN findings, 58 requests, scan-1fe12920; Juice Shop via WAF — 22 OPEN, 48 requests, scan-ecc0e2a9, with `.env.example`/`app.bak` exposure findings turned ABSENT by the WAF (coverage ABSENT×2); WebGoat — 3 OPEN (headers), 6 requests, scan-fe7d1ea7; DVWA — 1 OPEN (headers), 2 requests, scan-0d072534; crAPI — 14 OPEN, 30 requests, scan-092ddc17. Candidates promoted: **0 in every target** (scope budget 200/target was not exhausted). Manual canary differential: SQL/XSS canaries and `/internal/` return 200 direct → 403 behind ModSecurity (rules 990100/990101 + PROXY-900001); the path-segment canary returns 200 both ways because rule 990102 matches only `ARGS|REQUEST_BODY` — recorded as a rule-scope gap, not a pass.

**Limitations of the executed run (honest):** assessments were unauthenticated per the documented script — DVWA/WebGoat injection lessons and crAPI BOLA/BFLA require authenticated sessions and were not exercised (inconclusive-by-auth, not "safe"); Juice/crAPI exposure evidence is subject to SPA-fallback HTTP 200 caveats; SKIPPED coverage (12/target on Juice/crAPI) is SQLi/XSS grammar-gated probe paths with no request sent; XSS verification reports are NOT_TESTED where no candidate was promoted. No live external AI provider was configured or used (`main.py` constructs the pipeline with `enable_ai=False`). Existing unrelated Docker data (pre-existing images/volumes) was preserved; no prune/unregister/volume removal was performed. Host note: `C:` free fell to 3.5 GB during the run due to `pagefile.sys` growth (9.48 GB) under memory pressure — Docker data remains on `D:\Docker\wsl` (VHDX 8.77 GB).

---

## 5. Known Limitations & Blockers

1. **Docker Lab Host Blocker:** Installing Docker Desktop / WSL2 and launching real containers (`juice-shop`, `waf-proxy`, `webgoat`, `dvwa`, `crapi`) requires administrator elevation (`IS_ADMIN=False`), enabling `VirtualMachinePlatform` + reboot (`HypervisorPresent=False`), and directing WSL2 vhdx storage to `D:\Docker\wsl` (`C:` has `7.95 GB` free vs `D:` `84.44 GB`).
2. **Design Exclusions (`BLOCKED_BY_DESIGN`):** `SESSION_MANAGEMENT_WEAKNESS` (cookie flags redacted by protected `request.py`), `WEAK_TLS_CONFIGURATION` (strict TLS enforced by protected `request.py`), and active `SSTI`/`XXE` probes (accepted as untrusted `SourceHintBundle` hypotheses only).
3. **Live External AI Providers:** Not configured in this environment; routing/failover/token accounting were tested against local mock HTTP endpoints.
4. **CLI Authz Matrix:** `authz.matrix` is registered in the 24-tool registry but requires explicit `AuthzEndpointSpec` entries / multi-role session vault configuration (not auto-guessed from unauthenticated crawling).
