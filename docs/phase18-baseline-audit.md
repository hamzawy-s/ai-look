# Phase 18 — Baseline Audit (2026-12-26)

Execution modality: host-native inspection + real Docker containers + pytest subprocess. No changes made during audit collection except this document.

## Repository state
- Branch: `main`; HEAD `39f5d43 Merge pull request #16 from hamzawy-s/phase17/end-to-end-orchestration-and-retest` (matches the verified commit in the assignment; `d74e04b` is the Phase 17 implementation commit).
- Remote: `origin https://github.com/hamzawy-s/ai-look.git`.
- `gh` (GitHub CLI) is **not installed** on this host (`Get-Command gh` fails), so PR creation via CLI is unavailable unless credentials/API access are arranged; branch/commit/push capability is tested separately and any limitation is reported, not hidden.
- Uncommitted tracked modifications (6 files, preserved — the completed Phase 14 Docker execution work): `docs/phase14-audit.md`, `docs/phase14-e2e-results.md`, `docs/phase14-vulnerability-coverage-matrix.md`, `lab/README.md`, `lab/docker-compose.yml`, `lab/waf/default.conf.template` (`git diff --stat` at audit: 6 files, 120 insertions, 58 deletions).
- Untracked: `artifacts/` (Docker E2E evidence, see below) and `report_candidate-identity.json` (pre-existing protected local file, must stay untracked/unmodified).

## Test suite baseline
- Command: `.venv\Scripts\python.exe -m pytest tests/ -q` → **356 passed, 1 error in 121.46s** (exit 1).
- The single error (`tests/test_phase0_core.py::test_fingerprint_backward_compatible`, teardown-phase `OSError`/Proactor loop issue under full-suite load with the Docker lab consuming host memory) **passes when rerun in isolation** (`1 passed in 0.24s`). Recorded as a transient environment/load error, not a code regression; final closure reruns the suite.
- Phase 17 docs previously recorded `357 passed in 112.59s` on an unloaded host.

## Docker environment (verified at audit)
- Docker Desktop 4.103.0, Engine 29.10.2, Compose v5.8.1, WSL2 backend, data root `D:\Docker\wsl`.
- All 11 lab containers `Up (healthy)`: juice-shop (127.0.0.1:13000), waf-proxy (127.0.0.1:19000), webgoat (127.0.0.1:18080), dvwa (127.0.0.1:18081), crapi-web (127.0.0.1:18888) + crapi-identity/community/workshop/postgres/mongodb/mailhog (no published host ports).
- Networks: `lab_ailook_lab_loopback` (bridge, `Internal=False`, only port-publishing services), `lab_ailook_lab_internal` (bridge, `Internal=True`, juice/waf/crapi-web + all backends/DBs). Host bindings re-verified `127.0.0.1`-only.
- Disk: `D:` 70.03 GB free; `C:` 2.95 GB free (host `pagefile.sys` 9.48 GB grew under lab load; Docker data VHDX is on D:). No destructive Docker operations performed or planned.
- Pre-existing unrelated data preserved: images `mariadb:10.4`, `mysql:5.7`, `vulnerables/web-dvwa:latest`; volumes `ares-lab_*` (3) untouched.

## Scope configuration
`lab/lab-scope.json`: hosts `[127.0.0.1]`, schemes `[http]`, ports `[13000,18080,18081,18888,19000]`, methods GET/POST, types WEB/API/WAF_LAB/LAB_FIXTURE, budget 200/target, concurrency 3, authorization_reference `LOCAL-DOCKER-LAB-PHASE14`. Unchanged in Phase 18 (a CMDi-fixture port will require an explicit scoped addition, documented when added).

## Existing E2E artifacts (historical evidence — preserved, not overwritten)
`artifacts/docker-e2e/` (untracked by design): for each of juice-shop-direct, juice-shop-waf, webgoat, dvwa, crapi — `.json`, `.csv`, `.sarif.json`, `.sqlite`; plus `artifacts/docker-e2e-console.log`. `.gitignore` already excludes `*.sqlite`, `*.log`, `report_scan_*.json`; `artifacts/` itself is untracked (Phase 18 writes to `artifacts/phase18/`).

## Counting discrepancy reconciled (28 vs 27)
Juice Shop direct artifact (`juice-shop-direct.json`, scan-1fe12920) findings by type: `SECURITY_MISCONFIGURATION` ×22 + `EXPOSED_API_DOCUMENTATION` ×2 (`/openapi.json`, `/swagger.json`) + `EXPOSED_CONFIG_FILE` ×1 + `EXPOSED_DEBUG_INFO` ×1 + `EXPOSED_BACKUP_ARTIFACT` ×1 + `EXPOSED_REPO_REFERENCE` ×1 = **28**. The prior narrative breakdown ("22 headers and 5 exposures") undercounted exposures by one (6 exposure findings exist). The artifact is correct; the prose shorthand was wrong. Artifacts are unaltered.

## Baseline architecture facts for Phase 18 design
- `ToolRegistry.invoke` enforces registration, worker role, strict Pydantic input, fail-closed scope per target, budget, and ApprovalGate before any handler runs (`adapters/adapter2/tool_registry.py`).
- `BaseVulnerabilityAdapter.execute_request` is the sole adapter request path (scope → BudgetManager reserve → `RequestEngine.send_request`); WAF-block detection, budget/scope failure states preserved.
- `SessionVault` (`auth_session.py`) already provides encrypted, origin+scope-gated session headers (`headers_for_request`), but the CLI `assess` command exposes **no** authenticated-session option — Phase 18 adds a governed wrapper (canonical engine remains authoritative inside).
- `ExposureAssessor` confirms exposures on HTTP 200 across 2 fetches with **no content-signature/SPA-fallback check** — the Phase 18 false-positive investigation target.
- No general-purpose Linux distro exists (`wsl -l -v` shows only `docker-desktop`, Docker's internal distribution — not to be modified); see `phase18-linux-security-tool-inventory.md`.
