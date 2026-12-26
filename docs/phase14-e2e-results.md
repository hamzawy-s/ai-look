# Phase 14–17 — End-to-End Assessment & Verification Results

**Date:** 2026-12-26  
**Truthfulness Policy:** Executed results from local loopback HTTP fixtures, real headless Chromium, and mock AI providers are strictly separated from unstarted Docker lab containers and unconfigured live AI providers. No fabricated screenshots or simulated Docker outputs appear in this document.

---

## Section A — Docker Lab Targets (Actual Container Deployment Status)

**Host Status:** `BLOCKED_ON_HOST_UAC_AND_WSL2_REBOOT`  
**Reason:** Measured on Windows 11 Pro `10.0.26300`: `IS_ADMIN=False`, `HypervisorPresent=False`, WSL2 not installed, Docker Desktop / Docker CLI / `winget` absent, `C:` only `7.95 GB` free (`D:` has `84.44 GB` free — WSL2 vhdx must target `D:\Docker\wsl`). Zero containers were started on this host.

| Application | Container | Image | Port | Health | Assessment | Vulnerability family | Ground truth | Result | Evidence | Retest |
|---|---|---|---:|---|---|---|---|---|---|---|
| OWASP Juice Shop (Config A, direct) | `ailook-juice-shop` | `bkimminich/juice-shop:v17.1.1` | `127.0.0.1:13000` | NOT_STARTED (host blocker) | `lab/run-docker-e2e.ps1` (`juice-shop-direct`) | Web / SQLi / XSS / Exposure | Expected vulnerable | `NOT_EXECUTED` | Pending Docker/WSL2 setup | Pending |
| ModSecurity CRS (Config B, WAF) | `ailook-waf-proxy` | `owasp/modsecurity-crs:4.8.0-nginx-202411180111` | `127.0.0.1:19000` | NOT_STARTED (host blocker) | `lab/run-docker-e2e.ps1` (`juice-shop-waf`) | WAF Config A vs B | Expected WAF blocking | `NOT_EXECUTED` | Pending Docker/WSL2 setup | Pending |
| OWASP WebGoat | `ailook-webgoat` | `webgoat/webgoat:v2023.8` | `127.0.0.1:18080` | NOT_STARTED (host blocker) | `lab/run-docker-e2e.ps1` (`webgoat`) | Web / Injection / Auth | Expected vulnerable | `NOT_EXECUTED` | Pending Docker/WSL2 setup | Pending |
| DVWA | `ailook-dvwa` | `vulnerables/web-dvwa:1.10.1` | `127.0.0.1:18081` | NOT_STARTED (host blocker) | `lab/run-docker-e2e.ps1` (`dvwa`) | SQLi / XSS / LFI / CMDi | Expected vulnerable | `NOT_EXECUTED` | Pending Docker/WSL2 setup | Pending |
| OWASP crAPI (`--profile crapi`) | `ailook-crapi-web` (+ identity/community/workshop/postgres/mongo/mailhog) | `crapi/crapi-web:v1.0.0` | `127.0.0.1:18888` | NOT_STARTED (host blocker) | `lab/run-docker-e2e.ps1 -IncludeCrapi` | API / BOLA / BFLA / Exposure | Expected vulnerable | `NOT_EXECUTED` | Pending Docker/WSL2 setup | Pending |

---

## Section B — Executed In-Process Loopback HTTP + Real Headless Chromium Results

### B.1 Phase 17 Full-Pipeline CLI Assess & Retest (`tests/test_phase17_full_pipeline_cli_retest.py`)

**Exact commands executed by real subprocesses:**
```text
python main.py assess --scope-file <tmp>/scope.json --target http://127.0.0.1:<port>/portal --project-id p17-e2e --db-path <tmp>/p17.sqlite --output-json <tmp>/assess.json --output-csv <tmp>/assess.csv --output-sarif <tmp>/assess.sarif.json --check-exposures --enable-lab-fixtures --allow-private-ips --max-cycles 4
python main.py retest --scope-file <tmp>/scope.json --target http://127.0.0.1:<port>/portal --project-id p17-e2e --db-path <tmp>/p17.sqlite --enable-lab-fixtures --allow-private-ips --output-json <tmp>/retest.json --output-csv <tmp>/retest.csv --output-sarif <tmp>/retest.sarif.json
```

**Actual stdout summaries captured (`2 passed in 8.23s`):**
```json
PHASE17_ASSESS_SUMMARY={"scan_id": "scan-068c1116", "project_id": "p17-e2e", "assets": 34, "findings": 22, "candidates": 1, "tools_registered": 24, "planner_cycles": 4, "worker_traces": 62, "stop_reason": "MAX_TURNS_REACHED", "requests_used": 112, "coverage_outcome": "PRESENT"}
PHASE17_RETEST_SUMMARY={"scan_id": "retest-22a3f5ef", "present": 0, "fixed": 22, "reopened": 0, "uncertain": 0}
```

| Application | Container | Image | Port | Health | Assessment | Vulnerability family | Ground truth | Result | Evidence | Retest |
|---|---|---|---|---:|---|---|---|---|---|---|
| Mutable Lab Portal (Loopback Fixture) | N/A (in-process) | Python `ThreadingHTTPServer` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess` (24 tools, 4 cycles, 62 traces) | `SQL_INJECTION` (`/search?id=1`) | Vulnerable -> Fixed | `CONFIRMED` (`PRESENT`) | JSON/CSV/SARIF (`AILOOK-SQL_INJECTION`) | `FIXED` (`ABSENT`) |
| Mutable Lab Portal (Loopback Fixture) | N/A (in-process) | Python + Headless Chromium `159.0.8154.6` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess` | `XSS` (`/track?q=hello`) | Vulnerable -> Fixed | `CONFIRMED` (`PRESENT`) | Browser proof token SHA-256 | `FIXED` (`ABSENT`) |
| Mutable Lab Portal (Loopback Fixture) | N/A (in-process) | Python `ThreadingHTTPServer` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess` | `OPEN_REDIRECT` (`/go?next=/home`) | Vulnerable -> Fixed | `CONFIRMED` (`PRESENT`) | SARIF `AILOOK-OPEN_REDIRECT` | `FIXED` (`ABSENT`) |
| Mutable Lab Portal (Loopback Fixture) | N/A (in-process) | Python regex simulation (zero OS shell) | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess --enable-lab-fixtures` | `COMMAND_INJECTION` (`/cmd?host=127.0.0.1`) | Vulnerable -> Fixed | `CONFIRMED` (`PRESENT`) | Split-nonce `printf` SHA-256 (`AILOOK-COMMAND_INJECTION`) | `FIXED` (`ABSENT`) |
| Mutable Lab Portal (Loopback Fixture) | N/A (in-process) | Python `ThreadingHTTPServer` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess` | `CORS_MISCONFIGURATION` (`/api/cors`) | Vulnerable -> Fixed | `CONFIRMED` (`PRESENT`) | 2-round credentialed reflection | `FIXED` (`ABSENT`) |
| Mutable Lab Portal (Loopback Fixture) | N/A (in-process) | Python `ThreadingHTTPServer` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess` | `GRAPHQL_INTROSPECTION_EXPOSED` (`/graphql`) | Vulnerable -> Fixed | `CONFIRMED` (`PRESENT`) | Schema digest + clean neg control | `FIXED` (`ABSENT`) |
| Mutable Lab Portal (Loopback Fixture) | N/A (in-process) | Python `ThreadingHTTPServer` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess --check-exposures` | `EXPOSED_SYNTHETIC_CREDENTIAL` (`/debug/config`) | Vulnerable -> Fixed | `CONFIRMED` (`PRESENT`), canary redacted | Zero raw canary in stdout/JSON/CSV/SARIF | `FIXED` (`ABSENT`) |
| Mutable Lab Portal (Loopback Fixture) | N/A (in-process) | Python `ThreadingHTTPServer` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess` | `SECURITY_MISCONFIGURATION` (headers) | Missing CSP/XCTO -> Fixed | `CONFIRMED` (`PRESENT`) | Missing header proof | `FIXED` (`ABSENT`) |
| Mutable Lab Portal (Safe Controls) | N/A (in-process) | Python `ThreadingHTTPServer` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess` | `/safe-search`, `/safe-cmd` (reflection-only) | Safe | `REJECTED` (0 false positives) | No injection finding promoted | N/A |
| SARIF Source Hints Test | N/A (in-process) | Python `ThreadingHTTPServer` | `127.0.0.1:<ephemeral>` | Healthy | `main.py assess --source-hints` | `SSTI` hint + out-of-scope hint | Untrusted SAST hint | Hypothesis seeded, OOS skipped, 0 promoted | `nodes_by_kind.HYPOTHESIS >= 1` | N/A |

### B.2 Phase 13 Multi-Target & WAF Comparative Benchmarks (Verified on `main`)

- **Target 1 (E-Commerce Portal, real Chromium):** `discovered_assets=26`, `enumerated_endpoints=9`, `tested_families=7`, `verified_findings=5` (`SQL_INJECTION`, `XSS`, `DOM_XSS`, `EXPOSED_API_DOCUMENTATION`, `EXPOSED_SYNTHETIC_CREDENTIAL`), `rejected_candidates=1`, `inconclusive_checks=4`, `blocked_operations=0`, `request_consumption=39`, `ai_token_consumption=370` (mock `ModelRouter`), `duration_ms=4625.0`, `precision=1.0`, `recall=1.0`.
- **Target 2 (Multi-Tenant REST/GraphQL API):** `discovered_assets=15`, `enumerated_endpoints=7`, `tested_families=4`, `verified_findings=5` (`BOLA`, `BFLA`, `GRAPHQL_INTROSPECTION_EXPOSED`, `MASS_ASSIGNMENT`, `CORS_MISCONFIGURATION`), `rejected_candidates=1`, `inconclusive_checks=0`, `blocked_operations=0`, `request_consumption=30`, `duration_ms=3266.0`, `precision=1.0`, `recall=1.0`.
- **Target 3 (WAF Config A vs Config B, `ailook-waf-lab-v1`, 12 cases):** `waf_detections=8`, `waf_false_positives=0`, `waf_false_negatives=1`, `detection_accuracy=0.9167`, `waf_log_completeness=1.0`, `normalization_gaps=["norm-sqli-lowercase"]`, `rule_ids_observed=["942100","941100","930110","PROXY-900001","RATE-900010"]`.

---

## Section C — Execution Modality Classification

| Modality | Status | Notes |
|---|---|---|
| Unit tests | EXECUTED & PASSING | Core lifecycle, scope, budget, taxonomy, planner, router, secrets, retest |
| Synthetic fixtures | EXECUTED & PASSING | Loopback-gated `SSRF`, `LFI`, `PATH_TRAVERSAL`, `COMMAND_INJECTION` (regex `printf` simulation) |
| In-process HTTP loopback servers | EXECUTED & PASSING | Full Phase 5–17 integration + CLI subprocess `assess` / `retest` |
| Real headless Chromium (`159.0.8154.6`) | EXECUTED & PASSING | Phase 6 reflected XSS, Phase 11 extended XSS/DOM, Phase 13 & Phase 17 CLI |
| Mock AI Provider (`ModelRouter`) | EXECUTED & PASSING | Local OpenAI-compatible/Anthropic/Gemini/Ollama mock HTTP endpoints |
| Live external AI Provider | NOT CONFIGURED | No external provider API keys configured in repo/environment |
| Actual Docker containers | BLOCKED_ON_HOST_UAC_AND_WSL2_REBOOT | Validated Compose manifests ready; requires admin WSL2 + reboot + Docker Desktop on `D:\Docker\wsl` |
