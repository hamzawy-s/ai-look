# Phase 13 Audit — Unified CLI, SARIF 2.1.0 Export, Isolated Docker Lab Manifests & Level 3 Benchmarks

**Status: IMPLEMENTED AND VERIFIED (Branch `phase13/cli-sarif-lab-benchmarks`).**  
Validation: `3 passed in 11.02s` focused; **`350 passed in 102.26s`** full regression (`0` failed, `0` skipped, `0` warnings). Protected files unchanged vs `f938c9d`.

---

## 1. Purpose & Implementation

Phase 13 completes the Adapter 2 roadmap (Phases 7–13) by adding an operator-facing CLI, standards-compliant SARIF 2.1.0 output, reproducible isolated Docker Compose lab definitions, and live Level 3 multi-target + WAF comparative benchmarks:

- **`main.py`**: Fixed pre-existing `pipeline.db.connect()` bug to `pipeline.db_manager.connect()`. Delegates CLI invocations to `adapters.adapter2.cli.cli_main()` when arguments are supplied while preserving zero-arg Core initialization compatibility.
- **`adapters/adapter2/cli.py`**: Safe JSON/TOML/YAML `load_scope_policy_file()` and `assess` / `retest` subcommands requiring explicit `--scope-file`. Missing, unreadable, expired, or non-matching scope exits with code `2` and issues zero DNS/HTTP requests.
- **`reporting/sarif.py` & `reporting/reporter.py`**: `Reporter.export_sarif()` emitting SARIF 2.1.0 (`$schema: https://json.schemastore.org/sarif-2.1.0.json`). Only confirmed `ObservationStatus.PRESENT` Core Findings enter `runs[0].results`; unverified candidates and `ABSENT`/`NOT_TESTED` items are excluded, and URIs/snippets are redacted.
- **`lab/`**: Pinned, `127.0.0.1`-only Docker Compose lab manifests (`juice-shop:v17.1.1`, `modsecurity-crs:4.8.0-nginx-202411180111`, `webgoat:v2023.8`, `web-dvwa:1.10.1`, optional `crapi` profile), internal bridge network (`internal: true`), ModSecurity/CRS synthetic canary rules, `setup.ps1`, `teardown.ps1`, and `lab/README.md`. *(Docker CLI is not installed on this Windows host; these manifests are provided for Docker-enabled hosts, and were not executed as containers here.)*
- **`tests/realistic_lab_apps.py` & `tests/test_phase13_cli_sarif_e2e_benchmark.py`**: Level 3 live loopback multi-target + real headless Chromium (`159.0.8154.6`) + Config A vs Config B WAF benchmark suite, plus `main.py` smoke test, CLI fail-closed test, CLI subprocess E2E test, and SARIF 2.1.0 validation.

---

## 2. Level 3 Benchmark Results (`3 passed in 11.02s`)

| Metric | Target 1 (E-Commerce Portal) | Target 2 (Multi-Tenant REST/GraphQL API) |
|---|---|---|
| Discovered assets | `26` | `15` |
| Enumerated endpoints | `9` | `7` |
| Tested vulnerability families | `7` | `4` |
| Verified findings | `5` (`SQL_INJECTION`, `XSS`, `DOM_XSS`, `EXPOSED_API_DOCUMENTATION`, `EXPOSED_SYNTHETIC_CREDENTIAL`) | `5` (`BOLA`, `BFLA`, `GRAPHQL_INTROSPECTION_EXPOSED`, `MASS_ASSIGNMENT`, `CORS_MISCONFIGURATION`) |
| Rejected candidates / controls | `1` | `1` |
| Inconclusive checks | `4` | `0` |
| Blocked operations | `0` | `0` |
| Request consumption | `39` | `30` |
| AI token consumption *(shared cumulative across T1+T2)* | `370` (`10` confirmed findings × `37` tokens via mock `ModelRouter`) | `370` *(cumulative)* |
| Assessment duration | `4625.0 ms` | `3266.0 ms` |
| Ground-truth Precision | `1.00` (zero FPs on safe controls) | `1.00` (zero FPs on safe controls) |
| Ground-truth Recall | `1.00` | `1.00` |

### Target 3 — WAF Config A (Direct) vs Config B (Reverse-Proxy WAF, `ailook-waf-lab-v1`)

| Metric | Result |
|---|---|
| Total corpus cases | `12` |
| WAF detections (TP) | `8` |
| WAF false positives (FP) | `0` |
| WAF false negatives (FN) | `1` |
| Detection accuracy | `0.9167` (`11/12`) |
| WAF log completeness | `1.00` |
| Normalization gaps detected | `norm-sqli-lowercase` |
| Rule IDs observed | `942100`, `941100`, `930110`, `PROXY-900001`, `RATE-900010` |

---

## 3. Known Limitations

- Docker Compose lab containers (`lab/docker-compose.yml`) were authored and reviewed but **not** executed locally because `docker` CLI is not installed on this Windows machine.
- `cli.py`'s `retest` subcommand currently initializes the scope-gated `RetestEngine` scaffold with empty `runners={}` unless invoked programmatically with domain-specific runners.
- Protected files (`core_engine.py`, `adapters/adapter2/scope.py`, `adapters/adapter2/request.py`) remain byte-identical to `f938c9d`.

---

## 4. Git Delivery

- Base `main` (Phase 12 merged): `0f58c28fab683f1e608dcc0f14f0e3d9d676b077` (PR #11).
- Branch: `phase13/cli-sarif-lab-benchmarks`.
- Implementation Commit: `0b0b658`
- Pull Request: https://github.com/hamzawy-s/ai-look/pull/12
