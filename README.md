<div align="center">

# AI Look

### An AI-Augmented, Lifecycle-Wide Web Application Security Assessment Platform

![Phases 0–17 accepted](https://img.shields.io/badge/Phases%200%E2%80%9317-Accepted-691A26)
![Python 3.10](https://img.shields.io/badge/Python-3.10-36454F?logo=python&logoColor=white)
[![GitHub stars](https://img.shields.io/github/stars/hamzawy-s/ai-look?style=flat&color=691A26)](https://github.com/hamzawy-s/ai-look/stargazers)

AI Look combines deterministic security checks with structured evidence, finding lifecycle management, coverage tracking, reporting, and AI-assisted explanation. Security evidence remains authoritative: AI can help explain findings and remediation, but does not independently confirm vulnerabilities or change technical findings.

[Architecture](#architecture) · [Workflow](#assessment-workflow) · [Capabilities](#implemented-capabilities) · [Setup](#installation) · [Testing](#testing) · [Limitations](#current-limitations)

</div>

---

## Overview

Security assessment tools often blur the distinction between a suspicious response and a verified vulnerability. AI Look keeps those stages separate. Authorized adapters execute bounded checks, retain request and response evidence, and report unverified observations as candidates. Only confirmed Core Findings enter the finding lifecycle and its AI analysis path.

The repository contains a shared Core Engine, scope and HTTP request controls, independent adapter families, assessment orchestration, coverage collection, and report exporters. The current `main.py` initializes the Core Engine; a user-facing scan CLI or service API is not exposed yet.

## Core engineering principles

- **Deterministic evidence:** adapter observations, response data, and lifecycle rules drive security conclusions.
- **AI assistance:** AI supports explanation and remediation for eligible findings; it is not a verification engine.
- **Explicit authorization:** scope checks fail closed before network access.
- **Shared execution controls:** implemented HTTP detectors use one adapter request path, a shared per-scan `BudgetManager`, and the Phase 3 `RequestEngine`.
- **Candidate separation:** candidates remain distinct from confirmed Core Findings, persistence, and confirmed-finding AI tasks.
- **Stable identity and coverage:** fingerprints support lifecycle tracking; coverage preserves present, absent, blocked, error, skipped, and inconclusive outcomes.
- **Evidence hygiene:** sensitive request and response material is redacted before it is retained or reported.

## Architecture

```mermaid
flowchart TD
    A[Authorized target and scan context] --> B[Security adapters]
    B --> C[Base adapter execute_request]
    C --> D{Scope Engine}
    D -->|authorized| E[Shared per-scan BudgetManager and concurrency gate]
    D -->|rejected| X[Skipped outcome; no request]
    E --> F[Phase 3 RequestEngine]
    F --> G[SQLi, XSS, WAF, and other adapter results]
    G --> H[AdapterScanResult]
    H --> I[AssessmentOrchestrator]
    I --> J[CoverageCollector]
    I --> S[AssetInventory and ExplorationLedger]
    I --> K{Result type}
    K -->|DetectionCandidate| L[Candidate assessment report]
    K -->|Confirmed Core Finding| M[Existing FindingsPipeline]
    M --> N[Finding lifecycle and persistence]
    M --> O[Eligible AI explanation and remediation]
    J --> P[Assessment report]
    S --> P
    L --> P
    N --> P
    O --> P
```

For a multi-adapter scan, create one `BudgetManager` and inject the same instance into each detector. The request engine performs its own scope, DNS, pinning, redirect, response-size, and transport controls.

## Assessment workflow

1. The caller supplies an authorized target, scan identity, scope, and request engine.
2. Scope validation checks each request before the adapter can reserve budget or send it.
3. Adapters execute through `BaseVulnerabilityAdapter.execute_request`, using the scan’s shared budget and concurrency gate.
4. The Phase 3 Request Engine performs controlled HTTP transport and returns structured response metadata.
5. Adapters produce findings only where evidence supports confirmation; otherwise, they return typed candidates or non-present test outcomes.
6. Evidence retains request context, response metadata, and redacted snippets.
7. `AssessmentOrchestrator` records deduplicated coverage through `CoverageCollector`.
8. Only confirmed Core Findings enter `FindingsPipeline`, persistence, lifecycle handling, and eligible AI analysis. Candidates remain separate.
9. `Reporter` exports findings, candidate evidence and verification requirements, and per-test coverage records.

## Implemented capabilities

| Area | Current behavior |
|---|---|
| Core lifecycle | Stable fingerprints, persistence, lifecycle handling, coverage-aware processing, and status-gated AI tasks. |
| Scope and request handling | Strict URL and host checks, explicit scope enforcement, DNS validation and IP pinning, controlled redirects, credential stripping across origins, bounded responses, and transport metadata. |
| SQL Injection | The explicit Phase 5 workflow uses repeated baseline and read-only `AND` TRUE/FALSE controls; it does not call the legacy quote-breakout, `OR`, timing, or UNION probes. Candidates go through a separate repeated verifier, and only a matching **VERIFIED** report can promote one. |
| Cross-Site Scripting | The explicit Phase 6 `AssessmentOrchestrator.assess_xss()` workflow screens GET query inputs with an inert marker and verifies supported HTML body reflections in isolated Chromium. Only exact browser proof can promote a matching candidate. Legacy scans and unsupported contexts remain candidate-only. |
| WAF | Harmless baseline, query-marker, and header-marker probes can produce an informational vendor observation. An HTTP status alone is insufficient. |
| Backend fingerprinting | Passive signals from explicit response headers; no active fingerprinting requests. |
| Asset Intelligence & Surface Discovery | Phase 7 `AssetInventory` (10 canonical SHA-256 asset types, fail-closed `ScopeEngine` classification, typed relationships), zero-network `PassiveAssetExtractor`, and bounded `TargetSurfaceDiscoveryAdapter` (`MAX_DISCOVERY_REQUESTS = 16`) routed through `execute_request()`. |
| Exploration & Hypothesis Ledger | Phase 7 `ExplorationLedger` (`GOAL`, `INTENT`, `HYPOTHESIS`, `OBSERVATION`, `EVIDENCE`, `CANDIDATE`, `FINDING_REF`), 128-bit `claim_token` CAS fencing, anti-loop close/reopen rules, deterministic proof gates, `UntrustedDataEnvelope`, and `aiosqlite` `AssessmentLedgerStore` with SHA-256 integrity checks. |
| Command Injection | First-class Phase 16 `COMMAND_INJECTION` (`CWE-78`) chain (`cmd.py`, `cmd_verification.py`, `assess_cmdi`) hard-gated to loopback + `allow_lab_cmdi=True` + `LAB_FIXTURE` scope, using split-nonce `printf` canaries across 2 interleaved rounds (6 bounded exchanges). |
| SSRF, LFI, Path Traversal | Loopback-only, fixture-gated deterministic verifiers (`lab.ssrf`, `lab.lfi`, `lab.path_traversal`) using owned callback listeners and disposable sentinel files; OS paths and metadata endpoints blocked. |
| Autonomous Pipeline & Retest | Phase 17 `Adapter2PipelineRunner` registers 24 governed tools in `ToolRegistry` wired through `AutonomousPlanner`, `WorkerCoordinator`, `AssessmentOrchestrator`, and `build_default_retest_runners()` (23 finding types) via `main.py assess` and `main.py retest`. |
| Orchestration and reporting | Deduplicated coverage, confirmed-finding lifecycle integration, asset/ledger snapshots, and separate candidate reporting. |

## Project progress

| Phase | Description | Status |
|---|---|---|
| Phase 0 | Core lifecycle corrections | **Accepted** |
| Phase 1 | Adapter contract and coverage | **Accepted** |
| Phase 2 | Scope engine | **Accepted** |
| Phase 3 | Request engine | **Accepted** |
| Phase 4 | Unified execution and orchestration | **Accepted** |
| Phase 5 | Safe SQLi verification and confidence validation | **Accepted** |
| Phase 6 | Safe reflected XSS verification and browser execution proof | **Accepted** |
| Phase 7 | Assessment session, asset intelligence & persistent exploration ledger | **Accepted** (PR #6, `0dd33d4`) |
| Phase 8 | Shared model-agnostic provider manager, encrypted secrets, router & fine-tune prep | **Accepted** (PR #7, `c1f7364`) |
| Phase 9 | Declarative tool registry, approval gates, bounded planner & specialist workers | **Accepted** (PR #8, `acd23f4`) |
| Phase 10 | Scope authorization policy, encrypted session vault & multi-role authz matrix | **Accepted** (PR #9, `49d0612`) |
| Phase 11 | Generalized verifier, expanded checks, WAF comparative & exposure assessors | **Accepted** (PR #10, `d3963be`) |
| Phase 12 | Deterministic retest engine & optional Adapter 1 source-hint bridge | **Accepted** (PR #11, `0f58c28`) |
| Phase 13 | Unified CLI, `main.py` fix, SARIF 2.1.0 export, lab manifests & Level 3 benchmarks | **Accepted** (PR #12, `cdd51d3`) |
| Phase 14 | Host environment audit, Docker Compose isolation repair, lab scope & E2E scripts | **Accepted** (PR #13, `7fb1e4b`) |
| Phase 15 | Canonical taxonomy, `OPEN_REDIRECT`, `GRAPHQL_AUTHORIZATION_WEAKNESS`, `PATH_TRAVERSAL` & coverage matrix | **Accepted** (PR #14, `4374c47`) |
| Phase 16 | First-class safe loopback `COMMAND_INJECTION` verification chain | **Accepted** (PR #15, `b701b78`) |
| Phase 17 | Unified 24-tool CLI pipeline runner, planner expansion & real retest runner wiring | **Implemented & verified** (`phase17/end-to-end-orchestration-and-retest`, PR #16) |

Phase 4–7 audits and unified architecture blueprints live under `docs/`:
- [`docs/phase4-audit.md`](docs/phase4-audit.md), [`docs/phase5-audit.md`](docs/phase5-audit.md), [`docs/phase6-audit.md`](docs/phase6-audit.md), [`docs/phase7-audit.md`](docs/phase7-audit.md)
- [`docs/adapter2-current-state-audit.md`](docs/adapter2-current-state-audit.md)
- [`docs/adapter2-reference-repositories.md`](docs/adapter2-reference-repositories.md)
- [`docs/adapter2-unified-architecture.md`](docs/adapter2-unified-architecture.md)
- [`docs/adapter2-roadmap.md`](docs/adapter2-roadmap.md)

## Repository structure

```text
.
├── adapters/
│   ├── adapter1/                 # SAST and dependency analysis components
│   ├── adapter2/                 # Scope-aware assessment adapters and orchestration
│   │   └── payloads/
│   ├── adapter3/                 # Scheduling and regression components
│   └── shared/                   # Shared browser, JavaScript, and request helpers
├── docs/
│   ├── adapter2-current-state-audit.md
│   ├── adapter2-reference-repositories.md
│   ├── adapter2-roadmap.md
│   ├── adapter2-unified-architecture.md
│   ├── phase4-audit.md
│   ├── phase5-audit.md
│   ├── phase6-audit.md
│   └── phase7-audit.md
├── _legacy/                      # Archived historical regression test
├── mobile/                       # Project placeholder
├── notification/                 # In-process event bus
├── reporting/                    # JSON and CSV report exporters
├── tests/                         # Unit, regression, and controlled integration tests
├── website/                       # Project placeholder
├── config.yaml
├── core_engine.py
├── main.py
├── pytest.ini
├── requirements.txt
└── requirements-dev.txt
```

## Technology stack

- Python 3.10.11 development environment
- `httpx` / `httpcore` for asynchronous HTTP transport
- Playwright with a separately installed Chromium runtime for isolated Phase 6 verification
- Pydantic models for structured data
- `aiosqlite` for asynchronous SQLite persistence
- `pytest` and `pytest-asyncio` for tests

See [`requirements.txt`](requirements.txt) and [`requirements-dev.txt`](requirements-dev.txt) for dependency declarations.

## Installation

From the repository root on Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

The development requirements pin the tested HTTP, model, database, browser-automation, and test dependencies. Runtime requirements pin the HTTP client packages and Playwright; the remaining runtime packages specify minimum versions.

Phase 6 uses the pinned Playwright package and a separate Chromium download. Install it after the Python requirements:

```powershell
python -m playwright install chromium
```

## Configuration

`config.yaml` contains development defaults for the application name, log level, database path, local AI endpoint and model name, scan concurrency, timeout, and scope-respect setting. AI is disabled by default. The current `main.py` does not yet load this YAML file, so these values are configuration examples rather than a fully wired runtime configuration interface.

No environment variables are required by the current entry point. Do not put credentials or API keys in `config.yaml`; use deployment-specific secret management when an AI service is connected.

## Usage

The current entry point only initializes and closes the Core Engine:

```powershell
python main.py
```

Run an authorized Adapter 2 assessment via the scope-required CLI (missing or out-of-scope `--scope-file` exits with code `2` and zero requests):

```powershell
python main.py assess --scope-file scope.json --target http://127.0.0.1:13000/portal --project-id lab-demo --check-exposures --enable-lab-fixtures --output-json report.json --output-csv report.csv --output-sarif report.sarif.json --allow-private-ips
python main.py retest --scope-file scope.json --target http://127.0.0.1:13000/portal --project-id lab-demo --enable-lab-fixtures --output-json retest.json --output-csv retest.csv --output-sarif retest.sarif.json --allow-private-ips
```

See [`docs/adapter2-final-handover-report.md`](docs/adapter2-final-handover-report.md) for the complete architecture, capability matrix, and Level 3 benchmark summary, and [`lab/README.md`](lab/README.md) for the isolated Docker Compose lab manifests.

## Testing

Run the complete test suite from the repository root:

```powershell
python -m pytest tests/ -v
```

Run the real-browser Phase 6 integration and security matrix:

```powershell
python -m pytest tests/test_phase6_xss_verification.py -v
```

The browser tests use only controlled loopback fixtures. They require the pinned Playwright package and installed Chromium runtime.

The suite covers Core lifecycle behavior, adapter contracts, scope enforcement, request safety and TLS, budget accounting, detector behavior, Phase 5 safe SQLi verification (51 tests), Phase 6 isolated Chromium reflected-XSS verification (25 tests), Phase 7 asset intelligence/exploration ledger/persistence/hardening (12 tests), Phases 8–13 model routing, planner/workers, authz matrix, extended verifiers, WAF comparison, retest, SARIF 2.1.0, and benchmarks, plus Phases 14–17 lab manifest validation, taxonomy/coverage completion, safe Command Injection (13 scenarios), and unified CLI `assess`/`retest` E2E + SARIF source-hints tests. On Windows Python 3.10.11, the Phase 17 suite passes **357 tests** (`112.59s`, 0 failures, 0 skips, 0 warnings); `compileall` passed.

## Security and safety design

- Targets must be explicitly authorized; scope failures are fail-closed.
- Request reservations are atomic and keyed by scan and canonical origin. Invalid origins fail closed.
- Redirects are separately authorized, and cross-origin credentials are stripped.
- DNS results are validated and the selected address is pinned for transport.
- Request and response sizes and timeouts are bounded; incomplete or undecoded responses cannot support negative detection claims.
- Evidence redaction removes sensitive headers, common credential values, and configured secrets.
- Phase 6 browser traffic is fulfilled only from the shared scope-aware, DNS-pinned RequestEngine; redirects are stopped, WebSockets are blocked, and browser-side local storage is isolated to a fresh temporary context.
- WAF probes are harmless. SSRF, LFI, and CMDi do not issue external, internal-service, system-file, or arbitrary-command probes.

## Current limitations

- SQLi verification supports only conservative numeric and bare single-quoted string input grammars and Boolean controls. Other SQL contexts and DBMS products are unsupported; the controlled vulnerable and parameterized integration fixtures use SQLite. The explicit `AssessmentOrchestrator.assess_sqli()` entry point requires timing and UNION probes to be disabled, suppresses redirects per Phase 5 request, and is not automatically invoked by `main.py`.
- Phase 6 supports reflected GET query inputs only when the inert marker is a uniquely parsed HTML body text node. Attribute, JavaScript-string, JSON, stored, blind, DOM-only, POST, and authenticated XSS verification are unsupported. Read [`docs/phase6-audit.md`](docs/phase6-audit.md) before invoking the explicit browser workflow.
- SSRF requires an owned allowlisted callback receiver and bounded interaction wait before controlled verification.
- LFI requires a test-owned temporary sentinel file and verification limited to that fixture.
- Command Injection requires a controlled fixture with a bounded deterministic signal; arbitrary commands are not sent.
- No user-facing scan CLI or service API is exposed. Active SSRF, LFI, and command-injection verification, authenticated multi-role testing, autonomous planning, and model-agnostic provider management remain planned for Phases 8–13 (see [`docs/adapter2-roadmap.md`](docs/adapter2-roadmap.md)). Phase 6 covers reflected HTML body-text XSS verification only.

## Roadmap

**Phases 5 and 6 — Safe SQLi Verification and Safe Reflected XSS Verification** are accepted on `main`. **Phase 7 — Assessment Session, Asset Intelligence & Persistent Exploration Ledger** is implemented and verified on `phase7/asset-exploration-ledger`. See [`docs/adapter2-roadmap.md`](docs/adapter2-roadmap.md) for Phases 8–13.

## Contribution and license

There is no `CONTRIBUTING.md` or `LICENSE` file in the repository. Contributions should preserve authorization, fail-closed behavior, evidence integrity, and candidate-versus-confirmed separation. No license terms are asserted by this README.
