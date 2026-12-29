<div align="center">

# AI Look

### An AI-Augmented, Lifecycle-Wide Web Application Security Assessment Platform

![Phases 0–25 accepted](https://img.shields.io/badge/Phases%200%E2%80%9325-Accepted-691A26)
![Python 3.10](https://img.shields.io/badge/Python-3.10-36454F?logo=python&logoColor=white)
[![GitHub stars](https://img.shields.io/github/stars/hamzawy-s/ai-look?style=flat&color=691A26)](https://github.com/hamzawy-s/ai-look/stargazers)

AI Look combines deterministic security checks with structured evidence, finding lifecycle management, coverage tracking, reporting, and AI-assisted explanation. Security evidence remains authoritative: AI can help explain findings and remediation, but does not independently confirm vulnerabilities or change technical findings.

[Architecture](#architecture) · [Workflow](#assessment-workflow) · [Capabilities](#implemented-capabilities) · [Setup](#installation) · [Testing](#testing) · [Limitations](#current-limitations)

</div>

---

## Overview

Security assessment tools often blur the distinction between a suspicious response and a verified vulnerability. AI Look keeps those stages separate. Authorized adapters execute bounded checks, retain request and response evidence, and report unverified observations as candidates. Only confirmed Core Findings enter the finding lifecycle and its AI analysis path.

The repository contains a shared Core Engine, scope and HTTP request controls, independent adapter families, assessment orchestration, persistent autonomous missions, passive browser/HAR application state intelligence, declarative multi-identity authorization intelligence, multi-model specialist orchestration, competitive evaluation benchmarking, coverage collection, and JSON/CSV/SARIF 2.1.0 exporters. `main.py` supports both zero-arg Core initialization and the scope-required `assess`, `retest`, and `mission` (`run`/`resume`/`status`) CLI subcommands.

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
| Autonomous Pipeline & Retest | Phase 17–19 `Adapter2PipelineRunner` registers **25** governed tools in `ToolRegistry` (including `OPERATOR_REQUIRED` `external.nuclei.observe`) wired through `AutonomousPlanner`, `WorkerCoordinator`, `AssessmentOrchestrator`, `--session-file` / `--session-identity` / `--authz-specs` / `--ai-config`, and `build_default_retest_runners()` (26 finding types incl. BOLA/BFLA/BROKEN_AUTH) via `main.py assess` and `main.py retest`. |
| Mission Controller (Phase 21) | `MissionController` / `MissionStore` (SQLite WAL, `PRAGMA foreign_keys=ON`): explicit state transitions, DAG `MissionTask`s with DFS cycle detection & SHA-256 idempotency, 128-bit CAS fencing tokens, checkpoints, scope-drift guard, crash recovery, and `MissionDashboardReadModel` UI contract. |
| Browser & App Intelligence (Phase 22) | Strictly passive `GovernedTrafficRecorder` (HAR + Playwright events, pre-persistence secret redaction), SQLite `ApplicationStateGraph` (`{id}` API template normalization, visibility classification), and `DiscoveryIntelligenceAnalyzer`. |
| Multi-Identity Authz (Phase 23) | `DeclarativeAuthzSpec` (`extra="forbid"`) + `AuthzIntelligenceVerifier` (2-round object/owner proof, anti-status-only & SPA fallback guards) wired into `authz.matrix`, `retest.py`, and CLI `--authz-specs`. |
| Multi-Model Orchestration (Phase 24) | `MultiAgentOrchestrator` (7 strict-schema specialist roles, distinct Critic model, bounded schema-repair retry, `ModelPerformanceRegistry`, `FrontierModelReadinessRegistry`, `authoritative_security_decision=False` enforced in code). |
| Competitive Benchmarking (Phase 25) | `ailook-eval-v1` dataset (12 scenarios, modality-separated), Modes A–E (`MODE_E_EXTERNAL_PLATFORM` honestly `UNAVAILABLE`), 14 denominator-documented metrics, and repeated-trial `BenchmarkRunner`. |
| Exposure Validation | Phase 19/20 `ExposureAssessor` requires per-category content signatures (JSON OpenAPI/Swagger, Swagger UI bundle, `KEY=VALUE`, Prometheus/JSON debug, non-HTML backup/repo) and rejects SPA fallback shells (Juice Shop / crAPI). |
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
| Phase 17 | Unified 24-tool CLI pipeline runner, planner expansion & real retest runner wiring | **Accepted** (PR #16, `39f5d43`) |
| Phase 18 | Governed authenticated CLI sessions (`--session-file`) & crAPI multi-account A/B tests | **Accepted** (PR #17, `85f1934`) |
| Phase 19 | Governed Nuclei `v3.11.1` adapter (25 tools), tool inventory & SPA exposure signature fix | **Accepted** (PR #18, `cc69a48`) |
| Phase 20 | Real-shell CMDi Docker fixture, WAF rule `990103`, 11 Docker E2E runs & Windows test harness | **Accepted** (PR #19, `3c43688`) |
| Phase 21 | Autonomous Mission Controller, persistent task DAG, CAS leases, crash recovery & UI read model | **Accepted** (PR #20, `bdd944e`) |
| Phase 22 | Passive browser/HAR traffic intelligence, redaction & `ApplicationStateGraph` | **Accepted** (PR #21, `4401864`) |
| Phase 23 | Declarative multi-identity authorization intelligence, `authz.matrix` & retest wiring | **Accepted** (PR #22, `74134c3`) |
| Phase 24 | Frontier multi-model specialist orchestration, independent critic & readiness registry | **Accepted** (PR #23, `97b3d23`) |
| Phase 25 | Competitive evaluation dataset (`ailook-eval-v1`), 14 metrics, Modes A–E & docs reconciliation | **Implemented & verified** (`phase25/competitive-evaluation`, PR #24) |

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

Use the offline administrative CLI (`ai-look` / `python -m ailook_cli` / `python main.py <cmd>`) for status, scope documentation, session management, config validation, synthetic fixture replay, findings inspection, EN/AR report export, audit history, and AI metadata — see [`docs/cli-reference.md`](docs/cli-reference.md) and [`docs/platform-completion-audit.md`](docs/platform-completion-audit.md).

Zero-argument invocation initializes and closes the Core Engine:

```powershell
python main.py
```

Run authorized Adapter 2 assessments, retests, or persistent missions via the scope-required CLI (missing or out-of-scope `--scope-file` exits with code `2` and zero requests):

```powershell
python main.py assess --scope-file scope.json --target http://127.0.0.1:13000/portal --project-id lab-demo --check-exposures --enable-lab-fixtures --output-json report.json --output-csv report.csv --output-sarif report.sarif.json --allow-private-ips
python main.py retest --scope-file scope.json --target http://127.0.0.1:13000/portal --project-id lab-demo --enable-lab-fixtures --output-json retest.json --output-csv retest.csv --output-sarif retest.sarif.json --allow-private-ips
python main.py mission run --scope-file scope.json --target http://127.0.0.1:13000/ --project-id lab-demo --mission-id m-001 --allow-private-ips
python main.py mission status --mission-id m-001 --db-path data/lifecycle.db
```

See [`docs/adapter2-final-handover-report.md`](docs/adapter2-final-handover-report.md) for the complete architecture, capability matrix, and Level 3 benchmark summary, [`docs/web-platform-architecture.md`](docs/web-platform-architecture.md) for the local FastAPI + React web console, [`docs/product-status.md`](docs/product-status.md) for the current component status matrix, and [`lab/README.md`](lab/README.md) for the isolated Docker Compose lab manifests.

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

The suite covers Core lifecycle behavior, adapter contracts, scope enforcement, request safety and TLS, budget accounting, detector behavior, Phase 5 safe SQLi verification (51 tests), Phase 6 isolated Chromium reflected-XSS verification (25 tests), Phase 7 asset intelligence/exploration ledger/persistence/hardening (12 tests), Phases 8–13 model routing, planner/workers, authz matrix, extended verifiers, WAF comparison, retest, SARIF 2.1.0, and benchmarks, Phases 14–20 lab manifest validation, taxonomy/coverage completion, safe Command Injection (13 scenarios), unified CLI `assess`/`retest` E2E + SARIF source-hints, governed session CLI (5 tests), governed Nuclei adapter (6 tests), and SPA exposure signature validation (2 tests), plus Phases 21–25 autonomous mission controller (4 tests), passive browser/application state graph (1 test), declarative multi-identity authorization (1 test), frontier multi-model orchestration & critic (1 test), and competitive evaluation benchmark platform (2 tests) — **379 tests total**. On Windows Python 3.10.11 with 12 live Docker containers running and an external `:11434` host poller causing occasional loopback socket contention, the Phase 25 full-suite run completed with `377 passed, 2 failed` (`0` errors, `0` warnings; `128.94s`), where the two transient loopback failures (`test_authz_matrix_verifies_bola_bfla_and_blocks_revoked_and_leaks` and `test_real_signatures_still_verified`) passed cleanly standalone (`5 passed in 5.57s`) — see [`docs/phase18-audit.md`](docs/phase18-audit.md) and [`docs/phase25-competitive-benchmark.md`](docs/phase25-competitive-benchmark.md). `compileall` passed (`0`).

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

- **Validation status taxonomy:**
  - *Implemented & unit/fixture-verified:* Phases 0–25 (Core, Scope, RequestEngine, SQLi, XSS, CMDi, Exposure, Authz, Mission Controller, Browser/HAR Intelligence, Multi-Model Orchestration, Benchmark Platform), the local **Obsidian Telemetry** Web Platform (`api/` + `website/`), and the optional **AI Intelligence Layer** (`ai_intelligence/`: reconciled `v2` `300+40=340` dataset pipeline + manifest/audit, isolated CUDA QLoRA training & `.safetensors` verifier, Hybrid RAG, cache-first KnowledgeService, operator-triggered KnowledgeUpdater, stdlib `MLTriage` runtime, 6-state enrichment, `AI_LOOK_QLORA_BASE_URL` serving chain, optional `local_qlora_server.py`, Linux vLLM compose, Vault bridge, fail-closed CWE citation filter, and 11-metric benchmark harness). See [`docs/web-platform-architecture.md`](docs/web-platform-architecture.md), [`docs/qlora-dataset-audit.md`](docs/qlora-dataset-audit.md), [`docs/qlora-serving.md`](docs/qlora-serving.md), [`docs/ai-explainer-benchmark.md`](docs/ai-explainer-benchmark.md), and [`docs/product-status.md`](docs/product-status.md).
  - *Automated non-scanning CI:* [`.github/workflows/quality-gate.yml`](.github/workflows/quality-gate.yml) runs independent Python 3.10 (syntax, imports, `config.yaml`, docs links, API/product/AI contract tests) and Node 22 (`npm ci`, `tsc`, Vitest, Vite build) jobs with strict zero-skip enforcement. Security scanners, GPU weights, and Docker E2E workflows are excluded from CI.
  - *Tested with live local GPU inference (opt-in, disabled by default):* QLoRA v1 contract-explainer run `run-20261229-qwen25-1.5b-r16-s42` (`Qwen/Qwen2.5-1.5B-Instruct`, Apache-2.0, `73,911,112`-byte gitignored adapter, SHA-256 `a1c365f4dc0ad5a3…`) trained on RTX 3060 (`75` steps, `3` epochs, train loss `2.0944 -> 0.0411`, val loss `0.4724 -> 0.0442`), plus separate experimental QLoRA v2 mixed pilot `run-offseccyber-qwen25-1.5b-qlora-v2` (`240` defensively curated `PentesterFlow/OffsecCyber` [`e2aa0411…`] rows + `200` bilingual replay, `110` steps, `2` epochs, SHA-256 `3e7281d2d189a242…`, preserved untouched alongside v1). Benchmarked against `Base`, `Deterministic`, and zero-cost `OpenRouter z-ai/glm-5.3:free` (upstream `HTTP 429` `0/3`, `$0.00` spent) — see [`docs/offseccyber-dataset-audit.md`](docs/offseccyber-dataset-audit.md), [`docs/openrouter-provider.md`](docs/openrouter-provider.md), and [`docs/ai-external-provider-benchmark.md`](docs/ai-external-provider-benchmark.md). None of these measure general vulnerability detection accuracy.
  - *Tested with mocks:* Multi-model specialist routing (Phase 24), `ModelRouter` provider protocols & failover (Phase 8), Mode A–D benchmark runners (Phase 25 — formula/denominator verification, **not** general vulnerability detection accuracy), and CPU-only loopback HTTP fake-server serving tests for `ai_intelligence.serving`.
  - *Tested against real Docker applications:* 11 Phase 18 Docker E2E runs (`artifacts/phase18/`), real-shell `ailook-cmdi-fixture`, Nuclei `v3.11.1` observations, Trivy `0.77.0` image scan, WAF rule `990103`, and manual crAPI A/B checks.
  - *Unavailable / stub / planned:* Adapter 1 isolated `DockerSandbox` (`available=False`, `NotImplementedError`), Adapter 3 M2–M4 (M1 persistent SQLite schedule store & historical regression bookkeeping are implemented in `adapters/adapter3/{store,scheduler,regression,contracts}.py` with `/api/v1/adapter3/*` — does NOT execute scans; Event Bus persistence, live Monitoring SDK, and M4 UI remain unimplemented — see [`docs/adapter3-architecture.md`](docs/adapter3-architecture.md)), production `models/ml_triage.json` artifact (excluded from Git pending licensing review), private real-finding eval `heldout_real.jsonl` (`n=124`) & historical v4 adapter (`f0158ade…`), `GROQ_API_KEY`, default-enabled `AI_LOOK_QLORA_BASE_URL` endpoint (vLLM is Linux-only), repository `LICENSE`/`NOTICE`, and external `ARTEX` / Mythos-class benchmark runs (`UNAVAILABLE`).
  - *Adapter 1 & QLoRA Classifier (`integration/qlora-adapter1-completion`):* Canonical Adapter 1 (`adapters/adapter1/{upload,sast,deps,bridge,sandbox}.py`) provides hardened streaming ZIP/directory ingestion, zero-dep Python AST + bounded JS/TS/PHP static checks, optional isolated Semgrep (`requirements-adapter1.txt`), PyPI/npm/Packagist SCA reusing `KnowledgeService.lookup_osv()`, SARIF 2.1.0 + `SourceHintBundle` bridge, and CSRF-protected `/api/v1/adapter1/{status,analyze-archive}` — see [`docs/adapter1-architecture.md`](docs/adapter1-architecture.md). A separate English-focused advisory **QLoRA Security Classifier** Stage-1 weak-label ablation (`run-offseccyber-full-classifier-qwen25`, `0` cross-split train leakage, `n=150` template-held-out gold Acc `0.8467`, JSON `1.0000`, ECE `0.0033`) is documented in [`docs/offseccyber-classifier-dataset-audit.md`](docs/offseccyber-classifier-dataset-audit.md) and [`docs/qlora-classifier-evaluation.md`](docs/qlora-classifier-evaluation.md) (disabled by default; QLoRA v1 remains the bilingual EN/AR explainer baseline).
- SQLi verification supports conservative numeric and bare single-quoted string input grammars and Boolean controls; unsupported grammars fail closed to `SKIPPED`/`INCONCLUSIVE`.
- Active `COMMAND_INJECTION`, `SSRF`, `LOCAL_FILE_INCLUSION`, and `PATH_TRAVERSAL` checks remain hard-gated to loopback targets with explicit lab flags (`--enable-lab-fixtures`).
- `SESSION_MANAGEMENT_WEAKNESS` cookie-flag checks and `WEAK_TLS_CONFIGURATION` downgrade probes remain `BLOCKED_BY_DESIGN` to keep protected `request.py` unchanged.

## Roadmap

Phases **0–25** are delivered sequentially via PRs #2–#24. See [`docs/adapter2-roadmap.md`](docs/adapter2-roadmap.md), [`docs/ai-look-strategic-architecture.md`](docs/ai-look-strategic-architecture.md), and [`docs/ai-look-competitive-positioning.md`](docs/ai-look-competitive-positioning.md).

## Contribution and license

There is no `CONTRIBUTING.md` or `LICENSE` file in the repository. Contributions should preserve authorization, fail-closed behavior, evidence integrity, and candidate-versus-confirmed separation. No license terms are asserted by this README.
