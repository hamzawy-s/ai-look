<div align="center">

# AI Look

**Lifecycle-Wide Application Security Engineering, Governance & Evidence Platform**

![Python 3.10](https://img.shields.io/badge/Python-3.10-36454F?logo=python&logoColor=white)
![FastAPI + React 19](https://img.shields.io/badge/Platform-FastAPI%20%2B%20React%2019-1F6FEB)
![Adapter 3: Frozen at M1](https://img.shields.io/badge/Adapter%203-Frozen%20at%20M1-6E7781)
![Release Prep](https://img.shields.io/badge/Status-Release%20Preparation-8250DF)

Deterministic verification and Core Engine findings remain authoritative. AI models provide optional, advisory-only explanations, structured reporting, and citation retrieval.

[Capabilities](#4-capability-status) · [Architecture](#6-architecture-overview) · [CLI](#9-cli-overview) · [Setup](#11-local-development-setup) · [AI & Models](#14-ai-intelligence-and-model-governance) · [Documentation](docs/README.md)

</div>

---

## 1. Overview

**AI Look** is an engineering platform for authorized application security assessment, finding lifecycle governance, static/dynamic evidence correlation, bilingual (English/Arabic) reporting, and optional advisory AI explanation.

---

## 2. What Problem It Addresses

Security tooling frequently conflates unverified observations with confirmed vulnerabilities, mixes AI prose with authoritative decisions, or loses evidence provenance between scans. AI Look enforces strict architectural boundaries so that:

- **Deterministic Core Engine records** govern `status`, `severity`, `cwe_id`, `cvss_score`, and `fingerprint`.
- **Candidates and observations** stay separated from confirmed findings.
- **Offline administration and fixture replay** are isolated from live authorized assessment workflows.
- **Optional AI assistance** enhances explanation and remediation without authority to confirm vulnerabilities or alter scope.

---

## 3. Key Architecture Characteristics

- **Authoritative Core Engine (`core_engine.py`):** Single source of truth for canonical `Finding` schemas, SHA-256 deduplication fingerprints, lifecycle transitions, and SQLite persistence.
- **Fail-Closed Scope Controls:** Explicit authorization metadata and scope checks reject out-of-scope targets before network reservation.
- **Distinct Adapter Families:** Adapter 1 (static analysis & SCA), Adapter 2 (authorized DAST & dynamic verification), and Adapter 3 (continuous security bookkeeping — frozen at M1).
- **Advisory-Only AI Layer:** Structured EN/AR templates, Hybrid RAG with CWE-filtered citations, cache-first authoritative lookups, encrypted provider vault, and opt-in QLoRA adapters — never authoritative security decisions.
- **Loopback Web Console & Offline CLI:** Local FastAPI + React 19 interface (`Obsidian Telemetry`) and a unified offline administrative CLI (`ai-look`).
- **Evidence Hygiene:** Secret redaction prior to storage and HTML escaping across exported reports (including Arabic RTL HTML).

---

## 4. Capability Status

Status labels follow the unified vocabulary in [`docs/README.md`](docs/README.md).

| Component | Status | Summary |
|---|---|---|
| **Core Engine (`core_engine.py`)** | Implemented & Verified | Protected baseline (`ea9aee4`). Canonical findings, fingerprints, lifecycle, persistence. |
| **Adapter 1 — Upload, SAST, SCA, SARIF** | Implemented & Verified | Hardened ZIP/dir upload, offline Python AST SAST, bounded JS/TS/PHP checks, PyPI/npm/Packagist SCA (`KnowledgeService.lookup_osv()`), SARIF 2.1.0 + `SourceHintBundle` bridge, `/api/v1/adapter1/*`. Optional isolated Semgrep supported (`enable_semgrep=False` default). |
| **Adapter 1 — `DockerSandbox`** | Deferred / Unavailable | `available=False`, raises `NotImplementedError`. Untrusted code is never executed. |
| **Adapter 2 — DAST & Verifiers (Phases 0–25)** | Implemented & Verified | Protected baseline. ScopeEngine, RequestEngine, BudgetManager, SQLi/XSS/CMDi/SSRF/LFI/Path Traversal verifiers, Authz Matrix, Mission DAG, App Intelligence, Benchmark Platform. Excluded from non-scanning CI. |
| **Adapter 2 — Deferred Items** | Deferred / Unavailable | `SESSION_MANAGEMENT_WEAKNESS` and `WEAK_TLS_CONFIGURATION` (`BLOCKED_BY_DESIGN`); `MODE_E_EXTERNAL_PLATFORM` (`UNAVAILABLE`). |
| **Adapter 3 — Continuous Security Partner** | Frozen (M1 Only) | M1 SQLite schedule store & historical regression bookkeeping implemented (`ddf5442`). **Frozen and unmodified**; M2 (Event Bus outbox), M3 (Monitoring SDK), and M4 (full UI/reporting) are not implemented. |
| **Scope Governance, RBAC & Offline CLI** | Implemented & Verified | Persistent SQLite scopes (`activates_network_operations: false`), offline sessions, workspace isolation, RBAC (`viewer`/`analyst`/`admin`), synthetic fixture replay, `/api/v1/governance/*`, `ai-look` CLI. |
| **FastAPI Backend (`api/`)** | Implemented & Verified | Local loopback API with Host/Origin/CSRF/CSP guards, 6-state enrichment, report export, and governance routes. |
| **React Web Platform (`website/`)** | Implemented & Verified | React 19 + Vite + TypeScript console with dashboards, AI Control Center, Reports History, Benchmark Center, and Adapter status views. |
| **AI Intelligence — RAG, Knowledge & Report Engine** | Implemented & Verified | Hybrid RAG (BM25 + TF-IDF + RRF + rerank, EN+AR), cache-first NVD/CWE/KEV/EPSS/OSV lookup, operator-triggered updater, EN/AR templates, CWE citation filter, encrypted provider vault. |
| **AI Intelligence — QLoRA v1 Explainer** | Implemented (Opt-In / Local GPU) | Bilingual EN/AR contract-explainer baseline (`run-20261229-qwen25-1.5b-r16-s42`, weights gitignored). |
| **AI Intelligence — QLoRA v2 & Classifier Stage-1** | Experimental (Disabled by Default) | Local research pilots on defensively curated `PentesterFlow/OffsecCyber` (weights gitignored). |
| **AI Intelligence — Classical ML Triage** | Partially Implemented | Stdlib JSON runtime verified with synthetic tests; `models/ml_triage.json` artifact absent pending licensing review. |
| **AI Intelligence — Multi-Agent & Critic** | Experimental (Disabled by Default) | Presets never enable multi-agent orchestration or independent critic. |
| **OpenRouter (`z-ai/glm-5.3:free`) / Groq** | Implemented (Opt-In / Local GPU) | Opt-in external providers. OpenRouter live calls hit shared free-tier `HTTP 429` (`0/3`, `$0.00`); `GROQ_API_KEY` unset by default. |
| **Docker Lab (`lab/docker-compose.yml`)** | Implemented & Verified | Unmodified controlled local lab definitions (excluded from CI and never auto-probed). |
| **Non-Scanning CI (`.github/workflows/quality-gate.yml`)** | Implemented & Verified | Python 3.10 + Node 22 zero-skip checks (syntax, imports, config, doc links, 15 pytest suites, `tsc`, Vitest, Vite build). |
| **Root `LICENSE` & SBOM** | Deferred / Pending Team Decision | Hygiene docs (`NOTICE`, `CONTRIBUTING.md`, `SECURITY.md`, `CITATION.cff`) added; root `LICENSE` remains pending project-owner decision. |

---

## 5. Main Features

- **Canonical Finding Lifecycle:** Deduplicated SHA-256 fingerprints, evidence provenance tracking, `OPEN` / `CONFIRMED` / `FIXED` / `REOPENED` lifecycle, and preserved `NOT_TESTED` semantics.
- **Static Ingestion & Source Hints (Adapter 1):** Safe archive extraction (streaming byte cap, symlink/ADS/reserved-name guards), offline Python AST taint analysis, multi-ecosystem SCA, SARIF 2.1.0 export, and `SourceHintBundle` compatibility.
- **Authorized Assessment Architecture (Adapter 2):** Scope-enforced HTTP transport with DNS pinning, shared per-scan budgets, deterministic verifiers (loopback-gated for active lab checks), persistent Mission Controller DAG, and passive HAR/Playwright state graphs.
- **Offline Governance & Replay:** Administrative scope inventories, expiry enforcement, immutable revision history, RBAC role guards, workspace isolation, and deterministic synthetic fixture replay.
- **Bilingual Reporting & Exports:** JSON, CSV, text, Markdown, SARIF 2.1.0, and XSS-escaped HTML exports supporting English (`ltr`) and Arabic (`rtl`).
- **AI Control Center & Honest Telemetry:** Runtime presets (`fastest` default, `balanced`, `highest_accuracy`), 6-state enrichment reporting (`ready`/`available`/`unavailable`/`disabled`/`experimental`/`failed`), and explicit fallback provenance.

---

## 6. Architecture Overview

```mermaid
flowchart TD
    OP["Operator / Developer"] --> CLI["Offline Administrative CLI\n(ailook_cli / ai-look)"]
    OP --> UI["React 19 Web Console\n(website/)"]
    UI --> API["FastAPI Loopback Backend\n(api/ — CSRF, Origin, Host, CSP)"]

    CLI --> GOV["Platform Governance & RBAC\n(platform_governance/)"]
    API --> GOV

    API --> A1["Adapter 1: SAST, SCA, Upload, SARIF\n(DockerSandbox: Deferred)"]
    OP -.->|"python main.py assess/retest/mission\n(explicit scope required)"| A2["Adapter 2: Authorized DAST\n(Phases 0–25, Protected)"]

    A1 --> CORE["Core Engine (core_engine.py)\nSOLE AUTHORITY: Finding, Status, Severity, CWE, CVSS"]
    A2 --> CORE
    GOV --> CORE

    CORE --> A3["Adapter 3: Continuous Partner\nFROZEN at M1 (Bookkeeping Only)\nM2–M4 Not Implemented"]
    CORE --> REP["Reporting & Exports\n(JSON, CSV, MD, SARIF 2.1.0, EN/AR HTML)"]

    CORE -.->|"read-only context"| AI["AI Intelligence Layer (Advisory Only)\nHybrid RAG · KnowledgeService · Encrypted Vault\nQLoRA v1/v2/Classifier (Opt-In, Gitignored)"]
    AI -.->|"advisory explanations\n+ CWE-filtered citations"| REP
```

See detailed design records:
- [`docs/adapter1-architecture.md`](docs/adapter1-architecture.md)
- [`docs/adapter2-unified-architecture.md`](docs/adapter2-unified-architecture.md)
- [`docs/adapter3-architecture.md`](docs/adapter3-architecture.md) *(Frozen at M1)*
- [`docs/web-platform-architecture.md`](docs/web-platform-architecture.md)

---

## 7. Technology Stack

| Layer | Technologies |
|---|---|
| **Backend & Core** | Python `3.10.11`, FastAPI `0.162.5`, Uvicorn `0.54.0`, Pydantic `>=2.0` (`2.14.3` dev), `aiosqlite` `0.22.1`, `httpx` `0.28.1` |
| **Browser Verification (Optional)** | Playwright `1.65.2` + isolated Chromium runtime (Phase 6 Adapter 2 tests only) |
| **Frontend (`website/`)** | React `19.0`, TypeScript `5.7`, Vite `6.2`, Tailwind CSS `4.0`, Recharts `2.15`, Framer Motion `12`, Lucide Icons, Vitest `3.0` |
| **AI / Fine-Tuning (Optional Isolated Venv)** | `torch==2.6.0+cu124`, `transformers==4.53.3`, `peft==0.16.0`, `accelerate==1.8.1`, `bitsandbytes==0.48.2`, `safetensors` |
| **Persistence & Standards** | SQLite (shared `data/lifecycle.db`), SARIF `2.1.0`, JSON/CSV/Markdown/HTML (EN LTR + AR RTL) |
| **CI Quality Gate** | GitHub Actions (`ubuntu-latest`, Python `3.10`, Node.js `22`, strictly non-scanning) |

---

## 8. Component Breakdown

| Directory / File | Responsibility | Documentation |
|---|---|---|
| `core_engine.py` | Authoritative `Finding` model, `DeduplicationEngine`, `DatabaseManager`, `FindingsPipeline` | [`docs/platform-completion-audit.md`](docs/platform-completion-audit.md) |
| `adapters/adapter1/` | Archive upload, offline Python AST SAST, bounded JS/TS/PHP checks, SCA, SARIF/source-hint bridge, deferred `sandbox.py` | [`docs/adapter1-architecture.md`](docs/adapter1-architecture.md) · [`docs/adapter1-completion-audit.md`](docs/adapter1-completion-audit.md) |
| `adapters/adapter2/` | Authorized DAST, scope/request/budget controls, verifiers, Mission DAG, App Intelligence, Authz Matrix, Benchmark Platform | [`docs/adapter2-final-handover-report.md`](docs/adapter2-final-handover-report.md) |
| `adapters/adapter3/` | Persistent schedule store & historical regression bookkeeping (**Frozen at M1**) | [`docs/adapter3-architecture.md`](docs/adapter3-architecture.md) |
| `adapters/shared/ai/` | Shared `ModelProviderManager` and Encrypt-then-MAC secret vault | [`docs/web-platform-architecture.md`](docs/web-platform-architecture.md) |
| `ai_intelligence/` | Hybrid RAG, Knowledge Engine, ML triage runtime, enrichment, report engine, QLoRA pipeline, OpenRouter, benchmarks | [`docs/model-governance.md`](docs/model-governance.md) |
| `platform_governance/` | Persistent scope governance, session registry, RBAC, config validator, synthetic fixture replay | [`docs/platform-completion-audit.md`](docs/platform-completion-audit.md) |
| `ailook_cli/` | Unified offline administrative CLI (`ai-look` / `python -m ailook_cli`) | [`docs/cli-reference.md`](docs/cli-reference.md) |
| `api/` | Loopback FastAPI application, security middleware, AI Control Center, governance & Adapter 1/3 M1 routes | [`docs/web-platform-architecture.md`](docs/web-platform-architecture.md) |
| `website/` | React 19 Obsidian Telemetry web console | [`docs/web-platform-architecture.md`](docs/web-platform-architecture.md) |
| `reporting/` | JSON, CSV, SARIF 2.1.0, and escaped HTML report exporters | [`docs/product-status.md`](docs/product-status.md) |
| `lab/` | Controlled Docker Lab Compose definitions (unmodified; excluded from CI) | [`lab/README.md`](lab/README.md) |

---

## 9. CLI Overview

AI Look exposes **three distinct command surfaces** so administrative actions, offline replay, and authorized Adapter 2 runs are never confused:

1. **Administrative Commands (Offline Metadata Only):** `status`, `validate-config`, `scope`, `session`, `findings`, `report`, `audit`, `ai`
2. **Offline Synthetic Fixture Replay (NOT Live Assessment):** `replay list`, `replay <fixture-id> --session-id <id>`
3. **Legacy Authorized Adapter 2 Commands (via `python main.py` only):** `assess`, `retest`, `mission`

```powershell
# Platform status, component readiness & local QLoRA SHA-256 verification
ai-look --json status

# Offline configuration check
ai-look validate-config config.yaml

# Administrative scope documentation (never enables network access)
ai-look --workspace demo-ws scope create --scope-id sc-1 --name "Demo Scope" --owner "AppSec" --auth-ref "AUTH-001" --target app.local

# Offline session & deterministic synthetic fixture replay
ai-look --workspace demo-ws session create --session-id sess-1 --project-id demo --name "Walkthrough" --scope-id sc-1
ai-look --workspace demo-ws replay fixture-adapter1-static --session-id sess-1

# Export Arabic RTL HTML or SARIF 2.1.0 offline report
ai-look --workspace demo-ws report export sess-1 --format html --language ar --output .tmp/report-ar.html
ai-look --workspace demo-ws report export sess-1 --format sarif --output .tmp/report.sarif.json
```

All commands are also invocable via `python -m ailook_cli <cmd>` or `python main.py <cmd>`. Full flags, RBAC permissions, and exit codes (`0/1/2/3/4/5`) are documented in [`docs/cli-reference.md`](docs/cli-reference.md).

---

## 10. Installation Prerequisites

- **Python:** `3.10.x` (tested on `3.10.11`)
- **Node.js:** `22.x` + `npm` (for `website/`)
- **Git:** `2.x`
- **Optional — Playwright Chromium:** Only needed for Phase 6 browser-based Adapter 2 tests.
- **Optional — CUDA GPU:** Only needed for local QLoRA training/inference (isolated `.venv-qlora`; never required for core platform, CLI, API, or frontend).
- **Optional — Semgrep:** Isolated optional Adapter 1 backend (see `requirements-adapter1.txt`); not installed in core CI.

---

## 11. Local Development Setup

### Python Environment & Offline CLI

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt -r requirements-api.txt
python -m pip install --no-deps -e .
ai-look status
```

### FastAPI Loopback Backend

```powershell
python -m uvicorn api.server:app --host 127.0.0.1 --port 8420
```

### React 19 Web Console

```powershell
Set-Location website
npm ci
npm run dev
```

The development UI serves on `http://127.0.0.1:5173` and communicates with the loopback API at `http://127.0.0.1:8420`.

---

## 12. Configuration Overview

- **[`config.yaml`](config.yaml):** Development defaults (`app`, `database`, `ai`, `scan`). `ai.enabled` defaults to `false` and `scan.respect_scope` defaults to `true`. **Never** place secrets or API keys in `config.yaml`.
- **[`.env.example`](.env.example):** Placeholder-only reference for optional backend environment variables:
  - `AI_LOOK_QLORA_BASE_URL` — Optional OpenAI-compatible QLoRA serving endpoint (unset by default; no embedded credentials).
  - `GROQ_API_KEY` — Optional Groq fallback key (backend env only).
  - `OPENROUTER_API_KEY` — Optional OpenRouter benchmark key (prefer storing inside the encrypted `ModelProviderManager` vault).

Validate configuration offline at any time with:

```powershell
ai-look validate-config config.yaml
```

---

## 13. Testing Overview

AI Look separates **non-scanning CI verification** from optional browser, GPU, and controlled lab suites.

### Non-Scanning Quality Gate (Matches `.github/workflows/quality-gate.yml`)

```powershell
# 15 zero-skip Python suites (API, product contracts, AI layer, datasets, Adapter 1,
# Adapter 3 M1, scope governance, CLI, offline acceptance)
python -m pytest `
  tests/test_web_platform_api.py `
  tests/test_product_platform_contracts.py `
  tests/test_ai_intelligence_layer.py `
  tests/test_offseccyber_dataset.py `
  tests/test_offseccyber_classifier.py `
  tests/test_qlora_readiness.py `
  tests/test_openrouter_provider.py `
  tests/test_upload.py `
  tests/test_adapter1.py `
  tests/test_adapter3_contracts.py `
  tests/test_adapter3_m1.py `
  tests/test_adapter3_m1_api.py `
  tests/test_scope_governance.py `
  tests/test_cli.py `
  tests/test_offline_acceptance.py `
  -v -ra --tb=short

# Frontend checks (from website/)
npx tsc --noEmit
npx vitest run
npm run build
```

### Important Verification Caveat

- Offline fixture tests validate **software contracts, persistence, RBAC, escaping, and workflow invariants**. They do **not** validate live vulnerability detection accuracy.
- Browser verification (`tests/test_phase6_xss_verification.py`), GPU inference (`gpu_tests/test_qlora_live_gpu.py`), and Docker Lab scripts (`lab/`) are **excluded** from the core non-scanning CI gate.

---

## 14. AI Intelligence and Model Governance

All models are **advisory-only** (`authoritative_security_decision=false`). Model weights and training datasets are **excluded from GitHub**; only metadata, checksums, and evaluation records are published in [`docs/model-governance.md`](docs/model-governance.md).

| Artifact (`Qwen/Qwen2.5-1.5B-Instruct`, `Apache-2.0`) | Role | SHA-256 (prefix) | Status |
|---|---|---|---|
| `run-20261229-qwen25-1.5b-r16-s42` (`QLoRA v1`) | Bilingual EN/AR contract-explainer **baseline** | `a1c365f4dc0ad5a3…` | Trained locally (opt-in) |
| `run-offseccyber-qwen25-1.5b-qlora-v2` (`QLoRA v2`) | Mixed-data pilot | `3e7281d2d189a242…` | Experimental |
| `run-offseccyber-full-classifier-qwen25-stage1-verified` (`Arm A`) | Advisory classifier (`verified_only`, `n=1,600`) | `9c833b14c1a39a68…` | Experimental |
| `run-offseccyber-full-classifier-qwen25-stage1-verified-weak` (`Arm B`) | Advisory classifier (`verified+weak`, `n=2,400`) | `c5290e9b636cdd48…` | Experimental |

Metric families (training loss, validation loss, `n=40` contract compliance, `n=30`/`n=150` advisory classification, and unmeasured real-world performance) are strictly separated in [`docs/model-governance.md`](docs/model-governance.md). **None of these metrics represent general vulnerability detection accuracy.**

---

## 15. Data Provenance

- **Synthetic Bilingual Contract Dataset (`ai-look-qlora-explainer-contract-v2`):** Reconciled `300 + 40 = 340` unique EN/AR records (`200/100/40` disjoint splits, `0` cross-split overlap) — [`docs/qlora-dataset-audit.md`](docs/qlora-dataset-audit.md).
- **`PentesterFlow/OffsecCyber` (`e2aa04114f466659701cf999dfa27a2ebf7054ef`):** `60,517` raw records defensively curated to `47,440` (`13,077` rejected for offensive procedures, payloads, secrets/PII, tool trajectories, `<think>` traces). Repository declares `Apache-2.0`, but aggregates upstream sources requiring legal provenance review before redistributing derived weights — [`docs/offseccyber-dataset-audit.md`](docs/offseccyber-dataset-audit.md) and [`NOTICE`](NOTICE).
- **Authoritative Knowledge Feeds:** MITRE CWE seed documents, plus cache-first lookups against NVD, CISA KEV, FIRST EPSS, and OSV.
- **Missing Real-World Evaluation Set:** Private `heldout_real.jsonl` (`n=124`, `e6eaa86d…`) is **not present** in either repository or locally and has never been recreated.

---

## 16. Security and Privacy Boundaries

- **Authorized use only:** Explicit scope validation fails closed before network access.
- **Loopback web console:** `api/security.py` enforces loopback Host/Origin checks, CSRF header (`X-AILook-Client: web-console`), and CSP headers. Do not expose the local backend directly to the public internet.
- **Zero scanning in offline CLI:** `ai-look` sets `network_operations_enabled=false`; scope records never enable network activity.
- **Secret redaction & vault:** Secrets are redacted before storage/reporting and excluded from API status responses; provider keys live in the Encrypt-then-MAC vault or backend env vars.
- **Untrusted input isolation:** Uploaded archives, RAG chunks, and dataset rows are treated strictly as untrusted data.

See [`SECURITY.md`](SECURITY.md) for reporting instructions and full policy details.

---

## 17. Known Limitations

- **Adapter 1 `DockerSandbox` is deferred** (`available=False`, `NotImplementedError`). Built-in JS/TS/PHP SAST checks are intra-line patterns (not full AST); SCA supports PyPI, npm, and Packagist only.
- **Adapter 3 is frozen at M1** — Event Bus outbox (`M2`), live Monitoring SDK (`M3`), and full lifecycle reporting UI (`M4`) are not implemented.
- **Adapter 2 deferred probes:** `SESSION_MANAGEMENT_WEAKNESS` and `WEAK_TLS_CONFIGURATION` remain `BLOCKED_BY_DESIGN`; `MODE_E_EXTERNAL_PLATFORM` is `UNAVAILABLE`.
- **AI evaluation & hardware limits:** No private real-finding evaluation set (`heldout_real.jsonl`, `n=124`); full-dataset OffsecCyber classifier training (`23,297`–`38,249` rows) is **NO-GO** for a single local RTX 3060 6 GB session; Classifier Arm B Macro-F1 (`0.6019`) still trails the deterministic baseline (`0.7041`) due to rare tail classes.
- **Missing optional artifacts/services:** `models/ml_triage.json`, `GROQ_API_KEY`, default `AI_LOOK_QLORA_BASE_URL` (vLLM is Linux-only), and root `LICENSE`.
- **OpenRouter free-tier limits:** `z-ai/glm-5.3:free` is `$0/$0` in catalog but hits shared upstream `HTTP 429` (`0/3` completed).

See [`docs/engineering-gap-matrix.md`](docs/engineering-gap-matrix.md) for the complete prioritized matrix.

---

## 18. Roadmap

| Stage | Scope | Status |
|---|---|---|
| **Phases 0–25** | Core lifecycle, Scope/Request engines, SQLi/XSS/CMDi/SSRF/LFI/Path Traversal, Asset Inventory, Exploration Ledger, Mission DAG, App Intelligence, Multi-Identity Authz, Multi-Model Orchestration, Benchmark Platform | Completed baseline (`ea9aee4`) |
| **Post-Phase-25 Platform & AI** | Obsidian Telemetry Web Console, non-scanning CI, AI Intelligence Layer, QLoRA v1/v2, OffsecCyber defensive curation & Stage-1 classifier ablation, Adapter 1 hybrid architecture, Adapter 3 M1 foundation, Scope Governance, RBAC, Offline CLI | Integrated on release-prep branch |
| **Release Hygiene & Readiness** | Engineering gap matrix, model governance, README redesign, documentation index, `NOTICE`/`CONTRIBUTING`/`SECURITY`/`CITATION.cff` | Completed on `release/github-readiness-readme` |
| **Future (Gated)** | Root `LICENSE` & SBOM decision, legal review of `OffsecCyber` upstream sources, dedicated 16–24 GB GPU full classifier training, real-finding eval dataset, Adapter 1 `DockerSandbox`, Adapter 3 M2–M4 | Pending authorization, legal review, or hardware |

---

## 19. Repository Structure

```text
.
├── .github/
│   ├── PULL_REQUEST_TEMPLATE.md   # PR review checklist
│   └── workflows/
│       └── quality-gate.yml       # Non-scanning Python 3.10 + Node 22 CI
├── adapters/
│   ├── adapter1/                  # Upload, SAST, SCA, SARIF bridge, deferred sandbox
│   ├── adapter2/                  # Authorized DAST, verifiers, Mission DAG, benchmarks
│   ├── adapter3/                  # Continuous Security Partner (FROZEN at M1)
│   └── shared/                    # AI provider manager, encrypted vault, browser helpers
├── ai_intelligence/               # Hybrid RAG, Knowledge Engine, QLoRA, OpenRouter, reporting
├── ailook_cli/                    # Unified offline administrative CLI (ai-look)
├── api/                           # Loopback FastAPI backend & security middleware
├── docs/                          # Documentation index, governance, ADRs, phase audits
├── gpu_tests/                     # Optional isolated CUDA live-inference tests (not in CI)
├── lab/                           # Controlled Docker Lab Compose manifests (not in CI)
├── notification/                  # In-process event bus starter (M2 outbox not implemented)
├── platform_governance/           # Persistent scopes, sessions, RBAC, offline fixture replay
├── reporting/                     # JSON, CSV, SARIF 2.1.0, and escaped HTML exporters
├── scripts/                       # Optional offline training/audit helper scripts
├── tests/                         # Non-scanning CI suites + Adapter 2 unit/fixture suites
├── website/                       # React 19 + Vite + TypeScript Obsidian Telemetry console
├── CITATION.cff                   # Academic citation metadata
├── CONTRIBUTING.md                # Contribution rules and zero-skip test workflow
├── NOTICE                         # Third-party attributions & provenance warnings
├── SECURITY.md                    # Security policy and authorized-use boundaries
├── config.yaml                    # Secret-free development defaults
├── core_engine.py                 # Authoritative Core Engine (protected)
├── main.py                        # Root entry point & legacy Adapter 2 router
└── pyproject.toml                 # Package metadata & ai-look console script
```

---

## 20. Contribution Guidelines

Contributions should preserve Core Engine authority, advisory-only AI boundaries, fail-closed scope enforcement, Adapter 3 freeze discipline, and the zero-skip non-scanning CI gate. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).

---

## 21. License and Third-Party Attribution

- **Repository License:** No root `LICENSE` file is currently present. Pending an explicit licensing decision by the project owners, default copyright applies to original AI Look code. No license terms are asserted by this README.
- **Third-Party Notices:** Attributions and provenance caveats for `Qwen/Qwen2.5-1.5B-Instruct`, `PentesterFlow/OffsecCyber`, MITRE CWE, NVD, CISA KEV, FIRST EPSS, OSV, and optional Semgrep are documented in [`NOTICE`](NOTICE).
- **Citation:** Academic citation metadata is provided in [`CITATION.cff`](CITATION.cff).

---

## 22. Academic Project Context

AI Look is developed as a structured software-engineering and application-security graduation/academic project exploring how deterministic verification, lifecycle governance, bilingual reporting, and bounded advisory AI can be combined responsibly without inflating claims or sacrificing auditability. Historical phase audits, architectural decision records, and negative experimental findings are preserved under [`docs/`](docs/README.md) for reproducibility and academic review.
