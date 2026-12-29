# AI Look — Platform Completion & Acceptance Audit

**Branch:** `integration/platform-cli-completion` (reconciled on `release/github-readiness-readme`) | **Baseline:** `ddf54425965fd45123ae800f87f0adeb010886cf`  
**Adapter 3 Status:** **Frozen (M1 Only)** *(untouched since `ddf5442`)*  
**Core Engine Authority:** `core_engine.py` *(untouched; sole authority for findings, status, severity, CWE, CVSS, fingerprint)*

See also [`docs/README.md`](README.md), [`docs/engineering-gap-matrix.md`](engineering-gap-matrix.md), and [`docs/model-governance.md`](model-governance.md).

---

## 1. Adapter 1 Acceptance Matrix

| Requirement | Classification | Evidence |
|---|---|---|
| Hardened ZIP & directory upload handler (`upload.py`) | **Verified** | Streaming cumulative byte cap, BOM-free, Windows reserved/ADS/symlink/encrypted/dup/conflict guards, context-manager cleanup (`tests/test_upload.py`, `27/27`). |
| Canonical SAST (`sast.py`) | **Verified** | Zero-dep Python intra-file AST taint + safe twins + secret redaction + bounded JS/TS/PHP intra-line checks (`tests/test_adapter1.py`). |
| Optional external Semgrep engine | **Partially implemented** | Isolated contract (`--metrics=off`, timeout, fail-explicit if binary missing) tested with mocks; binary intentionally NOT installed in core CI (`requirements-adapter1.txt`). |
| Canonical SCA (`deps.py`) | **Verified** | Python 3.10.11 safe (`pyproject.toml`, `requirements*.txt`, `package*.json`, `composer.*`); reuses `KnowledgeService.lookup_osv()` cache-first + offline `LocalAdvisoryProvider`. Unsupported: Go, Rust, Java, Ruby, .NET. |
| Core Finding / SARIF 2.1.0 / `SourceHintBundle` bridge (`bridge.py`) | **Verified** | Repo-relative POSIX targets, temp-dir-invariant fingerprints, `OPEN` + `requires_human_review=True`, round-trips with `adapters.adapter2.source_hints.SourceHintBundle`. |
| Controlled FastAPI API (`GET /api/v1/adapter1/status`, `POST /api/v1/adapter1/analyze-archive`) | **Verified** | CSRF/Origin/Host protected, streamed 10 MiB ZIP cap, no arbitrary path param, guaranteed cleanup. |
| Frontend status integration (`CommandCenterPage.tsx`) | **Verified** | Read-only live status with graceful degradation. |
| Isolated `DockerSandbox` (`sandbox.py`) | **Deferred** | Explicitly reports `available=False` and raises `NotImplementedError`; `lab/` untouched. |

## 2. Adapter 2 Acceptance Matrix (Phases 0–25)

| Requirement | Classification | Evidence |
|---|---|---|
| Scope & Authorization (`scope.py`, `authorization_policy.py`) | **Implemented / Verified** | Fail-closed `ScopeEngine` + UTC expiry + wildcard/exclusion/budget/auth-ref + SHA-256 policy digest & audit log. |
| Request Engine & Budget (`request.py`, `budget.py`) | **Implemented / Verified** | DNS validation & IP pinning, controlled redirects, cross-origin credential stripping, bounded timeouts/sizes, atomic reservations. |
| Safe SQLi / XSS / CMDi / SSRF / LFI / Path Traversal verifiers | **Implemented** | Phases 5, 6, 16; loopback/fixture hard-gated for active CMDi/SSRF/LFI/path traversal. Existing unit/fixture suites retained (excluded from non-scanning CI). |
| Exposure, WAF, Authz Matrix, Multi-Identity (`authz_intelligence.py`) | **Implemented** | SPA fallback shell rejection, 2-round owner proof, `SessionVault` redaction. |
| Asset Inventory, Exploration Ledger, Mission DAG (`assets.py`, `ledger.py`, `mission.py`) | **Implemented** | SQLite WAL + `PRAGMA foreign_keys = ON`, 128-bit CAS leases, cycle detection, crash recovery. |
| App Intelligence (HAR/Playwright passive graph) | **Implemented** | `GovernedTrafficRecorder` + `ApplicationStateGraph`. |
| Multi-Model Orchestration & Competitive Benchmarks | **Partially implemented** | Tested with mocks (`Mode A–D`); `MODE_E_EXTERNAL_PLATFORM` honestly `UNAVAILABLE`. |
| `SESSION_MANAGEMENT_WEAKNESS` cookie flags / `WEAK_TLS_CONFIGURATION` downgrade | **Deferred** | `BLOCKED_BY_DESIGN` to keep protected `request.py` unchanged. |

## 3. Core Engine Integration Matrix

| Integration Point | Status | Evidence |
|---|---|---|
| Canonical `Finding` schema & enums | **Verified** | Unmodified `core_engine.py`; reused identically by Adapter 1, Adapter 2, Governance, CLI, Reporting. |
| Stable IDs & `DeduplicationEngine` fingerprints | **Verified** | Invariant across temp dirs (`fixture-adapter1-static`) and merges duplicates cleanly (`fixture-core-lifecycle`). |
| Evidence provenance & redaction | **Verified** | Redacted secrets (`<redacted>`), `evidence_provenance` JSON persisted per session finding. |
| `SourceHintBundle` compatibility | **Verified** | Zero duplicated hint dataclasses; SARIF 2.1.0 round-trip tested. |
| Lifecycle transitions (`OPEN -> FIXED -> REOPENED`, `NOT_TESTED` preserved) | **Verified** | Tested in `fixture-core-lifecycle` and `tests/test_offline_acceptance.py`. |
| Workspace isolation | **Verified** | All governance scopes, sessions, findings, and audit queries enforce `workspace_id`. |
| Reporting consistency (JSON/MD/HTML/SARIF, EN/AR) | **Verified** | Escaped HTML, RTL Arabic support, consistent authority notice across CLI and API. |
| AI non-authority invariant | **Verified** | `ai_advisory_only=True`; AI cannot alter `status`, `severity`, `cwe_id`, `cvss_score`, or `scope`. |

## 4. AI Intelligence Status Matrix

| Component | Classification | Notes / Evidence |
|---|---|---|
| Hybrid RAG (`ai_intelligence/rag.py`) | **Verified** | BM25 + TF-IDF + RRF + rerank, 20 MITRE-attributed seed docs, SHA-256 index versioning, EN+AR tokenizer. |
| Knowledge Engine (`knowledge.py`, `knowledge_update.py`) | **Verified** | Cache-first NVD/CWE/KEV/EPSS/OSV; operator-triggered updates with rollback. |
| Provider Bridge & Encrypted Vault (`bridge.py`, `adapters/shared/ai/`) | **Verified** | Encrypt-then-MAC store, connection-test gate, circuit breaker, secret scrubbing. |
| AI Enrichment (`enrichment.py`) | **Verified** | Honest 6-state reporting (`ready/available/unavailable/disabled/experimental/failed`). |
| QLoRA v1 (`run-20261229-qwen25-1.5b-r16-s42`) | **Verified (Opt-In · Preserved)** | `73,911,112 B`, `392` tensors, SHA-256 `a1c365f4…`; bilingual EN/AR explainer baseline (historical `n=40` synthetic bench in [`ai-explainer-benchmark.md`](ai-explainer-benchmark.md)). |
| QLoRA v2 (`run-offseccyber-qwen25-1.5b-qlora-v2`) | **Experimental (Preserved)** | `73,911,112 B`, `392` tensors, SHA-256 `3e7281d2…`; mixed `440`-row pilot. |
| QLoRA Classifier Stage-1 (`run-offseccyber-full-classifier-qwen25`) | **Experimental (Preserved)** | Arm A `9c833b14…` (`n=1,600`), Arm B `c5290e9b…` (`n=2,400`). Full dataset = **GO**, local RTX 3060 single-session = **NO-GO** (see [`qlora-full-dataset-readiness.md`](qlora-full-dataset-readiness.md)). |
| Classical ML Triage runtime (`ml_triage.py`) | **Partially implemented** | Runtime verified with synthetic tests; `models/ml_triage.json` artifact absent pending licensing review. |
| Report Engine EN/AR & CWE citation filter (`report_engine.py`) | **Verified** | Deterministic EN/AR templates, fail-closed CWE allowlist, HTML escaping, abstention. |
| OpenRouter (`openrouter-glm-5.3-free`) | **Implemented (Upstream HTTP 429)** | `$0/$0` verified; opt-in only; circuit breaker opens cleanly. |
| Multi-Agent & Critic | **Deferred / Experimental** | Disabled by default; never enabled by presets. |
| Private real-finding eval `heldout_real.jsonl` (`n=124`) | **Missing** | Absent from both repos; all local metrics reflect synthetic/public corpora only (NOT general detection accuracy). |
