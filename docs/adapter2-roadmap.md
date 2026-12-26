# Adapter 2 Development Roadmap

**Last Updated:** 2026-12-26  
**Guiding Principle:** Build foundations before autonomy. Every phase ships on its own feature branch, keeps protected Core/Scope/RequestEngine invariants intact, leaves all prior regressions green, and keeps **Adapter 3** (scheduling, regression, monitoring SDK, alerts) strictly outside Adapter 2.

---

## Completed Foundation (Phases 0–6 on `main` `f938c9d`)

- **Phase 0** — Core lifecycle, stable SHA-256 fingerprints, `ObservationStatus`, status-gated AI tasks.
- **Phase 1** — Adapter contract, `TestOutcome`, `CoverageRecord`, `CoverageCollector`.
- **Phase 2** — Strict fail-closed `ScopeEngine` and `_DEFAULT`-sentinel `create_context()`.
- **Phase 3** — Canonical DNS-pinned, TLS-verified, bounded `RequestEngine`.
- **Phase 4** — Unified `execute_request()`, shared atomic `BudgetManager`, `AssessmentOrchestrator`, candidate separation, redaction, passive WAF/backend detection.
- **Phase 5** — Safe Boolean differential SQLi screening and `SQLiVerifier` (PR #2, 51 focused tests).
- **Phase 6** — Safe inert-marker XSS screening and isolated Chromium `XSSVerifier` (PR #3, 25 focused tests; 319 total passing).

---

- **Phase 7** — Hardened & merged via PR #6 (`0dd33d4`, `331` tests).
- **Phase 8** — Shared Model-Agnostic Provider Manager, Encrypted Secrets, Router & Fine-Tune Prep — merged via PR #7 (`c1f7364`, `336` tests).
- **Phase 9** — Declarative Tool Registry, Approval Gates, Bounded Planner & Specialist Workers — merged via PR #8 (`acd23f4`, `340` tests).
- **Phase 10** — Scope Authorization Policy, Encrypted Session Vault & Multi-Role Authz Matrix — merged via PR #9 (`49d0612`, `343` tests).
- **Phase 11** — Generalized Independent Verifier, Extended Chromium XSS, API/Logic/Lab Verifiers, WAF Comparative & Exposure Assessors — merged via PR #10 (`d3963be`, `345` tests).
- **Phase 12** — Deterministic Retest Engine & Optional Adapter 1 Source-Hint Bridge — merged via PR #11 (`0f58c28`, `347` tests).
- **Phase 13** — Unified CLI, `main.py` Fix, SARIF 2.1.0 Export, Isolated Docker Lab Manifests & Level 3 Benchmarks — merged via PR #12 (`cdd51d3`, `350` tests).
- **Phase 14** — Host Environment Audit, Docker Compose Two-Network Isolation Repair & Lab Scope/E2E Scripts — merged via PR #13 (`7fb1e4b`, `350` baseline + `2` manifest tests). Actual Docker Desktop/WSL2 execution on Windows host is blocked pending admin elevation and reboot (`docs/phase14-environment-audit.md`).
- **Phase 15** — Canonical Vulnerability Taxonomy, `OPEN_REDIRECT`, `GRAPHQL_AUTHORIZATION_WEAKNESS`, Loopback-Gated `PATH_TRAVERSAL` & Coverage Matrix — merged via PR #14 (`4374c47`, `354` tests).
- **Phase 16** — First-Class Safe Loopback `COMMAND_INJECTION` Verification Chain (`CWE-78`) — merged via PR #15 (`b701b78`, `355` tests).
- **Phase 17** — Unified 24-Tool CLI Pipeline Runner, Planner Expansion & Real Retest Runner Wiring — implemented & verified on `phase17/end-to-end-orchestration-and-retest` (PR #16, `357` tests).

- **Workstreams:** A (Asset Intelligence) + B (Exploration Ledger) + Prompt-Injection Envelope.
- **Modules:** `adapters/adapter2/data_envelope.py`, `assets.py`, `ledger.py`, `session.py`, additive integration in `orchestrator.py` and `reporting/reporter.py`, additive `/app/portal` local fixture.
- **Dependencies:** Phases 0–6 (`ScopeEngine`, `RequestEngine`, `BudgetManager`, `BackendFingerprinter`, `CoverageCollector`, `FindingsPipeline`).
- **Non-Goals:** No LLM provider manager, no autonomous planner loop, no authenticated cookies, no new vulnerability verifiers, no Adapter 3 features.
- **Acceptance & Testing:** Canonical asset dedup, fail-closed scope classification, `LedgerScopeError` on out-of-scope intents, `ClaimConflictError` CAS fencing, anti-loop reopen preconditions, `PROVEN` deterministic proof gate, `UntrustedDataEnvelope` neutralization, SQLite round-trip + tamper detection (`EvidenceIntegrityError`), real `RequestEngine` discovery + end-to-end SQLi/XSS/WAF orchestration, full regression suite green, protected files byte-identical to `main`.

---

## Phase 8 — Shared Model-Agnostic Provider Manager & Model Router

- **Workstream:** H (AI Intelligence Integration — shared across Core and all adapters).
- **Modules:** `adapters/shared/ai/{models,secrets,manager,router,accounting}.py`, integration with `core_engine.AIAnalysisLayer` (configurable adapter without breaking existing tests) and `config.yaml` loader.
- **Dependencies:** Phase 7 (`UntrustedDataEnvelope` for prompt framing).
- **Key Deliverables:** Provider categories (`OPENAI_COMPATIBLE`, `NATIVE_PROVIDER`, `AGGREGATOR`, `CUSTOM_ENDPOINT`, `LOCAL_INFERENCE`), encrypted-at-rest key store, CRUD + `test_connection()`, per-role routing table, fallback/failover honoring cancellation & budget caps, token/cost/rate-limit accounting, health state.
- **Testing:** Mock HTTP servers for OpenAI-compatible, Anthropic, Gemini, Ollama, error/timeout failover, budget cutoff, secret non-leakage in logs/exceptions/SQLite, `AIAnalysisLayer` backward compatibility.

---

## Phase 9 — Declarative Tool Registry, Approval Gates & Bounded Autonomous Planner

- **Workstreams:** C (Autonomous Planner) + D (Worker Coordination) + E (Tool Registry).
- **Modules:** `adapters/adapter2/{tool_registry,approvals,planner,workers}.py`.
- **Dependencies:** Phase 7 (`AssetInventory`, `ExplorationLedger`), Phase 8 (`ModelRouter`, optional — must support deterministic offline mode when AI is disabled).
- **Key Deliverables:** `ToolSpec` metadata (`risk_level`, `approval_level`, Pydantic schemas, `scope_extractor`, cost estimate), human approval gate hook, deterministic offline planner + framed LLM planner emitting schema-validated `TestIntent`s, 5 non-overlapping workers with CAS claims & cancellation, deterministic stopping rules.
- **Testing:** Unauthorized tool target blocked before dispatch, `OPERATOR_REQUIRED` pauses execution, prompt-injection payload in target HTML cannot widen scope or call forbidden tools, worker crash/cancellation releases/fails claims cleanly, deterministic offline assessment runs end-to-end against local fixtures.

---

## Phase 10 — Operator-Authorized Session Vault & Multi-Role Authorization Matrix

- **Workstream:** G (Authenticated Assessment).
- **Modules:** `adapters/adapter2/{auth_session,authz_matrix}.py`, carefully reviewed additive per-call ephemeral header/cookie hook in `RequestEngine`.
- **Dependencies:** Phase 7 (`AUTH_SURFACE` assets, `auth_role` hypothesis dimension), Phase 9 (`ToolSpec`, approval gates).
- **Key Deliverables:** `IdentityProfile` (`anonymous`, `role_a`, `role_b`, `admin`), isolated encrypted/in-memory `SessionVault`, HAR/storage-state import, expiry/revocation detection, passive authenticated endpoint mapping, deterministic `AuthzMatrix` replay (IDOR/BOLA, BFLA, session cookie/logout checks), strict secret scrubbing across prompts/ledger/reports.
- **Testing:** Local 2-user + admin fixture confirming horizontal IDOR, vertical BFLA, negative non-existent-object control, revoked session → `BLOCKED`, cross-origin credential stripping, zero raw cookie/token leakage.

---

## Phase 11 — Generalized Independent Verifier & Vulnerability Verification Expansion

- **Workstream:** F (Verification Expansion) + Traffic/Evidence extensions.
- **Modules:** `adapters/adapter2/verification.py`, incremental verifiers (`cors.py`, `csrf.py`, fixture-backed `ssrf.py`/`lfi.py`/`cmd.py`, extended XSS contexts: attribute, JS-string, DOM/stored on disposable test objects).
- **Dependencies:** Phases 5–7, 9–10.
- **Key Deliverables:** Unified `VerificationContract` and `VerificationReport` protocol, optional clean-room blind replay for `HIGH`/`CRITICAL` findings, redacted screenshot hash capture for browser proofs, controlled local fixtures for every new class (zero live SSRF metadata, OS file, or shell payloads).
- **Testing:** Real loopback positive + negative-control + fail-closed/timeout/truncation fixtures for each enabled vulnerability class; zero regressions in Phases 5–6.

---

## Phase 12 — Deterministic Retest Engine & Optional Adapter 1 Source-Hint Bridge

- **Workstreams:** I (Retest Engine) + Shannon-inspired white-box correlation (optional).
- **Modules:** `adapters/adapter2/{retest,source_hints}.py`.
- **Dependencies:** Phase 7 (`AssessmentLedgerStore`), Phase 11 (`VerificationContract`), Adapter 1 SARIF/finding output format (PR #4 when merged).
- **Key Deliverables:** Fingerprint-preserving `RetestEngine` comparing prior vs. new `EvidenceArtifact` hashes (`VERIFIED → PRESENT/REOPENED`, negative-control `NOT_CONFIRMED → ABSENT/FIXED`, uncertain → `NOT_TESTED`); optional read-only `SourceHintBundle` ingestion from Adapter 1 creating untrusted hypothesis seeds with file/line/rule provenance while keeping black-box Adapter 2 independent.
- **Testing:** Full open → fixed → reopened → inconclusive lifecycle round-trip through `FindingsPipeline`; source-hint ingestion never bypasses dynamic verification.

---

## Phase 13 — Unified CLI / Service Entrypoint & SARIF 2.1.0 Export

- **Modules:** Fix `main.py` (`pipeline.db_manager.connect()`), `adapters/adapter2/cli.py`, `reporting/sarif.py`.
- **Dependencies:** Phases 7–12.
- **Key Deliverables:** Safe `config.yaml` loading, authorized CLI runner requiring explicit scope declaration file, human-readable summary + JSON/CSV/SARIF 2.1.0 export.
- **Testing:** End-to-end CLI smoke test against local fixture; SARIF 2.1.0 schema validation; deny-by-default when scope config is absent.

---

## Phase Acceptance Checklist (Applies to Phases 7–13)

1. Architecture documented.
2. Scope and threat model documented.
3. Follows existing Core & Adapter contracts.
4. Uses canonical `execute_request()` / `RequestEngine` path.
5. Scope enforcement cannot be bypassed.
6. Shared `BudgetManager` and concurrency accounting are exact.
7. Evidence is structured, redacted, and integrity-hashed.
8. Candidate and Core `Finding` separation is preserved.
9. Promotion is deterministic and proof-backed.
10. All prior regressions remain green (`0` failed, `0` skipped, `0` warnings).
11. Integration tests exercise real execution boundaries (no mock-only sign-off).
12. Security review covers failure, tampering, and bypass paths.
13. Implementation lives in the repository on a dedicated feature branch.
14. Git delivery is traceable (commits verified; remote push claimed only when verified).
15. Known limitations are documented honestly.
