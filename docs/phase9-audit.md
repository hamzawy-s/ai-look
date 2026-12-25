# Phase 9 Audit — Declarative Tool Registry, Approval Gates, Bounded Planner & Specialist Workers

**Status: IMPLEMENTED AND VERIFIED (Branch `phase9/planner-tool-coordination`).**  
Full regression suite: **`340 passed in 79.32s`** (`0` failures, `0` skips, `0` warnings).

---

## 1. Architecture & Modules Added

- `adapters/adapter2/approvals.py`: `ApprovalLevel` (`AUTO`, `OPERATOR_REQUIRED`, `FORBIDDEN`), `ApprovalDecision`, `ApprovalGate` with scan/tool/asset-scoped pre-grants, optional operator callback, fail-closed defaults, and append-only `ApprovalAuditEntry` audit log.
- `adapters/adapter2/tool_registry.py`: `ToolSpec`, `ToolInputBase` (`extra="forbid"`), `ToolRegistry` enforcing a strict 6-step gate before dispatch (registration/`FORBIDDEN` -> worker role permission -> strict Pydantic validation -> fail-closed `ScopeEngine` check -> `BudgetManager` remaining allowance -> `ApprovalGate`). Zero shell or OS-command tools exist.
- `adapters/adapter2/planner.py`: `AutonomousPlanner` supporting both **deterministic offline mode** (zero LLM required) and **framed LLM mode** (`ModelRouter` on `AIRole.ASSESSMENT_PLANNER` with `UntrustedDataEnvelope`), validating every draft against `AssetInventory`, `ToolRegistry`, anti-loop frontier deduplication, terminal hypotheses, and remaining budget.
- `adapters/adapter2/workers.py`: 5 specialist worker roles (`RECON_DISCOVERY_WORKER`, `AUTH_AUTHZ_WORKER`, `INJECTION_WORKER`, `API_LOGIC_WORKER`, `VERIFICATION_WORKER`) orchestrated by `WorkerCoordinator` with CAS `claim_token` fencing, bounded `asyncio.Semaphore`, per-intent timeouts, cooperative cancellation, crash recovery (`recover_interrupted_intents()`), and `WorkerExecutionTrace` history.
- `tests/test_phase9_planner_workers.py`: 4 focused unit, security-boundary, prompt-injection, crash-recovery, and full offline E2E autonomous tests.

## 2. Security Controls Verified

- Out-of-scope or unregistered/`FORBIDDEN` tool drafts emitted by a compromised/prompt-injected LLM are rejected before ledger creation and logged as guardrail observations (zero DNS/network requests).
- Cross-role worker invocation (`RECON_DISCOVERY_WORKER` invoking a `STATE_CHANGING` injection tool) is blocked before approval or execution.
- `OPERATOR_REQUIRED` tools defer cleanly (`AWAITING_APPROVAL`) until explicitly granted for `(scan_id, tool_id, sorted asset_ids)`.
- Injected undeclared JSON keys fail `ConfigDict(extra="forbid")` validation.
- Deterministic offline autonomous assessment discovers `/app/portal`, verifies SQLi and real Chromium XSS through the canonical `RequestEngine`, promotes findings to Core, and stops with `FRONTIER_EXHAUSTED`.

## 3. Validation Results

- `python -m compileall -q core_engine.py adapters reporting tests main.py` -> exit `0`.
- `python -m pytest tests/test_phase9_planner_workers.py -v` -> **`4 passed in 4.97s`** (`0` failed, `0` skipped, `0` warnings).
- `python -m pytest tests/ -q` -> **`340 passed in 79.32s`** (`0` failed, `0` skipped, `0` warnings).
- Protected files diff (`core_engine.py`, `adapters/adapter2/scope.py`, `adapters/adapter2/request.py`) vs `f938c9d`: empty.

## 4. Known Limitations & Deferred Work

- Offline deterministic planner currently proposes discovery, SQLi, and XSS intents for authorized GET endpoints/query parameters; authenticated, API, and new vulnerability-class intents are integrated in Phases 10–11.
- No UI dashboard for interactive operator approval; approvals use programmatic grants or callback hooks.
- Shared `AssessmentOrchestrator` context mutation in concurrent test handlers required a lock; Phase 11 adds explicit optional `target_url` arguments to `assess_sqli` and `assess_xss`.

## 5. Git Delivery

- Base `main` (Phase 8 merged): `c1f73646d24b1d953647c938b62a9384576e5327` (PR #7).
- Branch: `phase9/planner-tool-coordination`.
- Implementation Commit: `c1cbae8`.
- Pull Request: https://github.com/hamzawy-s/ai-look/pull/8
