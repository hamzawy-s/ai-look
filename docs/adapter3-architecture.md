# Adapter 3 Architecture & Milestone Roadmap — Continuous Security Partner

> [!IMPORTANT]
> **Status: M1 Foundation Implemented & Tested — M2, M3, and M4 NOT Implemented.**
> - **Implemented (M1):** Persistent SQLite schedule store ([`adapters/adapter3/store.py`](../adapters/adapter3/store.py)), scheduler bookkeeping ([`adapters/adapter3/scheduler.py`](../adapters/adapter3/scheduler.py)), historical regression comparison & snapshot persistence ([`adapters/adapter3/regression.py`](../adapters/adapter3/regression.py)), typed contracts ([`adapters/adapter3/contracts.py`](../adapters/adapter3/contracts.py)), and CSRF-protected M1 FastAPI routes (`/api/v1/adapter3/*`).
> - **Not Implemented:** Automated scan execution, persistent Event Bus outbox (`notification/event_bus.py` remains an in-memory starter), live Monitoring SDK collector (`adapters/adapter3/sdk/monitoring.js` remains a zero-network starter), and full continuous reporting UI.

## 1. Component Boundaries

```mermaid
flowchart LR
  S["M1: Scheduler Store\n(bookkeeping ONLY)"] -->|"future M2/M4 trigger"| A1["Adapter 1 (SAST/SCA)"]
  S -->|"future M2/M4 trigger"| A2["Adapter 2 (DAST)"]
  A1 --> C["Core Engine\n(authoritative Finding & lifecycle)"]
  A2 --> C
  C --> R["M1: Historical Regression Engine\n(NOT_TESTED -> UNOBSERVED)"]
  M["M3: Monitoring SDK\n(<5 KB, opt-in + consent)"] -.->|"planned"| E["M2: Event Bus Outbox\n(idempotent, tenant-scoped)"]
  R -.->|"M2"| E
  S -.->|"M2"| E
  E -.->|"M4"| AI["AI Intelligence\n(advisory EN/AR reporting)"]
```

| Boundary | Owner | Rule |
|---|---|---|
| Finding identity, fingerprinting, severity, CWE, status | **Core Engine** (`core_engine.py`) | Sole authoritative store; Adapter 3 never mutates findings directly. |
| Static code & dependency evidence | **Adapter 1** (`adapters/adapter1/`) | Emits `OPEN` findings + SARIF 2.1.0. |
| Dynamic verification & scope enforcement | **Adapter 2** (`adapters/adapter2/`) | Enforces `ScopeEngine` and `ObservationStatus`. |
| Scheduling bookkeeping & historical comparison | **Adapter 3 M1** (`adapters/adapter3/`) | Reuses shared SQLite `data/lifecycle.db` (no second DB service); never runs scanners. |

## 2. M1 Completed Surface

- **Schema & reversible migrations:** `adapter3_schema_migrations` tracks v1 tables (`adapter3_schedules`, `adapter3_schedule_executions`, `adapter3_regression_snapshots`, `adapter3_audit_log`) with transactional `migrate_up(1)` / `migrate_down(0)`.
- **Historical lifecycle invariant:** `classify_historical_observation()` separates all 7 states (`NEWLY_OBSERVED`, `PREVIOUSLY_OBSERVED`, `UNCHANGED`, `NO_LONGER_OBSERVED`, `AUTHORITATIVELY_RESOLVED`, `AUTHORITATIVELY_REOPENED`, `NOT_TESTED`). Missing observations and `ObservationStatus.NOT_TESTED` **never** become `RESOLVED` (even if `upstream_status=FIXED`), and `ABSENT` without `authoritative_upstream=True` stays `NO_LONGER_OBSERVED`.
- **Supported M1 API routes:**
  - `GET /api/v1/adapter3/status`
  - `GET/POST /api/v1/adapter3/schedules`, `GET/PATCH /api/v1/adapter3/schedules/{id}`, `POST /api/v1/adapter3/schedules/{id}/cancel`
  - `GET/POST /api/v1/adapter3/schedules/{id}/executions` *(bookkeeping only)*
  - `POST /api/v1/adapter3/regressions/compare`, `GET /api/v1/adapter3/regressions/snapshots[/{id}]`
  - `GET /api/v1/adapter3/audit`

## 3. Remaining Milestones (NOT Implemented)

### M2 — Event Bus Persistence & Delivery Contracts
- **Component boundaries:** Replace in-memory `notification/event_bus.py` starter with a persistent transactional outbox + consumer delivery worker; never bypass tenant scoping.
- **Dependencies:** Shared `aiosqlite` DB (`Adapter3Store` migration v2), `EventEnvelope` & `DeliveryReceipt` contracts in `adapters/adapter3/contracts.py`.
- **Data ownership:** Adapter 3 owns `adapter3_outbox_events` and `adapter3_delivery_receipts` (append-only event payloads + retry state).
- **Privacy requirements:** Scrub secrets/credentials/PII before persisting event payloads; enforce `(tenant_id, workspace_id)` isolation on every consumer subscription and read query.
- **API contracts (planned):** `GET /api/v1/adapter3/events`, `GET /api/v1/adapter3/events/{id}/receipts`, `POST /api/v1/adapter3/events/{id}/replay` (CSRF-protected, operator-only).
- **Test requirements:** Duplicate `idempotency_key` yields single consumer effect; exponential backoff retry transitions `PENDING -> RETRYING -> DEAD_LETTER`; cross-tenant consumer read rejected; migration v2 up/down clean.
- **Acceptance criteria:** Zero lost events across simulated restart; dead-letter inspection works; zero cross-tenant leakage; zero skips in CI.

### M3 — Monitoring SDK Specification & Privacy Governance
- **Component boundaries:** Build opt-in browser telemetry collector separate from Core Engine and scanners; starter `adapters/adapter3/sdk/monitoring.js` remains zero-network until explicitly enabled.
- **Dependencies:** M2 Event Bus ingress, `MonitoringSDKConfig`, `MonitoringTelemetryEvent`, `PrivacyRetentionPolicy`, legal/privacy sign-off.
- **Data ownership:** Tenant-isolated telemetry store with automatic TTL purge (`30 days` default) and workspace-scoped deletion endpoint.
- **Privacy requirements:** `enabled=False` default; requires `consent_granted=True` + HTTPS (or loopback dev); minified bundle `<= 5,120 bytes`; strict allowlist (`js_error`, `csp_violation`, `http_status_anomaly`, `performance_vital`); fail-closed rejection of `password`, `token`, `authorization`, `cookie`, `ssn`, `form_value`, `request_body`, `response_body`, `email`, `phone`, `ip_address`.
- **API contracts (planned):** `POST /api/v1/adapter3/telemetry` (consent-token gated, rate-limited), `DELETE /api/v1/adapter3/telemetry` (workspace purge).
- **Test requirements:** Minified bundle size gate `<= 5,120 B`, forbidden-key fuzz rejection, opt-out kill-switch discards buffered events, TTL retention purge test.
- **Acceptance criteria:** Zero network activity by default; zero PII/secret leakage; bundle under 5 KB; opt-out verified.

### M4 — Full Product Integration & Lifecycle Reporting
- **Component boundaries:** Connect approved schedules (M1), Event Bus (M2), and telemetry (M3) into React Continuous Security views and bilingual EN/AR lifecycle reports (advisory AI explanations via existing QLoRA v1 / deterministic templates only).
- **Dependencies:** M1, M2, M3 accepted; separate authorization required before wiring automated Adapter 1/Adapter 2 execution triggers.
- **Data ownership:** Read-only projections over Core Engine findings + Adapter 3 historical snapshots; Core remains sole authoritative store.
- **Privacy requirements:** Tenant-scoped exports, HTML escaping on all untrusted fields, zero credential exposure in API or reports.
- **API contracts (planned):** `GET /api/v1/adapter3/overview`, `POST /api/v1/adapter3/reports/lifecycle` (bilingual EN/AR).
- **Test requirements:** End-to-end mocked workflow tests (schedule -> recorded run -> regression snapshot -> event delivery -> report export), React Vitest checks with graceful degradation, HTML XSS escaping checks.
- **Acceptance criteria:** Operator can manage schedules, inspect historical trends and `UNOBSERVED`/`NOT_TESTED` gaps accurately, and export escaped EN/AR lifecycle reports with zero skips in CI.

## 4. Open Decisions Required Before M2–M4

1. Confirm multi-tenant authentication model (single local operator vs RBAC/OIDC tokens) before exposing M2/M3 externally.
2. Confirm legal/privacy consent language and telemetry retention TTLs before activating M3 Monitoring SDK.
3. Explicitly authorize whether/when Adapter 3 schedules may invoke Adapter 1 or Adapter 2 runs automatically (kept disabled in M1).
