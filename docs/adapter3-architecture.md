# Adapter 3 Architecture & Readiness Specification — Continuous Security Partner

> [!IMPORTANT]
> **Status: Architecture & Typed Contracts Only — NOT Implemented as a Live Runtime.**
> Existing starter files (`adapters/adapter3/scheduler.py`, `adapters/adapter3/regression.py`, `adapters/adapter3/sdk/monitoring.js`, `notification/event_bus.py`) remain intentionally minimal stubs. Only the typed Pydantic contracts in [`adapters/adapter3/contracts.py`](../adapters/adapter3/contracts.py) and their unit tests are implemented in this phase.

## 1. Component Boundaries

Adapter 3 coordinates continuous, authorized security hygiene across four decoupled components without ever taking over Core Engine or Adapter 2 authority:

```mermaid
flowchart LR
  S["Scheduler\n(periodic/event triggers)"] -->|"verified scope ref"| A1["Adapter 1 (SAST/SCA)"]
  S -->|"verified scope ref"| A2["Adapter 2 (DAST)"]
  A1 --> C["Core Engine\n(authoritative Finding & lifecycle)"]
  A2 --> C
  C --> R["Regression Engine\n(NEW/PERSISTENT/RESOLVED/\nREOPENED/UNOBSERVED)"]
  M["Monitoring SDK\n(<5 KB, opt-in + consent)"] -->|"allowlisted telemetry"| E["Event Bus\n(idempotent, tenant-scoped)"]
  R --> E
  S --> E
  E --> AI["AI Intelligence\n(advisory EN/AR reporting)"]
```

| Boundary | Owner | Rule |
|---|---|---|
| Finding identity, fingerprinting, severity, CWE, status | **Core Engine** (`core_engine.py`) | Sole authoritative store; Adapter 3 never mutates findings directly. |
| Static code & dependency evidence | **Adapter 1** (`adapters/adapter1/`) | Emits `OPEN` findings + SARIF 2.1.0. |
| Dynamic verification & scope enforcement | **Adapter 2** (`adapters/adapter2/`) | Enforces `ScopeEngine` and `ObservationStatus`. |
| Scheduling, regression diffs, monitoring telemetry, events | **Adapter 3** (`adapters/adapter3/`) | Coordinates workflows; never bypasses scope or human review. |

## 2. Versioned Event Schemas

Implemented in `adapters/adapter3/contracts.py::EventEnvelope` and `DeliveryReceipt`:

- `schema_version`: `"ailook.adapter3.event.v1"`
- `event_id`: unique UUID/opaque identifier
- `occurred_at`: UTC ISO-8601 timestamp
- `tenant_id` & `workspace_id`: mandatory tenant/workspace scoping (no cross-tenant leakage)
- `event_type`: namespaced event string (e.g., `schedule.triggered`, `regression.classified`, `monitoring.client_error`)
- `idempotency_key`: deterministic dedup key preventing duplicate delivery side effects
- `correlation_id`: optional trace linkage across scheduler → assessment → regression → report
- `DeliveryReceipt`: tracks `delivery_status` (`PENDING`, `DELIVERED`, `RETRYING`, `DEAD_LETTER`), `attempt_count`, `last_error` (scrubbed), and `delivered_at`

## 3. Scheduler Contracts

Implemented in `ScheduleDefinition` and `ScheduleExecutionRecord`:

- **Mandatory authorization binding:** Every schedule MUST reference a `scope_ref` and `workspace_id` + `tenant_id`. Schedules without explicit scope authorization fail validation.
- **Duplicate prevention:** `ScheduleDefinition.dedup_key()` computes a deterministic SHA-256 key over `(tenant_id, workspace_id, target_ref, trigger_type, cadence_expr, sorted_adapters)`.
- **Overlap policy:** Explicit `SKIP`, `QUEUE`, or `CANCEL_PREVIOUS` (default `SKIP` to prevent runaway concurrent runs).
- **Trigger provenance:** Tracks `created_by`, `trigger_type` (`CRON`, `INTERVAL`, `EVENT`, `MANUAL`), and execution state transitions.

## 4. Regression Lifecycle Contract

Implemented in `RegressionState` and `classify_regression_transition(previous_status, current_observation, current_status)`:

| Previous Status | Current `ObservationStatus` | Current Status | Classified `RegressionState` |
|---|---|---|---|
| *(none / absent)* | `PRESENT` | `OPEN`/`CONFIRMED` | `NEW` |
| `OPEN`/`CONFIRMED`/`REOPENED` | `PRESENT` | `OPEN`/`CONFIRMED`/`REOPENED` | `PERSISTENT` |
| `OPEN`/`CONFIRMED`/`REOPENED` | `ABSENT` *(test actually executed!)* | `FIXED`/`CLOSED` or `None` | `RESOLVED` |
| `FIXED`/`CLOSED` | `PRESENT` | `OPEN`/`CONFIRMED`/`REOPENED` | `REOPENED` |
| **ANY** | **`NOT_TESTED`** *(missing observation!)* | **ANY** | **`UNOBSERVED`** *(NEVER `RESOLVED`!)* |

> [!CAUTION]
> Missing observations (`ObservationStatus.NOT_TESTED`) or skipped coverage MUST NEVER be classified as `RESOLVED` or `FIXED`.

## 5. Monitoring SDK Specification

The starter `adapters/adapter3/sdk/monitoring.js` intentionally performs **zero network requests**. Any future live implementation must satisfy `MonitoringSDKConfig` and `MonitoringTelemetryEvent`:

- **Bundle budget:** minified production bundle `<= 5,120 bytes` (`5 KB`).
- **Explicit opt-in:** `enabled=False` by default. Enabling requires BOTH `consent_granted=True` AND a valid HTTPS `endpoint_url` (loopback HTTP allowed for local dev only).
- **Opt-out kill switch:** disabling immediately halts queueing and discards unsent buffered events.
- **Event versioning & allowlist:** strictly typed event names (`js_error`, `csp_violation`, `http_status_anomaly`, `performance_vital`).
- **Forbidden fields (fail-closed validation):** `password`, `passwd`, `secret`, `token`, `api_key`, `authorization`, `cookie`, `set-cookie`, `ssn`, `credit_card`, `form_value`, `request_body`, `response_body`, `email`, `phone`, `ip_address`.

## 6. Privacy & Data-Retention Contract

Implemented in `PrivacyRetentionPolicy`:

- **Strict tenant isolation:** event bus consumers and regression queries must scope by `(tenant_id, workspace_id)`.
- **Redaction boundary:** secrets and PII are stripped/rejected at SDK ingress and before Event Bus publication.
- **Default retention bounds:** telemetry events `30 days`, schedule execution logs `90 days`, regression diff summaries `365 days`, dead-letter receipts `14 days` (configurable downward by operator policy).
- **Export & deletion:** workspace-scoped purge must delete telemetry, schedules, and delivery receipts while preserving anonymized audit log counts if required.

## 7. Integration Dependency Map

| Adapter 3 Component | Depends On | Blocks / Prerequisite |
|---|---|---|
| Persistent Scheduler | Core DB manager (`aiosqlite`), `ScopeEngine` auth ref | Job store table + leader lock for multi-worker safety |
| Regression Engine | `core_engine.Finding`, `ObservationStatus`, Coverage ledger | Approved historical scan snapshot contract |
| Event Bus | Persistent outbox table + retry worker | Replace in-memory `notification/event_bus.py` starter |
| Monitoring SDK | Operator collector endpoint + consent banner/policy | Legal/privacy review + rate-limited HTTPS ingress |

## 8. Implementation Roadmap

| Milestone | Scope | Exit Gate |
|---|---|---|
| **M1 (First Implementation Milestone)** | Persistent SQLite schedule store + Core-backed Regression Diff Engine enforcing `classify_regression_transition()` `NOT_TESTED -> UNOBSERVED` invariant. | 100% deterministic regression tests against synthetic Core histories; zero scope bypass. |
| **M2** | Persistent Event Bus outbox with idempotency keys, exponential backoff retries, dead-letter queue, and tenant-isolation tests. | Duplicate publish produces single consumer effect; cross-tenant read rejected. |
| **M3** | FastAPI read/write routes (CSRF-protected) + React UI Continuous Security view showing schedules, regressions, and delivery health. | Zero-skip API & Vitest checks; truthful empty/unavailable states. |
| **M4** | Opt-in `<5 KB` Monitoring SDK collector with consent token, strict key allowlist, PII scrubber, and retention purge job. | Bundle size check `<= 5,120 B`, zero forbidden-field leakage, opt-out test passes. |
