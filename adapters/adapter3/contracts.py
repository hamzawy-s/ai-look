"""Typed architecture contracts for Adapter 3 (Continuous Security Partner).

STATUS: **M1 Foundation Implemented** — Persistent SQLite schedule store,
scheduler lifecycle bookkeeping, historical observation comparison, and
regression snapshot persistence are implemented under ``adapters/adapter3/``.
M2 (persistent Event Bus), M3 (opt-in Monitoring SDK collector), and M4 (full
product integration) are NOT yet implemented.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from pydantic import BaseModel, Field, field_validator, model_validator

from core_engine import FindingStatus, ObservationStatus

EVENT_SCHEMA_VERSION = "ailook.adapter3.event.v1"
ADAPTER3_SCHEMA_VERSION = 1
MONITORING_MAX_BUNDLE_BYTES = 5120

FORBIDDEN_TELEMETRY_KEYS: FrozenSet[str] = frozenset({
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "authorization", "cookie", "set-cookie", "set_cookie", "session",
    "session_id", "ssn", "credit_card", "card_number", "form_value",
    "request_body", "response_body", "email", "phone", "ip_address",
})

ALLOWED_TELEMETRY_EVENTS: FrozenSet[str] = frozenset({
    "js_error",
    "csp_violation",
    "http_status_anomaly",
    "performance_vital",
})

_NON_EMPTY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _require_utc(v: datetime, field_name: str = "timestamp") -> datetime:
    if v.tzinfo is None:
        raise ValueError(f"{field_name} must be a timezone-aware timestamp")
    return v.astimezone(timezone.utc)


def _reject_traversal(v: str, field_name: str) -> str:
    clean = v.strip()
    if not clean:
        raise ValueError(f"{field_name} must not be empty")
    if ".." in clean.replace("\\", "/").split("/"):
        raise ValueError(f"{field_name} must not contain path traversal segments")
    if _WIN_DRIVE_RE.match(clean) or clean.startswith(("/", "\\\\")):
        raise ValueError(f"{field_name} must not be an absolute filesystem path")
    return clean


class DeliveryStatus(str, Enum):
    PENDING = "PENDING"
    DELIVERED = "DELIVERED"
    RETRYING = "RETRYING"
    DEAD_LETTER = "DEAD_LETTER"


class ScheduleTriggerType(str, Enum):
    CRON = "CRON"
    INTERVAL = "INTERVAL"
    EVENT = "EVENT"
    MANUAL = "MANUAL"


class OverlapPolicy(str, Enum):
    SKIP = "SKIP"
    QUEUE = "QUEUE"
    CANCEL_PREVIOUS = "CANCEL_PREVIOUS"


class ScheduleStatus(str, Enum):
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    CANCELLED = "CANCELLED"


class RegressionState(str, Enum):
    NEW = "NEW"
    PERSISTENT = "PERSISTENT"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"
    UNOBSERVED = "UNOBSERVED"


class HistoricalLifecycleState(str, Enum):
    """Fine-grained M1 historical comparison state for already-recorded observations."""

    NEWLY_OBSERVED = "NEWLY_OBSERVED"
    PREVIOUSLY_OBSERVED = "PREVIOUSLY_OBSERVED"
    UNCHANGED = "UNCHANGED"
    NO_LONGER_OBSERVED = "NO_LONGER_OBSERVED"
    AUTHORITATIVELY_RESOLVED = "AUTHORITATIVELY_RESOLVED"
    AUTHORITATIVELY_REOPENED = "AUTHORITATIVELY_REOPENED"
    NOT_TESTED = "NOT_TESTED"


class EventEnvelope(BaseModel):
    """Versioned, tenant-scoped, idempotent event envelope (used in M2)."""

    schema_version: str = Field(default=EVENT_SCHEMA_VERSION)
    event_id: str = Field(min_length=8, max_length=128)
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=3, max_length=128)
    idempotency_key: str = Field(min_length=8, max_length=256)
    correlation_id: Optional[str] = Field(default=None, max_length=128)
    payload: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("schema_version")
    @classmethod
    def _check_schema(cls, v: str) -> str:
        if v != EVENT_SCHEMA_VERSION:
            raise ValueError(f"Unsupported event schema_version: {v!r}")
        return v

    @field_validator("tenant_id", "workspace_id", "event_type")
    @classmethod
    def _check_ident(cls, v: str) -> str:
        if not _NON_EMPTY_RE.match(v.strip()):
            raise ValueError(f"Invalid identifier format: {v!r}")
        return v.strip()

    @field_validator("occurred_at")
    @classmethod
    def _ensure_tz(cls, v: datetime) -> datetime:
        return _require_utc(v, "occurred_at")


class DeliveryReceipt(BaseModel):
    """Event delivery tracking contract supporting retry and dead-letter state (M2)."""

    event_id: str
    consumer_id: str
    tenant_id: str
    workspace_id: str
    status: DeliveryStatus = DeliveryStatus.PENDING
    attempt_count: int = Field(default=0, ge=0, le=100)
    max_attempts: int = Field(default=5, ge=1, le=20)
    last_error: Optional[str] = Field(default=None, max_length=400)
    delivered_at: Optional[datetime] = None


class ScheduleDefinition(BaseModel):
    """Authorized assessment schedule bound to tenant, workspace, and scope ref."""

    schedule_id: str = Field(min_length=3, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    scope_ref: str = Field(min_length=3, max_length=256)
    target_ref: str = Field(min_length=1, max_length=256)
    trigger_type: ScheduleTriggerType
    cadence_expr: str = Field(min_length=1, max_length=128)
    adapters: Tuple[str, ...] = Field(min_length=1)
    overlap_policy: OverlapPolicy = OverlapPolicy.SKIP
    enabled: bool = False
    created_by: str = Field(min_length=1, max_length=128)

    @field_validator("scope_ref")
    @classmethod
    def _check_scope_ref(cls, v: str) -> str:
        return _reject_traversal(v, "scope_ref")

    @field_validator("target_ref")
    @classmethod
    def _check_target_ref(cls, v: str) -> str:
        return _reject_traversal(v, "target_ref")

    def dedup_key(self) -> str:
        """Deterministic key preventing duplicate identical schedules."""
        canonical = json.dumps(
            {
                "tenant_id": self.tenant_id,
                "workspace_id": self.workspace_id,
                "target_ref": self.target_ref,
                "trigger_type": self.trigger_type.value,
                "cadence_expr": self.cadence_expr.strip(),
                "adapters": sorted(a.strip().lower() for a in self.adapters),
            },
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ScheduleRecord(BaseModel):
    """Persisted M1 schedule state stored in shared SQLite via ``Adapter3Store``."""

    schedule_id: str = Field(min_length=3, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    scope_ref: str = Field(min_length=3, max_length=256)
    target_ref: str = Field(min_length=1, max_length=256)
    trigger_type: ScheduleTriggerType
    cadence_expr: str = Field(min_length=1, max_length=128)
    adapters: Tuple[str, ...] = Field(min_length=1)
    overlap_policy: OverlapPolicy = OverlapPolicy.SKIP
    status: ScheduleStatus = ScheduleStatus.ACTIVE
    enabled: bool = False
    next_run_at: Optional[datetime] = None
    last_run_at: Optional[datetime] = None
    idempotency_key: str = Field(min_length=4, max_length=256)
    dedup_key: str = Field(min_length=8, max_length=128)
    schema_version: int = ADAPTER3_SCHEMA_VERSION
    created_by: str = Field(min_length=1, max_length=128)
    created_at: datetime
    updated_at: datetime
    cancelled_at: Optional[datetime] = None
    cancellation_reason: Optional[str] = Field(default=None, max_length=400)

    @field_validator("tenant_id", "workspace_id")
    @classmethod
    def _check_ident(cls, v: str) -> str:
        if not _NON_EMPTY_RE.match(v.strip()):
            raise ValueError(f"Invalid identifier format: {v!r}")
        return v.strip()

    @field_validator("scope_ref")
    @classmethod
    def _check_scope_ref(cls, v: str) -> str:
        return _reject_traversal(v, "scope_ref")

    @field_validator("target_ref")
    @classmethod
    def _check_target_ref(cls, v: str) -> str:
        return _reject_traversal(v, "target_ref")

    @field_validator("next_run_at", "last_run_at", "cancelled_at")
    @classmethod
    def _check_opt_tz(cls, v: Optional[datetime]) -> Optional[datetime]:
        return _require_utc(v) if v is not None else None

    @field_validator("created_at", "updated_at")
    @classmethod
    def _check_req_tz(cls, v: datetime) -> datetime:
        return _require_utc(v)


class ScheduleExecutionRecord(BaseModel):
    """Immutable provenance record for a single schedule execution bookkeeping entry."""

    execution_id: str
    schedule_id: str
    tenant_id: str
    workspace_id: str
    scope_ref: str
    state: str
    idempotency_key: str = Field(default="", max_length=256)
    started_at: datetime
    finished_at: Optional[datetime] = None
    triggered_by_event_id: Optional[str] = None
    notes: Optional[str] = Field(default=None, max_length=400)

    @field_validator("started_at")
    @classmethod
    def _check_started_tz(cls, v: datetime) -> datetime:
        return _require_utc(v, "started_at")

    @field_validator("finished_at")
    @classmethod
    def _check_finished_tz(cls, v: Optional[datetime]) -> Optional[datetime]:
        return _require_utc(v, "finished_at") if v is not None else None


class HistoricalObservation(BaseModel):
    """Generic already-recorded observation used for Adapter 3 M1 comparisons."""

    record_key: str = Field(min_length=1, max_length=256)
    source_type: str = Field(default="generic_observation", min_length=1, max_length=64)
    observation_status: ObservationStatus
    upstream_status: Optional[FindingStatus] = None
    authoritative_upstream: bool = False
    source_revision: Optional[str] = Field(default=None, max_length=128)
    observed_at: Optional[datetime] = None
    provenance: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("observed_at")
    @classmethod
    def _check_obs_tz(cls, v: Optional[datetime]) -> Optional[datetime]:
        return _require_utc(v, "observed_at") if v is not None else None


class ComparisonEntry(BaseModel):
    """Single deterministic record diff entry preserving provenance & invariants."""

    record_key: str
    lifecycle_state: HistoricalLifecycleState
    regression_state: RegressionState
    previous_observation_status: Optional[ObservationStatus] = None
    current_observation_status: ObservationStatus
    previous_upstream_status: Optional[FindingStatus] = None
    current_upstream_status: Optional[FindingStatus] = None
    authoritative_upstream: bool = False
    provenance: Dict[str, Any] = Field(default_factory=dict)
    reason: str


class ComparisonSnapshotRecord(BaseModel):
    """Persisted, reproducible historical comparison snapshot."""

    snapshot_id: str = Field(min_length=3, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    project_id: str = Field(min_length=1, max_length=128)
    baseline_revision: str = Field(min_length=1, max_length=128)
    current_revision: str = Field(min_length=1, max_length=128)
    idempotency_key: str = Field(min_length=4, max_length=256)
    snapshot_at: datetime
    schema_version: int = ADAPTER3_SCHEMA_VERSION
    summary: Dict[str, int] = Field(default_factory=dict)
    entries: List[ComparisonEntry] = Field(default_factory=list)
    provenance: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("snapshot_at")
    @classmethod
    def _check_snap_tz(cls, v: datetime) -> datetime:
        return _require_utc(v, "snapshot_at")


class AuditEntry(BaseModel):
    """Tenant- and workspace-scoped Adapter 3 audit trail record."""

    audit_id: Optional[int] = None
    tenant_id: str
    workspace_id: str
    entity_type: str
    entity_id: str
    action: str
    actor: str
    occurred_at: datetime
    details: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at")
    @classmethod
    def _check_audit_tz(cls, v: datetime) -> datetime:
        return _require_utc(v, "occurred_at")


def classify_regression_transition(
    previous_status: Optional[FindingStatus],
    current_observation: ObservationStatus,
    current_status: Optional[FindingStatus] = None,
) -> RegressionState:
    """Classify a finding across two snapshots without inventing false fixes.

    Hard invariant: ``ObservationStatus.NOT_TESTED`` (missing observation) ALWAYS
    returns ``RegressionState.UNOBSERVED`` and NEVER ``RESOLVED`` / ``FIXED``.
    """
    if current_observation == ObservationStatus.NOT_TESTED:
        return RegressionState.UNOBSERVED

    if previous_status is None:
        return (
            RegressionState.NEW
            if current_observation == ObservationStatus.PRESENT
            else RegressionState.UNOBSERVED
        )

    if current_observation == ObservationStatus.ABSENT:
        if previous_status in {
            FindingStatus.OPEN,
            FindingStatus.CONFIRMED,
            FindingStatus.REOPENED,
            FindingStatus.FIXED,
        }:
            return RegressionState.RESOLVED
        return RegressionState.UNOBSERVED

    if previous_status == FindingStatus.FIXED:
        return RegressionState.REOPENED
    if current_status == FindingStatus.FIXED:
        return RegressionState.RESOLVED
    return RegressionState.PERSISTENT


def classify_historical_observation(
    baseline: Optional[HistoricalObservation],
    current: Optional[HistoricalObservation],
) -> Tuple[HistoricalLifecycleState, RegressionState, str]:
    """Compare baseline vs current already-recorded observation without inventing authority.

    Hard invariants:
    1. Missing ``current`` OR ``ObservationStatus.NOT_TESTED`` ALWAYS yields
       ``(NOT_TESTED, UNOBSERVED)`` — even if ``upstream_status == FIXED``.
    2. ``AUTHORITATIVELY_RESOLVED`` requires ``current.authoritative_upstream=True``
       AND ``current.upstream_status == FindingStatus.FIXED`` AND tested observation.
    3. ``ABSENT`` without authoritative resolution stays ``NO_LONGER_OBSERVED``
       (``UNOBSERVED``), never silently promoted to resolved.
    """
    if current is None:
        return (
            HistoricalLifecycleState.NOT_TESTED,
            RegressionState.UNOBSERVED,
            "missing_in_current_snapshot",
        )
    if current.observation_status == ObservationStatus.NOT_TESTED:
        return (
            HistoricalLifecycleState.NOT_TESTED,
            RegressionState.UNOBSERVED,
            "not_tested_never_resolved",
        )

    if current.authoritative_upstream and current.upstream_status == FindingStatus.FIXED:
        return (
            HistoricalLifecycleState.AUTHORITATIVELY_RESOLVED,
            RegressionState.RESOLVED,
            "explicit_authoritative_resolution",
        )

    if (
        baseline is not None
        and baseline.upstream_status == FindingStatus.FIXED
        and current.observation_status == ObservationStatus.PRESENT
        and current.authoritative_upstream
        and current.upstream_status in {FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.REOPENED}
    ):
        return (
            HistoricalLifecycleState.AUTHORITATIVELY_REOPENED,
            RegressionState.REOPENED,
            "explicit_authoritative_reopen",
        )

    if baseline is None:
        if current.observation_status == ObservationStatus.PRESENT:
            return (
                HistoricalLifecycleState.NEWLY_OBSERVED,
                RegressionState.NEW,
                "first_time_present_observation",
            )
        return (
            HistoricalLifecycleState.NO_LONGER_OBSERVED,
            RegressionState.UNOBSERVED,
            "absent_without_baseline",
        )

    if current.observation_status == ObservationStatus.ABSENT:
        return (
            HistoricalLifecycleState.NO_LONGER_OBSERVED,
            RegressionState.UNOBSERVED,
            "absent_without_authoritative_resolution",
        )

    # Both baseline and current exist and current is PRESENT
    if (
        baseline.observation_status == ObservationStatus.PRESENT
        and baseline.upstream_status == current.upstream_status
        and baseline.source_revision == current.source_revision
    ):
        return (
            HistoricalLifecycleState.UNCHANGED,
            RegressionState.PERSISTENT,
            "present_same_status_and_revision",
        )
    return (
        HistoricalLifecycleState.PREVIOUSLY_OBSERVED,
        RegressionState.PERSISTENT,
        "present_previously_recorded",
    )


def _contains_forbidden_key(obj: Any) -> Optional[str]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            clean = str(k).strip().lower()
            if clean in FORBIDDEN_TELEMETRY_KEYS:
                return clean
            hit = _contains_forbidden_key(v)
            if hit:
                return hit
    elif isinstance(obj, list):
        for item in obj:
            hit = _contains_forbidden_key(item)
            if hit:
                return hit
    return None


class MonitoringSDKConfig(BaseModel):
    """Explicit opt-in, privacy-bounded configuration for the client monitoring SDK (M3)."""

    enabled: bool = False
    consent_granted: bool = False
    endpoint_url: Optional[str] = None
    max_bundle_bytes: int = Field(default=MONITORING_MAX_BUNDLE_BYTES, ge=1024, le=MONITORING_MAX_BUNDLE_BYTES)
    allowed_events: FrozenSet[str] = Field(default=ALLOWED_TELEMETRY_EVENTS)
    sample_rate: float = Field(default=0.1, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_opt_in_and_consent(self) -> "MonitoringSDKConfig":
        if self.enabled:
            if not self.consent_granted:
                raise ValueError("Monitoring SDK cannot be enabled without explicit consent_granted=True")
            if not self.endpoint_url:
                raise ValueError("Monitoring SDK requires an explicit endpoint_url when enabled")
            url = self.endpoint_url.strip().lower()
            is_local_dev = url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]"))
            if not (url.startswith("https://") or is_local_dev):
                raise ValueError("Monitoring SDK endpoint_url must use https:// (or loopback http:// for local dev)")
        return self


class MonitoringTelemetryEvent(BaseModel):
    """Client-side telemetry payload rejecting credentials, cookies, form values, and PII (M3)."""

    schema_version: str = Field(default=EVENT_SCHEMA_VERSION)
    event_name: str
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_name")
    @classmethod
    def _check_allowlist(cls, v: str) -> str:
        name = v.strip().lower()
        if name not in ALLOWED_TELEMETRY_EVENTS:
            raise ValueError(f"Telemetry event {v!r} is not in allowlist {sorted(ALLOWED_TELEMETRY_EVENTS)}")
        return name

    @field_validator("metadata")
    @classmethod
    def _block_sensitive_keys(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        hit = _contains_forbidden_key(v)
        if hit:
            raise ValueError(f"Forbidden sensitive/PII telemetry field rejected: {hit!r}")
        return v


class PrivacyRetentionPolicy(BaseModel):
    """Tenant-isolated data-retention policy for Adapter 3."""

    tenant_id: str
    workspace_id: str
    telemetry_retention_days: int = Field(default=30, ge=1, le=365)
    schedule_log_retention_days: int = Field(default=90, ge=7, le=730)
    regression_summary_retention_days: int = Field(default=365, ge=30, le=1825)
    dead_letter_retention_days: int = Field(default=14, ge=1, le=90)
    strict_tenant_isolation: bool = True

    @field_validator("strict_tenant_isolation")
    @classmethod
    def _must_isolate(cls, v: bool) -> bool:
        if not v:
            raise ValueError("strict_tenant_isolation cannot be disabled")
        return v


def adapter3_readiness_status() -> Dict[str, Any]:
    """Truthful readiness status: M1 foundation implemented; M2–M4 pending."""
    return {
        "component": "adapter3",
        "implemented": False,
        "m1_implemented": True,
        "state": "m1_foundation_ready",
        "schema_version": EVENT_SCHEMA_VERSION,
        "storage_schema_version": ADAPTER3_SCHEMA_VERSION,
        "live_components": [
            "schedule_store",
            "scheduler_bookkeeping",
            "historical_regression_engine",
            "regression_snapshot_store",
        ],
        "pending_milestones": [
            "M2_event_bus_persistence",
            "M3_monitoring_sdk_privacy",
            "M4_full_product_integration",
        ],
        "contracts_ready": [
            "EventEnvelope",
            "DeliveryReceipt",
            "ScheduleDefinition",
            "ScheduleRecord",
            "ScheduleExecutionRecord",
            "HistoricalObservation",
            "ComparisonSnapshotRecord",
            "RegressionState",
            "HistoricalLifecycleState",
            "MonitoringSDKConfig",
            "MonitoringTelemetryEvent",
            "PrivacyRetentionPolicy",
        ],
        "starter_stubs": [
            "adapters/adapter3/sdk/monitoring.js",
            "notification/event_bus.py",
        ],
        "executes_security_scans": False,
        "next_milestone": "M2: Persistent Event Bus outbox with idempotency, retry/backoff, and dead-letter delivery",
    }
