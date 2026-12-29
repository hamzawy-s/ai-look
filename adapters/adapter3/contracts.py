"""Typed architecture contracts for Adapter 3 (Continuous Security Partner).

STATUS: Architecture & Contracts ONLY — Adapter 3 is NOT implemented as a live
runtime. These Pydantic v2 models define and enforce the event, scheduler,
regression, monitoring SDK, and privacy/retention invariants required before
M1 implementation begins.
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


class RegressionState(str, Enum):
    NEW = "NEW"
    PERSISTENT = "PERSISTENT"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"
    UNOBSERVED = "UNOBSERVED"


class EventEnvelope(BaseModel):
    """Versioned, tenant-scoped, idempotent event envelope."""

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
        if v.tzinfo is None:
            raise ValueError("occurred_at must be timezone-aware UTC timestamp")
        return v.astimezone(timezone.utc)


class DeliveryReceipt(BaseModel):
    """Event delivery tracking contract supporting retry and dead-letter state."""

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


class ScheduleExecutionRecord(BaseModel):
    """Immutable provenance record for a single scheduled run."""

    execution_id: str
    schedule_id: str
    tenant_id: str
    workspace_id: str
    scope_ref: str
    state: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    triggered_by_event_id: Optional[str] = None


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

    # current_observation == PRESENT
    if previous_status == FindingStatus.FIXED:
        return RegressionState.REOPENED
    if current_status == FindingStatus.FIXED:
        return RegressionState.RESOLVED
    return RegressionState.PERSISTENT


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
    """Explicit opt-in, privacy-bounded configuration for the client monitoring SDK."""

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
    """Client-side telemetry payload rejecting credentials, cookies, form values, and PII."""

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
    """Truthful readiness status: architecture & contracts only, NOT a live runtime."""
    return {
        "component": "adapter3",
        "implemented": False,
        "state": "architecture_only",
        "schema_version": EVENT_SCHEMA_VERSION,
        "live_components": [],
        "contracts_ready": [
            "EventEnvelope",
            "DeliveryReceipt",
            "ScheduleDefinition",
            "ScheduleExecutionRecord",
            "RegressionState",
            "MonitoringSDKConfig",
            "MonitoringTelemetryEvent",
            "PrivacyRetentionPolicy",
        ],
        "starter_stubs": [
            "adapters/adapter3/scheduler.py",
            "adapters/adapter3/regression.py",
            "adapters/adapter3/sdk/monitoring.js",
            "notification/event_bus.py",
        ],
        "next_milestone": "M1: Persistent schedule store + Core-backed regression diff engine with NOT_TESTED -> UNOBSERVED guard",
    }
