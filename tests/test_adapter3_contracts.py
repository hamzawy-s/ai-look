"""Zero-skip contract tests for Adapter 3 architecture readiness (NOT a live runtime)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from adapters.adapter3.contracts import (
    EVENT_SCHEMA_VERSION,
    MONITORING_MAX_BUNDLE_BYTES,
    DeliveryReceipt,
    DeliveryStatus,
    EventEnvelope,
    MonitoringSDKConfig,
    MonitoringTelemetryEvent,
    OverlapPolicy,
    PrivacyRetentionPolicy,
    RegressionState,
    ScheduleDefinition,
    ScheduleTriggerType,
    adapter3_readiness_status,
    classify_regression_transition,
)
from core_engine import FindingStatus, ObservationStatus

ROOT = Path(__file__).resolve().parent.parent


def test_event_envelope_and_delivery_receipt_contracts():
    ev = EventEnvelope(
        event_id="evt-00000001",
        tenant_id="tenant-a",
        workspace_id="ws-001",
        event_type="regression.classified",
        idempotency_key="idem-key-0001",
        payload={"count": 3},
    )
    assert ev.schema_version == EVENT_SCHEMA_VERSION
    assert ev.occurred_at.tzinfo == timezone.utc

    with pytest.raises(ValidationError):
        EventEnvelope(
            event_id="evt-bad",
            schema_version="wrong.v0",
            tenant_id="t",
            workspace_id="w",
            event_type="x.y",
            idempotency_key="idem-12345678",
        )

    # Naive timestamps rejected
    with pytest.raises(ValidationError):
        EventEnvelope(
            event_id="evt-00000002",
            occurred_at=datetime(2026, 12, 29, 12, 0, 0),
            tenant_id="tenant-a",
            workspace_id="ws-001",
            event_type="schedule.triggered",
            idempotency_key="idem-key-0002",
        )

    rec = DeliveryReceipt(
        event_id=ev.event_id,
        consumer_id="report-consumer",
        tenant_id=ev.tenant_id,
        workspace_id=ev.workspace_id,
        status=DeliveryStatus.RETRYING,
        attempt_count=2,
    )
    assert rec.status == DeliveryStatus.RETRYING


def test_schedule_dedup_key_and_scope_binding():
    s1 = ScheduleDefinition(
        schedule_id="sched-1",
        tenant_id="tenant-a",
        workspace_id="ws-001",
        scope_ref="lab/lab-scope.json",
        target_ref="app-alpha",
        trigger_type=ScheduleTriggerType.CRON,
        cadence_expr="0 2 * * *",
        adapters=("adapter2", "adapter1"),
        overlap_policy=OverlapPolicy.SKIP,
        created_by="operator",
    )
    s2 = s1.model_copy(update={"schedule_id": "sched-2", "adapters": ("adapter1", "adapter2")})
    assert s1.dedup_key() == s2.dedup_key()
    assert s1.enabled is False

    # Missing scope_ref must fail validation
    with pytest.raises(ValidationError):
        s1.model_copy(update={"scope_ref": ""})
        ScheduleDefinition(**{**s1.model_dump(), "scope_ref": ""})


def test_regression_transition_never_treats_not_tested_as_resolved():
    # Hard safety invariant: missing observation (NOT_TESTED) MUST be UNOBSERVED
    for prev in (None, FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.FIXED, FindingStatus.REOPENED):
        assert classify_regression_transition(prev, ObservationStatus.NOT_TESTED) == RegressionState.UNOBSERVED

    assert classify_regression_transition(None, ObservationStatus.PRESENT, FindingStatus.OPEN) == RegressionState.NEW
    assert classify_regression_transition(FindingStatus.OPEN, ObservationStatus.PRESENT, FindingStatus.OPEN) == RegressionState.PERSISTENT
    assert classify_regression_transition(FindingStatus.CONFIRMED, ObservationStatus.ABSENT, None) == RegressionState.RESOLVED
    assert classify_regression_transition(FindingStatus.FIXED, ObservationStatus.PRESENT, FindingStatus.OPEN) == RegressionState.REOPENED


def test_monitoring_sdk_opt_in_consent_bundle_budget_and_privacy():
    # Default disabled makes zero network calls
    default_cfg = MonitoringSDKConfig()
    assert default_cfg.enabled is False
    assert default_cfg.max_bundle_bytes <= MONITORING_MAX_BUNDLE_BYTES

    # Enabling without consent fails closed
    with pytest.raises(ValidationError, match="consent_granted"):
        MonitoringSDKConfig(enabled=True, consent_granted=False, endpoint_url="https://collect.example/v1")

    # Enabling with non-HTTPS non-loopback fails closed
    with pytest.raises(ValidationError, match="https"):
        MonitoringSDKConfig(enabled=True, consent_granted=True, endpoint_url="http://remote.example/v1")

    # Valid opt-in with consent
    ok_cfg = MonitoringSDKConfig(enabled=True, consent_granted=True, endpoint_url="https://collect.example/v1")
    assert ok_cfg.enabled is True

    # Starter JS bundle stays well below 5 KB
    js_path = ROOT / "adapters" / "adapter3" / "sdk" / "monitoring.js"
    assert js_path.is_file()
    assert js_path.stat().st_size < MONITORING_MAX_BUNDLE_BYTES

    # Telemetry allowlist and sensitive-key rejection
    ok_ev = MonitoringTelemetryEvent(event_name="js_error", metadata={"code": "E_NULL", "route": "/home"})
    assert ok_ev.event_name == "js_error"

    with pytest.raises(ValidationError):
        MonitoringTelemetryEvent(event_name="custom_unapproved", metadata={})

    for bad_key in ("password", "token", "authorization", "cookie", "email", "ssn", "form_value"):
        with pytest.raises(ValidationError, match="Forbidden sensitive/PII"):
            MonitoringTelemetryEvent(event_name="js_error", metadata={"nested": {bad_key: "redacted"}})


def test_privacy_retention_and_truthful_readiness_status():
    pol = PrivacyRetentionPolicy(tenant_id="tenant-a", workspace_id="ws-001")
    assert pol.strict_tenant_isolation is True
    with pytest.raises(ValidationError):
        PrivacyRetentionPolicy(tenant_id="tenant-a", workspace_id="ws-001", strict_tenant_isolation=False)

    st = adapter3_readiness_status()
    assert st["implemented"] is False
    assert st["m1_implemented"] is True
    assert st["state"] == "m1_foundation_ready"
    assert "schedule_store" in st["live_components"]
    assert st["executes_security_scans"] is False
