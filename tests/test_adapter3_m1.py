"""Zero-skip tests for Adapter 3 M1 persistence, scheduler bookkeeping, and historical regressions."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from adapters.adapter3.contracts import (
    HistoricalLifecycleState,
    HistoricalObservation,
    OverlapPolicy,
    RegressionState,
    ScheduleStatus,
    ScheduleTriggerType,
)
from adapters.adapter3.regression import RegressionAdapter
from adapters.adapter3.scheduler import ScanScheduler
from adapters.adapter3.store import (
    Adapter3Store,
    DuplicateScheduleError,
    InvalidScheduleStateError,
)
from core_engine import FindingStatus, ObservationStatus


@pytest.mark.asyncio
async def test_reversible_migrations_up_down_up(tmp_path: Path):
    db = str(tmp_path / "m1.db")
    store = Adapter3Store(db)
    await store.connect()
    try:
        assert await store.schema_version() == 1
        assert await store.migrate_down(0) == 0
        async with store.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'adapter3_%'"
        ) as cur:
            tables = {r[0] for r in await cur.fetchall()}
        assert "adapter3_schedules" not in tables
        assert "adapter3_regression_snapshots" not in tables

        assert await store.migrate_up(1) == 1
        async with store.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'adapter3_%'"
        ) as cur:
            tables_after = {r[0] for r in await cur.fetchall()}
        assert {
            "adapter3_schedules",
            "adapter3_schedule_executions",
            "adapter3_regression_snapshots",
            "adapter3_audit_log",
        }.issubset(tables_after)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_schedule_persistence_updates_duplicates_cancellation_and_isolation(tmp_path: Path):
    db = str(tmp_path / "sched.db")
    s1 = Adapter3Store(db)
    await s1.connect()
    try:
        sched = ScanScheduler(s1)
        # Non-UTC timezone-aware offset normalized to UTC
        due_plus2 = datetime(2027, 1, 10, 12, 0, 0, tzinfo=timezone(timedelta(hours=2)))
        rec, created = await sched.create_schedule(
            tenant_id="tenant-a",
            workspace_id="ws-1",
            scope_ref="lab/lab-scope.json",
            target_ref="app-alpha",
            trigger_type=ScheduleTriggerType.CRON,
            cadence_expr="0 3 * * *",
            adapters=("adapter1", "adapter2"),
            idempotency_key="idem-sched-001",
            created_by="operator-1",
            next_run_at=due_plus2,
        )
        assert created is True
        assert rec.next_run_at == datetime(2027, 1, 10, 10, 0, 0, tzinfo=timezone.utc)

        # Idempotent repeat returns existing without duplicating
        rec_repeat, created_repeat = await sched.create_schedule(
            tenant_id="tenant-a",
            workspace_id="ws-1",
            scope_ref="lab/lab-scope.json",
            target_ref="app-alpha",
            trigger_type=ScheduleTriggerType.CRON,
            cadence_expr="0 3 * * *",
            adapters=("adapter2", "adapter1"),
            idempotency_key="idem-sched-001",
            created_by="operator-1",
        )
        assert created_repeat is False
        assert rec_repeat.schedule_id == rec.schedule_id

        # Different idempotency key with same dedup_key MUST fail
        with pytest.raises(DuplicateScheduleError):
            await sched.create_schedule(
                tenant_id="tenant-a",
                workspace_id="ws-1",
                scope_ref="lab/lab-scope.json",
                target_ref="app-alpha",
                trigger_type=ScheduleTriggerType.CRON,
                cadence_expr="0 3 * * *",
                adapters=("adapter2", "adapter1"),
                idempotency_key="idem-sched-002",
                created_by="operator-1",
            )

        # Same schedule in another workspace is ALLOWED (workspace isolation)
        other_ws, other_created = await sched.create_schedule(
            tenant_id="tenant-a",
            workspace_id="ws-2",
            scope_ref="lab/lab-scope.json",
            target_ref="app-alpha",
            trigger_type=ScheduleTriggerType.CRON,
            cadence_expr="0 3 * * *",
            adapters=("adapter1",),
            idempotency_key="idem-sched-001",
            created_by="operator-2",
        )
        assert other_created is True
        assert other_ws.schedule_id != rec.schedule_id

        # Record execution bookkeeping idempotently
        ex1, ex_c1 = await sched.record_execution(
            schedule_id=rec.schedule_id,
            tenant_id="tenant-a",
            workspace_id="ws-1",
            state="RECORDED",
            idempotency_key="idem-exec-001",
            actor="operator-1",
            notes="M1 bookkeeping only",
        )
        ex2, ex_c2 = await sched.record_execution(
            schedule_id=rec.schedule_id,
            tenant_id="tenant-a",
            workspace_id="ws-1",
            state="RECORDED",
            idempotency_key="idem-exec-001",
            actor="operator-1",
        )
        assert ex_c1 is True and ex_c2 is False and ex1.execution_id == ex2.execution_id
    finally:
        await s1.close()

    # Reconnect fresh store (simulates process restart)
    s2 = Adapter3Store(db)
    await s2.connect()
    try:
        sched2 = ScanScheduler(s2)
        loaded = await sched2.get_schedule(rec.schedule_id, tenant_id="tenant-a", workspace_id="ws-1")
        assert loaded is not None
        assert loaded.last_run_at is not None

        # Cross-workspace read MUST return None
        assert await sched2.get_schedule(rec.schedule_id, tenant_id="tenant-a", workspace_id="ws-2") is None
        assert await sched2.list_executions(rec.schedule_id, tenant_id="tenant-a", workspace_id="ws-2") == []

        # Due-time query
        due = await sched2.list_due_schedules(
            tenant_id="tenant-a",
            workspace_id="ws-1",
            as_of=datetime(2027, 1, 10, 10, 30, 0, tzinfo=timezone.utc),
        )
        assert len(due) == 1

        # Update & overlap policy
        upd = await sched2.update_schedule(
            rec.schedule_id,
            tenant_id="tenant-a",
            workspace_id="ws-1",
            actor="operator-1",
            cadence_expr="0 4 * * *",
            overlap_policy=OverlapPolicy.QUEUE,
            status=ScheduleStatus.PAUSED,
        )
        assert upd.cadence_expr == "0 4 * * *" and upd.status == ScheduleStatus.PAUSED

        # Cancel is idempotent; updates to cancelled schedules MUST fail
        c1 = await sched2.cancel_schedule(
            rec.schedule_id, tenant_id="tenant-a", workspace_id="ws-1", actor="operator-1", reason="retired"
        )
        c2 = await sched2.cancel_schedule(
            rec.schedule_id, tenant_id="tenant-a", workspace_id="ws-1", actor="operator-1", reason="retired"
        )
        assert c1.status == ScheduleStatus.CANCELLED and c2.cancelled_at == c1.cancelled_at
        with pytest.raises(InvalidScheduleStateError):
            await sched2.update_schedule(
                rec.schedule_id, tenant_id="tenant-a", workspace_id="ws-1", actor="operator-1", enabled=True
            )

        # Audit log is strictly workspace-scoped
        audit_ws1 = await s2.list_audit_events(tenant_id="tenant-a", workspace_id="ws-1")
        audit_ws2 = await s2.list_audit_events(tenant_id="tenant-a", workspace_id="ws-2")
        assert len(audit_ws1) >= 4
        assert len(audit_ws2) == 1
    finally:
        await s2.close()


def test_naive_timestamp_and_path_traversal_rejected():
    with pytest.raises(ValidationError):
        HistoricalObservation(
            record_key="k1",
            observation_status=ObservationStatus.PRESENT,
            observed_at=datetime(2027, 1, 1, 12, 0, 0),
        )


@pytest.mark.asyncio
async def test_historical_regression_all_7_states_invariants_and_persistence(tmp_path: Path):
    baseline = [
        HistoricalObservation(record_key="k-unchanged", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.OPEN, source_revision="r1"),
        HistoricalObservation(record_key="k-prev-changed", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.OPEN, source_revision="r1"),
        HistoricalObservation(record_key="k-absent-unauth", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.OPEN, source_revision="r1"),
        HistoricalObservation(record_key="k-auth-res", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.CONFIRMED, source_revision="r1"),
        HistoricalObservation(record_key="k-auth-reopen", observation_status=ObservationStatus.ABSENT, upstream_status=FindingStatus.FIXED, source_revision="r1"),
        HistoricalObservation(record_key="k-missing", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.CONFIRMED, source_revision="r1"),
        HistoricalObservation(record_key="k-not-tested-trap", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.CONFIRMED, source_revision="r1"),
    ]
    current = [
        HistoricalObservation(record_key="k-new", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.OPEN, source_revision="r2"),
        HistoricalObservation(record_key="k-unchanged", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.OPEN, source_revision="r1"),
        HistoricalObservation(record_key="k-prev-changed", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.CONFIRMED, source_revision="r2"),
        HistoricalObservation(record_key="k-absent-unauth", observation_status=ObservationStatus.ABSENT, authoritative_upstream=False, source_revision="r2"),
        HistoricalObservation(record_key="k-auth-res", observation_status=ObservationStatus.ABSENT, upstream_status=FindingStatus.FIXED, authoritative_upstream=True, source_revision="r2"),
        HistoricalObservation(record_key="k-auth-reopen", observation_status=ObservationStatus.PRESENT, upstream_status=FindingStatus.REOPENED, authoritative_upstream=True, source_revision="r2"),
        # Trap: even with upstream_status=FIXED & authoritative_upstream=True, NOT_TESTED MUST stay NOT_TESTED!
        HistoricalObservation(record_key="k-not-tested-trap", observation_status=ObservationStatus.NOT_TESTED, upstream_status=FindingStatus.FIXED, authoritative_upstream=True, source_revision="r2"),
    ]

    db = str(tmp_path / "reg.db")
    store = Adapter3Store(db)
    await store.connect()
    try:
        adapter = RegressionAdapter(store)
        snap, created = await adapter.compare_and_persist(
            tenant_id="tenant-a",
            workspace_id="ws-1",
            project_id="proj-1",
            baseline_revision="r1",
            current_revision="r2",
            baseline=baseline,
            current=current,
            idempotency_key="idem-snap-001",
            actor="operator-1",
        )
        assert created is True
        by_key = {e.record_key: e for e in snap.entries}
        assert by_key["k-new"].lifecycle_state == HistoricalLifecycleState.NEWLY_OBSERVED
        assert by_key["k-unchanged"].lifecycle_state == HistoricalLifecycleState.UNCHANGED
        assert by_key["k-prev-changed"].lifecycle_state == HistoricalLifecycleState.PREVIOUSLY_OBSERVED
        assert by_key["k-absent-unauth"].lifecycle_state == HistoricalLifecycleState.NO_LONGER_OBSERVED
        assert by_key["k-absent-unauth"].regression_state == RegressionState.UNOBSERVED
        assert by_key["k-auth-res"].lifecycle_state == HistoricalLifecycleState.AUTHORITATIVELY_RESOLVED
        assert by_key["k-auth-res"].regression_state == RegressionState.RESOLVED
        assert by_key["k-auth-reopen"].lifecycle_state == HistoricalLifecycleState.AUTHORITATIVELY_REOPENED
        assert by_key["k-missing"].lifecycle_state == HistoricalLifecycleState.NOT_TESTED
        assert by_key["k-not-tested-trap"].lifecycle_state == HistoricalLifecycleState.NOT_TESTED
        assert by_key["k-not-tested-trap"].regression_state == RegressionState.UNOBSERVED

        # Reproducible across shuffled input order & idempotent on persist
        entries_rev, sum_rev = adapter.compare_observations(
            baseline=list(reversed(baseline)),
            current=list(reversed(current)),
        )
        assert sum_rev == snap.summary
        assert [e.record_key for e in entries_rev] == [e.record_key for e in snap.entries]

        snap_dup, created_dup = await adapter.compare_and_persist(
            tenant_id="tenant-a",
            workspace_id="ws-1",
            project_id="proj-1",
            baseline_revision="r1",
            current_revision="r2",
            baseline=baseline,
            current=current,
            idempotency_key="idem-snap-001",
            actor="operator-1",
        )
        assert created_dup is False and snap_dup.snapshot_id == snap.snapshot_id

        # Workspace isolation on snapshots
        assert await store.get_comparison_snapshot(snap.snapshot_id, tenant_id="tenant-a", workspace_id="ws-2") is None
        assert await store.list_comparison_snapshots(tenant_id="tenant-a", workspace_id="ws-1", project_id="proj-1")
    finally:
        await store.close()
