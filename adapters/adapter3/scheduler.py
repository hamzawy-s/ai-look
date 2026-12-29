"""Adapter 3 M1 Scan Scheduler (lifecycle & execution-state bookkeeping ONLY).

Connects ``ScheduleDefinition`` / ``ScheduleRecord`` contracts to the persistent
SQLite ``Adapter3Store``. Intentionally does NOT invoke security scanners,
external assessment workers, or network targets.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from .contracts import (
    OverlapPolicy,
    ScheduleDefinition,
    ScheduleExecutionRecord,
    ScheduleRecord,
    ScheduleStatus,
    ScheduleTriggerType,
)
from .store import Adapter3Store


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ScanScheduler:
    """M1 schedule lifecycle manager backed by ``Adapter3Store``."""

    def __init__(self, store: Optional[Adapter3Store] = None) -> None:
        self.store = store

    def _require_store(self) -> Adapter3Store:
        if self.store is None:
            raise RuntimeError("ScanScheduler requires a connected Adapter3Store.")
        return self.store

    async def schedule(self, project_id: str, scan_config: Dict):
        """Legacy stub entrypoint — M1 records schedules via ``create_schedule`` without executing scans."""
        raise NotImplementedError(
            "Adapter 3 M1 performs schedule bookkeeping only; use create_schedule() "
            "with explicit tenant_id, workspace_id, scope_ref, and idempotency_key."
        )

    async def create_schedule(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        scope_ref: str,
        target_ref: str,
        trigger_type: ScheduleTriggerType,
        cadence_expr: str,
        adapters: Sequence[str],
        idempotency_key: str,
        created_by: str,
        overlap_policy: OverlapPolicy = OverlapPolicy.SKIP,
        enabled: bool = False,
        next_run_at: Optional[datetime] = None,
        schedule_id: Optional[str] = None,
    ) -> Tuple[ScheduleRecord, bool]:
        store = self._require_store()
        sid = schedule_id or f"sched-{uuid.uuid4().hex[:12]}"
        defn = ScheduleDefinition(
            schedule_id=sid,
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            scope_ref=scope_ref,
            target_ref=target_ref,
            trigger_type=trigger_type,
            cadence_expr=cadence_expr,
            adapters=tuple(adapters),
            overlap_policy=overlap_policy,
            enabled=enabled,
            created_by=created_by,
        )
        now = _utc_now()
        record = ScheduleRecord(
            schedule_id=defn.schedule_id,
            tenant_id=defn.tenant_id,
            workspace_id=defn.workspace_id,
            scope_ref=defn.scope_ref,
            target_ref=defn.target_ref,
            trigger_type=defn.trigger_type,
            cadence_expr=defn.cadence_expr,
            adapters=defn.adapters,
            overlap_policy=defn.overlap_policy,
            status=ScheduleStatus.ACTIVE,
            enabled=defn.enabled,
            next_run_at=next_run_at,
            idempotency_key=idempotency_key,
            dedup_key=defn.dedup_key(),
            created_by=defn.created_by,
            created_at=now,
            updated_at=now,
        )
        return await store.create_schedule(record, actor=created_by)

    async def get_schedule(
        self, schedule_id: str, *, tenant_id: str, workspace_id: str
    ) -> Optional[ScheduleRecord]:
        return await self._require_store().get_schedule(
            schedule_id, tenant_id=tenant_id, workspace_id=workspace_id
        )

    async def list_schedules(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        status: Optional[ScheduleStatus] = None,
        due_before: Optional[datetime] = None,
    ) -> List[ScheduleRecord]:
        return await self._require_store().list_schedules(
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            status=status,
            due_before=due_before,
        )

    async def list_due_schedules(
        self, *, tenant_id: str, workspace_id: str, as_of: Optional[datetime] = None
    ) -> List[ScheduleRecord]:
        """Return ACTIVE schedules with ``next_run_at <= as_of`` (does NOT execute them)."""
        cutoff = as_of or _utc_now()
        return await self._require_store().list_schedules(
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            status=ScheduleStatus.ACTIVE,
            due_before=cutoff,
        )

    async def update_schedule(
        self,
        schedule_id: str,
        *,
        tenant_id: str,
        workspace_id: str,
        actor: str,
        cadence_expr: Optional[str] = None,
        next_run_at: Optional[datetime] = None,
        enabled: Optional[bool] = None,
        status: Optional[ScheduleStatus] = None,
        overlap_policy: Optional[OverlapPolicy] = None,
    ) -> ScheduleRecord:
        store = self._require_store()
        new_dedup = None
        if cadence_expr is not None:
            existing = await store.get_schedule(
                schedule_id, tenant_id=tenant_id, workspace_id=workspace_id
            )
            if existing is not None:
                defn = ScheduleDefinition(
                    schedule_id=existing.schedule_id,
                    tenant_id=existing.tenant_id,
                    workspace_id=existing.workspace_id,
                    scope_ref=existing.scope_ref,
                    target_ref=existing.target_ref,
                    trigger_type=existing.trigger_type,
                    cadence_expr=cadence_expr,
                    adapters=existing.adapters,
                    overlap_policy=overlap_policy or existing.overlap_policy,
                    enabled=existing.enabled if enabled is None else enabled,
                    created_by=existing.created_by,
                )
                new_dedup = defn.dedup_key()
        return await store.update_schedule(
            schedule_id,
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            actor=actor,
            cadence_expr=cadence_expr,
            next_run_at=next_run_at,
            enabled=enabled,
            status=status,
            overlap_policy=overlap_policy,
            new_dedup_key=new_dedup,
        )

    async def cancel_schedule(
        self,
        schedule_id: str,
        *,
        tenant_id: str,
        workspace_id: str,
        actor: str,
        reason: str = "operator_cancelled",
    ) -> ScheduleRecord:
        return await self._require_store().cancel_schedule(
            schedule_id,
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            actor=actor,
            reason=reason,
        )

    async def record_execution(
        self,
        *,
        schedule_id: str,
        tenant_id: str,
        workspace_id: str,
        state: str,
        idempotency_key: str,
        actor: str,
        started_at: Optional[datetime] = None,
        finished_at: Optional[datetime] = None,
        triggered_by_event_id: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Tuple[ScheduleExecutionRecord, bool]:
        store = self._require_store()
        existing = await store.get_schedule(
            schedule_id, tenant_id=tenant_id, workspace_id=workspace_id
        )
        if existing is None:
            from .store import ScheduleNotFoundError

            raise ScheduleNotFoundError(f"Schedule not found: {schedule_id}")
        rec = ScheduleExecutionRecord(
            execution_id=f"exec-{uuid.uuid4().hex[:12]}",
            schedule_id=schedule_id,
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            scope_ref=existing.scope_ref,
            state=state.strip().upper(),
            idempotency_key=idempotency_key,
            started_at=started_at or _utc_now(),
            finished_at=finished_at,
            triggered_by_event_id=triggered_by_event_id,
            notes=notes,
        )
        return await store.record_execution(rec, actor=actor)

    async def list_executions(
        self, schedule_id: str, *, tenant_id: str, workspace_id: str
    ) -> List[ScheduleExecutionRecord]:
        return await self._require_store().list_executions(
            schedule_id, tenant_id=tenant_id, workspace_id=workspace_id
        )
