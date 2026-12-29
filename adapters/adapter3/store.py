"""Persistent SQLite storage repository for Adapter 3 M1.

Reuses the existing shared SQLite DB file (``data/lifecycle.db`` by default)
following the repository's ``aiosqlite`` + ``PRAGMA foreign_keys = ON`` +
``PRAGMA journal_mode = WAL`` convention — NO second database service.

Scope in M1:
- Reversible schema-versioned migrations (``migrate_up`` / ``migrate_down``)
- Tenant- and workspace-isolated schedules, execution bookkeeping, historical
  comparison snapshots, and audit log
- Explicit ``BEGIN IMMEDIATE`` transactions and idempotency keys
- Never executes security scanners or mutates Core Engine findings
"""
from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Tuple

import aiosqlite

from .contracts import (
    ADAPTER3_SCHEMA_VERSION,
    AuditEntry,
    ComparisonEntry,
    ComparisonSnapshotRecord,
    OverlapPolicy,
    ScheduleExecutionRecord,
    ScheduleRecord,
    ScheduleStatus,
    ScheduleTriggerType,
)

CURRENT_SCHEMA_VERSION = ADAPTER3_SCHEMA_VERSION


class Adapter3StoreError(Exception):
    """Base error for Adapter 3 storage operations."""


class DuplicateScheduleError(Adapter3StoreError):
    """Raised when an active/paused schedule with the same dedup key already exists."""


class ScheduleNotFoundError(Adapter3StoreError):
    """Raised when a schedule does not exist inside the caller's tenant/workspace."""


class SnapshotNotFoundError(Adapter3StoreError):
    """Raised when a regression snapshot does not exist inside the caller's tenant/workspace."""


class InvalidScheduleStateError(Adapter3StoreError):
    """Raised when a requested transition is invalid (e.g., updating a cancelled schedule)."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_ts(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        raise ValueError("Timestamps must be timezone-aware")
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_ts(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    parsed = datetime.fromisoformat(val.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


_MIGRATION_1_UP: Tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS adapter3_schedules (
        schedule_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        scope_ref TEXT NOT NULL,
        target_ref TEXT NOT NULL,
        trigger_type TEXT NOT NULL,
        cadence_expr TEXT NOT NULL,
        adapters_json TEXT NOT NULL,
        overlap_policy TEXT NOT NULL,
        status TEXT NOT NULL,
        enabled INTEGER NOT NULL,
        next_run_at TEXT,
        last_run_at TEXT,
        idempotency_key TEXT NOT NULL,
        dedup_key TEXT NOT NULL,
        schema_version INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        cancelled_at TEXT,
        cancellation_reason TEXT,
        UNIQUE (tenant_id, workspace_id, idempotency_key)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_a3_sched_scope
    ON adapter3_schedules (tenant_id, workspace_id, status, next_run_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS adapter3_schedule_executions (
        execution_id TEXT PRIMARY KEY,
        schedule_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        scope_ref TEXT NOT NULL,
        state TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        triggered_by_event_id TEXT,
        notes TEXT,
        UNIQUE (tenant_id, workspace_id, idempotency_key),
        FOREIGN KEY (schedule_id) REFERENCES adapter3_schedules(schedule_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_a3_exec_sched
    ON adapter3_schedule_executions (tenant_id, workspace_id, schedule_id, started_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS adapter3_regression_snapshots (
        snapshot_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        baseline_revision TEXT NOT NULL,
        current_revision TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        snapshot_at TEXT NOT NULL,
        schema_version INTEGER NOT NULL,
        summary_json TEXT NOT NULL,
        entries_json TEXT NOT NULL,
        provenance_json TEXT NOT NULL,
        UNIQUE (tenant_id, workspace_id, idempotency_key)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_a3_snap_scope
    ON adapter3_regression_snapshots (tenant_id, workspace_id, project_id, snapshot_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS adapter3_audit_log (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        action TEXT NOT NULL,
        actor TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        details_json TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_a3_audit_scope
    ON adapter3_audit_log (tenant_id, workspace_id, audit_id)
    """,
)

_MIGRATION_1_DOWN: Tuple[str, ...] = (
    "DROP TABLE IF EXISTS adapter3_audit_log",
    "DROP TABLE IF EXISTS adapter3_regression_snapshots",
    "DROP TABLE IF EXISTS adapter3_schedule_executions",
    "DROP TABLE IF EXISTS adapter3_schedules",
)

_MIGRATIONS: List[Tuple[int, str, Tuple[str, ...], Tuple[str, ...]]] = [
    (1, "m1_schedules_regressions_audit", _MIGRATION_1_UP, _MIGRATION_1_DOWN),
]


def _row_to_schedule(row: aiosqlite.Row) -> ScheduleRecord:
    return ScheduleRecord(
        schedule_id=row["schedule_id"],
        tenant_id=row["tenant_id"],
        workspace_id=row["workspace_id"],
        scope_ref=row["scope_ref"],
        target_ref=row["target_ref"],
        trigger_type=ScheduleTriggerType(row["trigger_type"]),
        cadence_expr=row["cadence_expr"],
        adapters=tuple(json.loads(row["adapters_json"])),
        overlap_policy=OverlapPolicy(row["overlap_policy"]),
        status=ScheduleStatus(row["status"]),
        enabled=bool(row["enabled"]),
        next_run_at=_parse_ts(row["next_run_at"]),
        last_run_at=_parse_ts(row["last_run_at"]),
        idempotency_key=row["idempotency_key"],
        dedup_key=row["dedup_key"],
        schema_version=int(row["schema_version"]),
        created_by=row["created_by"],
        created_at=_parse_ts(row["created_at"]) or _utc_now(),
        updated_at=_parse_ts(row["updated_at"]) or _utc_now(),
        cancelled_at=_parse_ts(row["cancelled_at"]),
        cancellation_reason=row["cancellation_reason"],
    )


def _row_to_execution(row: aiosqlite.Row) -> ScheduleExecutionRecord:
    return ScheduleExecutionRecord(
        execution_id=row["execution_id"],
        schedule_id=row["schedule_id"],
        tenant_id=row["tenant_id"],
        workspace_id=row["workspace_id"],
        scope_ref=row["scope_ref"],
        state=row["state"],
        idempotency_key=row["idempotency_key"],
        started_at=_parse_ts(row["started_at"]) or _utc_now(),
        finished_at=_parse_ts(row["finished_at"]),
        triggered_by_event_id=row["triggered_by_event_id"],
        notes=row["notes"],
    )


def _row_to_snapshot(row: aiosqlite.Row) -> ComparisonSnapshotRecord:
    return ComparisonSnapshotRecord(
        snapshot_id=row["snapshot_id"],
        tenant_id=row["tenant_id"],
        workspace_id=row["workspace_id"],
        project_id=row["project_id"],
        baseline_revision=row["baseline_revision"],
        current_revision=row["current_revision"],
        idempotency_key=row["idempotency_key"],
        snapshot_at=_parse_ts(row["snapshot_at"]) or _utc_now(),
        schema_version=int(row["schema_version"]),
        summary=json.loads(row["summary_json"]),
        entries=[ComparisonEntry(**e) for e in json.loads(row["entries_json"])],
        provenance=json.loads(row["provenance_json"]),
    )


def _row_to_audit(row: aiosqlite.Row) -> AuditEntry:
    return AuditEntry(
        audit_id=int(row["audit_id"]),
        tenant_id=row["tenant_id"],
        workspace_id=row["workspace_id"],
        entity_type=row["entity_type"],
        entity_id=row["entity_id"],
        action=row["action"],
        actor=row["actor"],
        occurred_at=_parse_ts(row["occurred_at"]) or _utc_now(),
        details=json.loads(row["details_json"]),
    )


class Adapter3Store:
    """Async SQLite repository sharing the platform database file."""

    def __init__(self, db_path: str = "data/lifecycle.db") -> None:
        self.db_path = db_path
        self.conn: Optional[aiosqlite.Connection] = None

    async def connect(self) -> None:
        if self.conn is not None:
            return
        self.conn = await aiosqlite.connect(self.db_path, isolation_level=None)
        self.conn.row_factory = aiosqlite.Row
        await self.conn.execute("PRAGMA foreign_keys = ON")
        await self.conn.execute("PRAGMA journal_mode = WAL")
        await self.migrate_up(CURRENT_SCHEMA_VERSION)

    async def close(self) -> None:
        if self.conn is not None:
            await self.conn.close()
            self.conn = None

    def _require_conn(self) -> aiosqlite.Connection:
        if self.conn is None:
            raise RuntimeError("Adapter3Store is not connected; call connect() first.")
        return self.conn

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        conn = self._require_conn()
        await conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            await conn.execute("COMMIT")
        except Exception:
            await conn.execute("ROLLBACK")
            raise

    async def _ensure_migrations_table(self) -> None:
        conn = self._require_conn()
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS adapter3_schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )

    async def schema_version(self) -> int:
        await self._ensure_migrations_table()
        conn = self._require_conn()
        async with conn.execute("SELECT COALESCE(MAX(version), 0) FROM adapter3_schema_migrations") as cur:
            row = await cur.fetchone()
            return int(row[0]) if row else 0

    async def migrate_up(self, target_version: int = CURRENT_SCHEMA_VERSION) -> int:
        await self._ensure_migrations_table()
        current = await self.schema_version()
        for version, name, up_stmts, _down_stmts in _MIGRATIONS:
            if current < version <= target_version:
                async with self._transaction() as conn:
                    for sql in up_stmts:
                        await conn.execute(sql)
                    await conn.execute(
                        "INSERT INTO adapter3_schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                        (version, name, _fmt_ts(_utc_now())),
                    )
                current = version
        return current

    async def migrate_down(self, target_version: int = 0) -> int:
        await self._ensure_migrations_table()
        current = await self.schema_version()
        for version, _name, _up_stmts, down_stmts in reversed(_MIGRATIONS):
            if target_version < version <= current:
                async with self._transaction() as conn:
                    for sql in down_stmts:
                        await conn.execute(sql)
                    await conn.execute("DELETE FROM adapter3_schema_migrations WHERE version = ?", (version,))
                current = version - 1
        return await self.schema_version()

    async def _append_audit(
        self,
        conn: aiosqlite.Connection,
        *,
        tenant_id: str,
        workspace_id: str,
        entity_type: str,
        entity_id: str,
        action: str,
        actor: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        await conn.execute(
            """
            INSERT INTO adapter3_audit_log (
                tenant_id, workspace_id, entity_type, entity_id, action, actor, occurred_at, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                workspace_id,
                entity_type,
                entity_id,
                action,
                actor,
                _fmt_ts(_utc_now()),
                json.dumps(details or {}, sort_keys=True),
            ),
        )

    # ------------------------------------------------------------ Schedules
    async def create_schedule(
        self,
        record: ScheduleRecord,
        *,
        actor: str,
    ) -> Tuple[ScheduleRecord, bool]:
        """Persist a new schedule idempotently; returns ``(record, created)``."""
        async with self._transaction() as conn:
            async with conn.execute(
                """
                SELECT * FROM adapter3_schedules
                WHERE tenant_id = ? AND workspace_id = ? AND idempotency_key = ?
                """,
                (record.tenant_id, record.workspace_id, record.idempotency_key),
            ) as cur:
                existing = await cur.fetchone()
                if existing:
                    return _row_to_schedule(existing), False

            async with conn.execute(
                """
                SELECT schedule_id FROM adapter3_schedules
                WHERE tenant_id = ? AND workspace_id = ? AND dedup_key = ?
                  AND status IN (?, ?)
                """,
                (
                    record.tenant_id,
                    record.workspace_id,
                    record.dedup_key,
                    ScheduleStatus.ACTIVE.value,
                    ScheduleStatus.PAUSED.value,
                ),
            ) as cur:
                dup = await cur.fetchone()
                if dup:
                    raise DuplicateScheduleError(
                        f"Duplicate active/paused schedule already exists: {dup['schedule_id']}"
                    )

            await conn.execute(
                """
                INSERT INTO adapter3_schedules (
                    schedule_id, tenant_id, workspace_id, scope_ref, target_ref,
                    trigger_type, cadence_expr, adapters_json, overlap_policy,
                    status, enabled, next_run_at, last_run_at, idempotency_key,
                    dedup_key, schema_version, created_by, created_at, updated_at,
                    cancelled_at, cancellation_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.schedule_id,
                    record.tenant_id,
                    record.workspace_id,
                    record.scope_ref,
                    record.target_ref,
                    record.trigger_type.value,
                    record.cadence_expr,
                    json.dumps(list(record.adapters)),
                    record.overlap_policy.value,
                    record.status.value,
                    int(record.enabled),
                    _fmt_ts(record.next_run_at),
                    _fmt_ts(record.last_run_at),
                    record.idempotency_key,
                    record.dedup_key,
                    record.schema_version,
                    record.created_by,
                    _fmt_ts(record.created_at),
                    _fmt_ts(record.updated_at),
                    _fmt_ts(record.cancelled_at),
                    record.cancellation_reason,
                ),
            )
            await self._append_audit(
                conn,
                tenant_id=record.tenant_id,
                workspace_id=record.workspace_id,
                entity_type="schedule",
                entity_id=record.schedule_id,
                action="CREATED",
                actor=actor,
                details={"target_ref": record.target_ref, "trigger_type": record.trigger_type.value},
            )
        return record, True

    async def get_schedule(
        self, schedule_id: str, *, tenant_id: str, workspace_id: str
    ) -> Optional[ScheduleRecord]:
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT * FROM adapter3_schedules
            WHERE schedule_id = ? AND tenant_id = ? AND workspace_id = ?
            """,
            (schedule_id, tenant_id, workspace_id),
        ) as cur:
            row = await cur.fetchone()
            return _row_to_schedule(row) if row else None

    async def list_schedules(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        status: Optional[ScheduleStatus] = None,
        due_before: Optional[datetime] = None,
    ) -> List[ScheduleRecord]:
        conn = self._require_conn()
        clauses = ["tenant_id = ?", "workspace_id = ?"]
        params: List[Any] = [tenant_id, workspace_id]
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if due_before is not None:
            clauses.append("next_run_at IS NOT NULL AND next_run_at <= ?")
            params.append(_fmt_ts(due_before))
        sql = f"SELECT * FROM adapter3_schedules WHERE {' AND '.join(clauses)} ORDER BY created_at ASC"
        async with conn.execute(sql, params) as cur:
            rows = await cur.fetchall()
            return [_row_to_schedule(r) for r in rows]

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
        new_dedup_key: Optional[str] = None,
    ) -> ScheduleRecord:
        async with self._transaction() as conn:
            async with conn.execute(
                """
                SELECT * FROM adapter3_schedules
                WHERE schedule_id = ? AND tenant_id = ? AND workspace_id = ?
                """,
                (schedule_id, tenant_id, workspace_id),
            ) as cur:
                row = await cur.fetchone()
            if not row:
                raise ScheduleNotFoundError(f"Schedule not found: {schedule_id}")
            current = _row_to_schedule(row)
            if current.status == ScheduleStatus.CANCELLED:
                raise InvalidScheduleStateError("Cannot update a cancelled schedule.")

            next_status = status if status is not None else current.status
            if next_status == ScheduleStatus.CANCELLED:
                raise InvalidScheduleStateError("Use cancel_schedule() to cancel a schedule.")

            dedup = new_dedup_key if new_dedup_key is not None else current.dedup_key
            if dedup != current.dedup_key:
                async with conn.execute(
                    """
                    SELECT schedule_id FROM adapter3_schedules
                    WHERE tenant_id = ? AND workspace_id = ? AND dedup_key = ?
                      AND schedule_id != ? AND status IN (?, ?)
                    """,
                    (
                        tenant_id,
                        workspace_id,
                        dedup,
                        schedule_id,
                        ScheduleStatus.ACTIVE.value,
                        ScheduleStatus.PAUSED.value,
                    ),
                ) as cur:
                    dup = await cur.fetchone()
                    if dup:
                        raise DuplicateScheduleError(
                            f"Updated schedule collides with existing schedule: {dup['schedule_id']}"
                        )

            now = _utc_now()
            updated = current.model_copy(
                update={
                    "cadence_expr": cadence_expr.strip() if cadence_expr is not None else current.cadence_expr,
                    "next_run_at": next_run_at.astimezone(timezone.utc) if next_run_at is not None else current.next_run_at,
                    "enabled": bool(enabled) if enabled is not None else current.enabled,
                    "status": next_status,
                    "overlap_policy": overlap_policy if overlap_policy is not None else current.overlap_policy,
                    "dedup_key": dedup,
                    "updated_at": now,
                }
            )
            await conn.execute(
                """
                UPDATE adapter3_schedules
                SET cadence_expr = ?, next_run_at = ?, enabled = ?, status = ?,
                    overlap_policy = ?, dedup_key = ?, updated_at = ?
                WHERE schedule_id = ? AND tenant_id = ? AND workspace_id = ?
                """,
                (
                    updated.cadence_expr,
                    _fmt_ts(updated.next_run_at),
                    int(updated.enabled),
                    updated.status.value,
                    updated.overlap_policy.value,
                    updated.dedup_key,
                    _fmt_ts(updated.updated_at),
                    schedule_id,
                    tenant_id,
                    workspace_id,
                ),
            )
            await self._append_audit(
                conn,
                tenant_id=tenant_id,
                workspace_id=workspace_id,
                entity_type="schedule",
                entity_id=schedule_id,
                action="UPDATED",
                actor=actor,
                details={"status": updated.status.value, "enabled": updated.enabled, "cadence_expr": updated.cadence_expr},
            )
            return updated

    async def cancel_schedule(
        self,
        schedule_id: str,
        *,
        tenant_id: str,
        workspace_id: str,
        actor: str,
        reason: str = "operator_cancelled",
    ) -> ScheduleRecord:
        async with self._transaction() as conn:
            async with conn.execute(
                """
                SELECT * FROM adapter3_schedules
                WHERE schedule_id = ? AND tenant_id = ? AND workspace_id = ?
                """,
                (schedule_id, tenant_id, workspace_id),
            ) as cur:
                row = await cur.fetchone()
            if not row:
                raise ScheduleNotFoundError(f"Schedule not found: {schedule_id}")
            current = _row_to_schedule(row)
            if current.status == ScheduleStatus.CANCELLED:
                return current
            now = _utc_now()
            updated = current.model_copy(
                update={
                    "status": ScheduleStatus.CANCELLED,
                    "enabled": False,
                    "cancelled_at": now,
                    "cancellation_reason": reason[:400],
                    "updated_at": now,
                }
            )
            await conn.execute(
                """
                UPDATE adapter3_schedules
                SET status = ?, enabled = 0, cancelled_at = ?, cancellation_reason = ?, updated_at = ?
                WHERE schedule_id = ? AND tenant_id = ? AND workspace_id = ?
                """,
                (
                    updated.status.value,
                    _fmt_ts(updated.cancelled_at),
                    updated.cancellation_reason,
                    _fmt_ts(updated.updated_at),
                    schedule_id,
                    tenant_id,
                    workspace_id,
                ),
            )
            await self._append_audit(
                conn,
                tenant_id=tenant_id,
                workspace_id=workspace_id,
                entity_type="schedule",
                entity_id=schedule_id,
                action="CANCELLED",
                actor=actor,
                details={"reason": updated.cancellation_reason},
            )
            return updated

    # ------------------------------------------------- Execution bookkeeping
    async def record_execution(
        self,
        execution: ScheduleExecutionRecord,
        *,
        actor: str,
    ) -> Tuple[ScheduleExecutionRecord, bool]:
        """Record a schedule execution bookkeeping event idempotently (does NOT run scans)."""
        idem = execution.idempotency_key or f"exec-{execution.execution_id}"
        async with self._transaction() as conn:
            async with conn.execute(
                """
                SELECT * FROM adapter3_schedule_executions
                WHERE tenant_id = ? AND workspace_id = ? AND idempotency_key = ?
                """,
                (execution.tenant_id, execution.workspace_id, idem),
            ) as cur:
                existing = await cur.fetchone()
                if existing:
                    return _row_to_execution(existing), False

            async with conn.execute(
                """
                SELECT schedule_id FROM adapter3_schedules
                WHERE schedule_id = ? AND tenant_id = ? AND workspace_id = ?
                """,
                (execution.schedule_id, execution.tenant_id, execution.workspace_id),
            ) as cur:
                if not await cur.fetchone():
                    raise ScheduleNotFoundError(f"Schedule not found: {execution.schedule_id}")

            rec = execution.model_copy(update={"idempotency_key": idem})
            await conn.execute(
                """
                INSERT INTO adapter3_schedule_executions (
                    execution_id, schedule_id, tenant_id, workspace_id, scope_ref,
                    state, idempotency_key, started_at, finished_at, triggered_by_event_id, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.execution_id,
                    rec.schedule_id,
                    rec.tenant_id,
                    rec.workspace_id,
                    rec.scope_ref,
                    rec.state,
                    rec.idempotency_key,
                    _fmt_ts(rec.started_at),
                    _fmt_ts(rec.finished_at),
                    rec.triggered_by_event_id,
                    rec.notes,
                ),
            )
            await conn.execute(
                """
                UPDATE adapter3_schedules SET last_run_at = ?, updated_at = ?
                WHERE schedule_id = ? AND tenant_id = ? AND workspace_id = ?
                """,
                (_fmt_ts(rec.started_at), _fmt_ts(_utc_now()), rec.schedule_id, rec.tenant_id, rec.workspace_id),
            )
            await self._append_audit(
                conn,
                tenant_id=rec.tenant_id,
                workspace_id=rec.workspace_id,
                entity_type="schedule_execution",
                entity_id=rec.execution_id,
                action="RECORDED",
                actor=actor,
                details={"schedule_id": rec.schedule_id, "state": rec.state},
            )
            return rec, True

    async def list_executions(
        self, schedule_id: str, *, tenant_id: str, workspace_id: str
    ) -> List[ScheduleExecutionRecord]:
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT * FROM adapter3_schedule_executions
            WHERE schedule_id = ? AND tenant_id = ? AND workspace_id = ?
            ORDER BY started_at ASC
            """,
            (schedule_id, tenant_id, workspace_id),
        ) as cur:
            return [_row_to_execution(r) for r in await cur.fetchall()]

    # ------------------------------------------------- Regression snapshots
    async def save_comparison_snapshot(
        self,
        snapshot: ComparisonSnapshotRecord,
        *,
        actor: str,
    ) -> Tuple[ComparisonSnapshotRecord, bool]:
        async with self._transaction() as conn:
            async with conn.execute(
                """
                SELECT * FROM adapter3_regression_snapshots
                WHERE tenant_id = ? AND workspace_id = ? AND idempotency_key = ?
                """,
                (snapshot.tenant_id, snapshot.workspace_id, snapshot.idempotency_key),
            ) as cur:
                existing = await cur.fetchone()
                if existing:
                    return _row_to_snapshot(existing), False

            await conn.execute(
                """
                INSERT INTO adapter3_regression_snapshots (
                    snapshot_id, tenant_id, workspace_id, project_id,
                    baseline_revision, current_revision, idempotency_key,
                    snapshot_at, schema_version, summary_json, entries_json, provenance_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.snapshot_id,
                    snapshot.tenant_id,
                    snapshot.workspace_id,
                    snapshot.project_id,
                    snapshot.baseline_revision,
                    snapshot.current_revision,
                    snapshot.idempotency_key,
                    _fmt_ts(snapshot.snapshot_at),
                    snapshot.schema_version,
                    json.dumps(snapshot.summary, sort_keys=True),
                    json.dumps([e.model_dump(mode="json") for e in snapshot.entries], sort_keys=True),
                    json.dumps(snapshot.provenance, sort_keys=True),
                ),
            )
            await self._append_audit(
                conn,
                tenant_id=snapshot.tenant_id,
                workspace_id=snapshot.workspace_id,
                entity_type="regression_snapshot",
                entity_id=snapshot.snapshot_id,
                action="SAVED",
                actor=actor,
                details={
                    "project_id": snapshot.project_id,
                    "baseline_revision": snapshot.baseline_revision,
                    "current_revision": snapshot.current_revision,
                    "entry_count": len(snapshot.entries),
                },
            )
            return snapshot, True

    async def get_comparison_snapshot(
        self, snapshot_id: str, *, tenant_id: str, workspace_id: str
    ) -> Optional[ComparisonSnapshotRecord]:
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT * FROM adapter3_regression_snapshots
            WHERE snapshot_id = ? AND tenant_id = ? AND workspace_id = ?
            """,
            (snapshot_id, tenant_id, workspace_id),
        ) as cur:
            row = await cur.fetchone()
            return _row_to_snapshot(row) if row else None

    async def list_comparison_snapshots(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        project_id: Optional[str] = None,
    ) -> List[ComparisonSnapshotRecord]:
        conn = self._require_conn()
        if project_id:
            sql = """
                SELECT * FROM adapter3_regression_snapshots
                WHERE tenant_id = ? AND workspace_id = ? AND project_id = ?
                ORDER BY snapshot_at DESC
            """
            params: Sequence[Any] = (tenant_id, workspace_id, project_id)
        else:
            sql = """
                SELECT * FROM adapter3_regression_snapshots
                WHERE tenant_id = ? AND workspace_id = ?
                ORDER BY snapshot_at DESC
            """
            params = (tenant_id, workspace_id)
        async with conn.execute(sql, params) as cur:
            return [_row_to_snapshot(r) for r in await cur.fetchall()]

    # ------------------------------------------------------------ Audit log
    async def list_audit_events(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        limit: int = 100,
    ) -> List[AuditEntry]:
        conn = self._require_conn()
        clamped = max(1, min(500, int(limit)))
        async with conn.execute(
            """
            SELECT * FROM adapter3_audit_log
            WHERE tenant_id = ? AND workspace_id = ?
            ORDER BY audit_id DESC LIMIT ?
            """,
            (tenant_id, workspace_id, clamped),
        ) as cur:
            return [_row_to_audit(r) for r in await cur.fetchall()]
