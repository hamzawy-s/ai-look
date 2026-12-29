"""Persistent SQLite repository for administrative scope governance & offline sessions.

Reuses the existing shared SQLite DB file (``data/lifecycle.db``) with
``PRAGMA foreign_keys = ON``, ``PRAGMA journal_mode = WAL``, and explicit
``BEGIN IMMEDIATE`` transactions — NO second database service.
"""
from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Tuple

import aiosqlite

from .models import (
    AdminSessionRecord,
    GovernanceAuditRecord,
    ScopeGovernanceRecord,
    ScopeRevisionRecord,
    SessionFindingRecord,
    TargetInventoryItem,
)

CURRENT_GOVERNANCE_SCHEMA_VERSION = 1


class GovernanceStoreError(Exception):
    """Base error for platform governance storage."""


class ScopeNotFoundError(GovernanceStoreError):
    """Raised when a scope record is missing in the caller's workspace."""


class SessionNotFoundError(GovernanceStoreError):
    """Raised when a session record is missing in the caller's workspace."""


class ExpiredScopeError(GovernanceStoreError):
    """Raised when an operation attempts to use an expired scope authorization."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("Timestamps must be timezone-aware")
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_ts(val: str) -> datetime:
    parsed = datetime.fromisoformat(val.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


_MIGRATION_1_UP: Tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS platform_scopes (
        scope_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        name TEXT NOT NULL,
        authorized_owner TEXT NOT NULL,
        authorization_reference TEXT NOT NULL,
        valid_from TEXT NOT NULL,
        valid_until TEXT NOT NULL,
        targets_json TEXT NOT NULL,
        exclusions_json TEXT NOT NULL,
        version INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_pg_scopes_ws
    ON platform_scopes (workspace_id, scope_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS platform_scope_revisions (
        revision_id TEXT PRIMARY KEY,
        scope_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        version INTEGER NOT NULL,
        changed_by TEXT NOT NULL,
        changed_at TEXT NOT NULL,
        change_summary TEXT NOT NULL,
        policy_digest TEXT NOT NULL,
        snapshot_json TEXT NOT NULL,
        FOREIGN KEY (scope_id) REFERENCES platform_scopes(scope_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS platform_sessions (
        session_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        name TEXT NOT NULL,
        scope_id TEXT NOT NULL,
        scope_version INTEGER NOT NULL,
        scope_authorization_status TEXT NOT NULL,
        status TEXT NOT NULL,
        mode TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        FOREIGN KEY (scope_id) REFERENCES platform_scopes(scope_id) ON DELETE RESTRICT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_pg_sessions_ws
    ON platform_sessions (workspace_id, session_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS platform_session_findings (
        workspace_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        finding_type TEXT NOT NULL,
        target TEXT NOT NULL,
        parameter TEXT NOT NULL,
        method TEXT,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL,
        cvss_score REAL,
        risk_score REAL NOT NULL,
        status TEXT NOT NULL,
        observation_status TEXT NOT NULL,
        cwe_id TEXT,
        source TEXT NOT NULL,
        remediation TEXT NOT NULL,
        requires_human_review INTEGER NOT NULL,
        evidence_json TEXT NOT NULL,
        provenance_json TEXT NOT NULL,
        lifecycle_json TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, session_id, fingerprint),
        FOREIGN KEY (session_id) REFERENCES platform_sessions(session_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS platform_audit_log (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id TEXT NOT NULL,
        session_id TEXT,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        action TEXT NOT NULL,
        actor TEXT NOT NULL,
        role TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        details_json TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_pg_audit_ws
    ON platform_audit_log (workspace_id, session_id, audit_id)
    """,
)

_MIGRATION_1_DOWN: Tuple[str, ...] = (
    "DROP TABLE IF EXISTS platform_audit_log",
    "DROP TABLE IF EXISTS platform_session_findings",
    "DROP TABLE IF EXISTS platform_sessions",
    "DROP TABLE IF EXISTS platform_scope_revisions",
    "DROP TABLE IF EXISTS platform_scopes",
)

_MIGRATIONS = [
    (1, "v1_scope_governance_sessions_findings_audit", _MIGRATION_1_UP, _MIGRATION_1_DOWN),
]


def _row_to_scope(row: aiosqlite.Row) -> ScopeGovernanceRecord:
    return ScopeGovernanceRecord(
        scope_id=row["scope_id"],
        workspace_id=row["workspace_id"],
        name=row["name"],
        authorized_owner=row["authorized_owner"],
        authorization_reference=row["authorization_reference"],
        valid_from=_parse_ts(row["valid_from"]),
        valid_until=_parse_ts(row["valid_until"]),
        targets=[TargetInventoryItem(**t) for t in json.loads(row["targets_json"])],
        exclusions=json.loads(row["exclusions_json"]),
        version=int(row["version"]),
        activates_network_operations=False,
        created_by=row["created_by"],
        created_at=_parse_ts(row["created_at"]),
        updated_at=_parse_ts(row["updated_at"]),
    )


def _row_to_revision(row: aiosqlite.Row) -> ScopeRevisionRecord:
    return ScopeRevisionRecord(
        revision_id=row["revision_id"],
        scope_id=row["scope_id"],
        workspace_id=row["workspace_id"],
        version=int(row["version"]),
        changed_by=row["changed_by"],
        changed_at=_parse_ts(row["changed_at"]),
        change_summary=row["change_summary"],
        policy_digest=row["policy_digest"],
        snapshot=json.loads(row["snapshot_json"]),
    )


def _row_to_session(row: aiosqlite.Row) -> AdminSessionRecord:
    return AdminSessionRecord(
        session_id=row["session_id"],
        workspace_id=row["workspace_id"],
        project_id=row["project_id"],
        name=row["name"],
        scope_id=row["scope_id"],
        scope_version=int(row["scope_version"]),
        scope_authorization_status=row["scope_authorization_status"],
        status=row["status"],
        mode="offline_fixture",
        created_by=row["created_by"],
        created_at=_parse_ts(row["created_at"]),
        updated_at=_parse_ts(row["updated_at"]),
        metadata=json.loads(row["metadata_json"]),
    )


def _row_to_finding(row: aiosqlite.Row) -> SessionFindingRecord:
    return SessionFindingRecord(
        finding_id=row["finding_id"],
        fingerprint=row["fingerprint"],
        session_id=row["session_id"],
        workspace_id=row["workspace_id"],
        scan_id=row["scan_id"],
        finding_type=row["finding_type"],
        target=row["target"],
        parameter=row["parameter"],
        method=row["method"],
        severity=row["severity"],
        confidence=float(row["confidence"]),
        cvss_score=row["cvss_score"],
        risk_score=float(row["risk_score"]),
        status=row["status"],
        observation_status=row["observation_status"],
        cwe_id=row["cwe_id"],
        source=row["source"],
        remediation=row["remediation"],
        requires_human_review=bool(row["requires_human_review"]),
        evidence=json.loads(row["evidence_json"]),
        evidence_provenance=json.loads(row["provenance_json"]),
        lifecycle_history=json.loads(row["lifecycle_json"]),
        ai_advisory_only=True,
        recorded_at=_parse_ts(row["recorded_at"]),
    )


def _row_to_audit(row: aiosqlite.Row) -> GovernanceAuditRecord:
    return GovernanceAuditRecord(
        audit_id=int(row["audit_id"]),
        workspace_id=row["workspace_id"],
        session_id=row["session_id"],
        entity_type=row["entity_type"],
        entity_id=row["entity_id"],
        action=row["action"],
        actor=row["actor"],
        role=row["role"],
        occurred_at=_parse_ts(row["occurred_at"]),
        details=json.loads(row["details_json"]),
    )


class PlatformGovernanceStore:
    """Async SQLite repository sharing ``data/lifecycle.db``."""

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
        await self.migrate_up(CURRENT_GOVERNANCE_SCHEMA_VERSION)

    async def close(self) -> None:
        if self.conn is not None:
            await self.conn.close()
            self.conn = None

    def _require_conn(self) -> aiosqlite.Connection:
        if self.conn is None:
            raise RuntimeError("PlatformGovernanceStore not connected; call connect() first.")
        return self.conn

    @asynccontextmanager
    async def _tx(self) -> AsyncIterator[aiosqlite.Connection]:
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
            CREATE TABLE IF NOT EXISTS platform_schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )

    async def schema_version(self) -> int:
        await self._ensure_migrations_table()
        async with self._require_conn().execute(
            "SELECT COALESCE(MAX(version), 0) FROM platform_schema_migrations"
        ) as cur:
            row = await cur.fetchone()
            return int(row[0]) if row else 0

    async def migrate_up(self, target_version: int = CURRENT_GOVERNANCE_SCHEMA_VERSION) -> int:
        await self._ensure_migrations_table()
        current = await self.schema_version()
        for version, name, up_stmts, _down_stmts in _MIGRATIONS:
            if current < version <= target_version:
                async with self._tx() as conn:
                    for sql in up_stmts:
                        await conn.execute(sql)
                    await conn.execute(
                        "INSERT INTO platform_schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                        (version, name, _fmt_ts(_utc_now())),
                    )
                current = version
        return current

    async def migrate_down(self, target_version: int = 0) -> int:
        await self._ensure_migrations_table()
        current = await self.schema_version()
        for version, _name, _up_stmts, down_stmts in reversed(_MIGRATIONS):
            if target_version < version <= current:
                async with self._tx() as conn:
                    for sql in down_stmts:
                        await conn.execute(sql)
                    await conn.execute(
                        "DELETE FROM platform_schema_migrations WHERE version = ?", (version,)
                    )
                current = version - 1
        return await self.schema_version()

    async def _audit(
        self,
        conn: aiosqlite.Connection,
        *,
        workspace_id: str,
        session_id: Optional[str],
        entity_type: str,
        entity_id: str,
        action: str,
        actor: str,
        role: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        await conn.execute(
            """
            INSERT INTO platform_audit_log (
                workspace_id, session_id, entity_type, entity_id, action, actor, role, occurred_at, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                workspace_id,
                session_id,
                entity_type,
                entity_id,
                action,
                actor,
                role,
                _fmt_ts(_utc_now()),
                json.dumps(details or {}, sort_keys=True),
            ),
        )

    # ------------------------------------------------------------ Scopes
    async def create_scope(
        self,
        record: ScopeGovernanceRecord,
        *,
        actor: str,
        role: str,
        change_summary: str = "Initial scope governance record",
    ) -> ScopeGovernanceRecord:
        async with self._tx() as conn:
            await conn.execute(
                """
                INSERT INTO platform_scopes (
                    scope_id, workspace_id, name, authorized_owner, authorization_reference,
                    valid_from, valid_until, targets_json, exclusions_json, version,
                    created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.scope_id,
                    record.workspace_id,
                    record.name,
                    record.authorized_owner,
                    record.authorization_reference,
                    _fmt_ts(record.valid_from),
                    _fmt_ts(record.valid_until),
                    json.dumps([t.model_dump(mode="json") for t in record.targets]),
                    json.dumps(record.exclusions),
                    record.version,
                    record.created_by,
                    _fmt_ts(record.created_at),
                    _fmt_ts(record.updated_at),
                ),
            )
            await conn.execute(
                """
                INSERT INTO platform_scope_revisions (
                    revision_id, scope_id, workspace_id, version, changed_by, changed_at,
                    change_summary, policy_digest, snapshot_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"srev-{uuid.uuid4().hex[:12]}",
                    record.scope_id,
                    record.workspace_id,
                    record.version,
                    actor,
                    _fmt_ts(record.updated_at),
                    change_summary,
                    record.policy_digest(),
                    json.dumps(record.model_dump(mode="json"), sort_keys=True),
                ),
            )
            await self._audit(
                conn,
                workspace_id=record.workspace_id,
                session_id=None,
                entity_type="scope",
                entity_id=record.scope_id,
                action="CREATED",
                actor=actor,
                role=role,
                details={
                    "version": record.version,
                    "authorization_status": record.authorization_status(),
                    "activates_network_operations": False,
                },
            )
        return record

    async def get_scope(self, scope_id: str, *, workspace_id: str) -> Optional[ScopeGovernanceRecord]:
        async with self._require_conn().execute(
            "SELECT * FROM platform_scopes WHERE scope_id = ? AND workspace_id = ?",
            (scope_id, workspace_id),
        ) as cur:
            row = await cur.fetchone()
            return _row_to_scope(row) if row else None

    async def list_scopes(self, *, workspace_id: str) -> List[ScopeGovernanceRecord]:
        async with self._require_conn().execute(
            "SELECT * FROM platform_scopes WHERE workspace_id = ? ORDER BY created_at ASC",
            (workspace_id,),
        ) as cur:
            return [_row_to_scope(r) for r in await cur.fetchall()]

    async def update_scope(
        self,
        scope_id: str,
        *,
        workspace_id: str,
        actor: str,
        role: str,
        change_summary: str,
        name: Optional[str] = None,
        authorized_owner: Optional[str] = None,
        authorization_reference: Optional[str] = None,
        valid_from: Optional[datetime] = None,
        valid_until: Optional[datetime] = None,
        targets: Optional[List[TargetInventoryItem]] = None,
        exclusions: Optional[List[str]] = None,
    ) -> ScopeGovernanceRecord:
        async with self._tx() as conn:
            async with conn.execute(
                "SELECT * FROM platform_scopes WHERE scope_id = ? AND workspace_id = ?",
                (scope_id, workspace_id),
            ) as cur:
                row = await cur.fetchone()
            if not row:
                raise ScopeNotFoundError(f"Scope not found: {scope_id}")
            current = _row_to_scope(row)
            now = _utc_now()
            updated = ScopeGovernanceRecord(
                scope_id=current.scope_id,
                workspace_id=current.workspace_id,
                name=name if name is not None else current.name,
                authorized_owner=authorized_owner if authorized_owner is not None else current.authorized_owner,
                authorization_reference=(
                    authorization_reference
                    if authorization_reference is not None
                    else current.authorization_reference
                ),
                valid_from=valid_from if valid_from is not None else current.valid_from,
                valid_until=valid_until if valid_until is not None else current.valid_until,
                targets=targets if targets is not None else current.targets,
                exclusions=exclusions if exclusions is not None else current.exclusions,
                version=current.version + 1,
                activates_network_operations=False,
                created_by=current.created_by,
                created_at=current.created_at,
                updated_at=now,
            )
            await conn.execute(
                """
                UPDATE platform_scopes
                SET name = ?, authorized_owner = ?, authorization_reference = ?,
                    valid_from = ?, valid_until = ?, targets_json = ?, exclusions_json = ?,
                    version = ?, updated_at = ?
                WHERE scope_id = ? AND workspace_id = ?
                """,
                (
                    updated.name,
                    updated.authorized_owner,
                    updated.authorization_reference,
                    _fmt_ts(updated.valid_from),
                    _fmt_ts(updated.valid_until),
                    json.dumps([t.model_dump(mode="json") for t in updated.targets]),
                    json.dumps(updated.exclusions),
                    updated.version,
                    _fmt_ts(updated.updated_at),
                    scope_id,
                    workspace_id,
                ),
            )
            await conn.execute(
                """
                INSERT INTO platform_scope_revisions (
                    revision_id, scope_id, workspace_id, version, changed_by, changed_at,
                    change_summary, policy_digest, snapshot_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"srev-{uuid.uuid4().hex[:12]}",
                    updated.scope_id,
                    updated.workspace_id,
                    updated.version,
                    actor,
                    _fmt_ts(now),
                    change_summary,
                    updated.policy_digest(),
                    json.dumps(updated.model_dump(mode="json"), sort_keys=True),
                ),
            )
            await self._audit(
                conn,
                workspace_id=workspace_id,
                session_id=None,
                entity_type="scope",
                entity_id=scope_id,
                action="UPDATED",
                actor=actor,
                role=role,
                details={"version": updated.version, "summary": change_summary},
            )
            return updated

    async def list_scope_revisions(
        self, scope_id: str, *, workspace_id: str
    ) -> List[ScopeRevisionRecord]:
        async with self._require_conn().execute(
            """
            SELECT * FROM platform_scope_revisions
            WHERE scope_id = ? AND workspace_id = ?
            ORDER BY version ASC
            """,
            (scope_id, workspace_id),
        ) as cur:
            return [_row_to_revision(r) for r in await cur.fetchall()]

    # ------------------------------------------------------------ Sessions
    async def create_session(
        self,
        *,
        workspace_id: str,
        project_id: str,
        name: str,
        scope_id: str,
        actor: str,
        role: str,
        session_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        allow_expired_inspection: bool = False,
        now: Optional[datetime] = None,
    ) -> AdminSessionRecord:
        async with self._tx() as conn:
            async with conn.execute(
                "SELECT * FROM platform_scopes WHERE scope_id = ? AND workspace_id = ?",
                (scope_id, workspace_id),
            ) as cur:
                srow = await cur.fetchone()
            if not srow:
                raise ScopeNotFoundError(f"Scope not found in workspace '{workspace_id}': {scope_id}")
            scope = _row_to_scope(srow)
            auth_status = scope.authorization_status(now)
            if auth_status == "EXPIRED" and not allow_expired_inspection:
                raise ExpiredScopeError(
                    f"Scope '{scope_id}' authorization expired at {scope.valid_until.isoformat()}."
                )

            sid = session_id or f"sess-{uuid.uuid4().hex[:12]}"
            ts = now.astimezone(timezone.utc) if now else _utc_now()
            rec = AdminSessionRecord(
                session_id=sid,
                workspace_id=workspace_id,
                project_id=project_id,
                name=name,
                scope_id=scope.scope_id,
                scope_version=scope.version,
                scope_authorization_status=auth_status,
                status="CREATED",
                mode="offline_fixture",
                created_by=actor,
                created_at=ts,
                updated_at=ts,
                metadata=metadata or {},
            )
            await conn.execute(
                """
                INSERT INTO platform_sessions (
                    session_id, workspace_id, project_id, name, scope_id, scope_version,
                    scope_authorization_status, status, mode, created_by, created_at, updated_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.session_id,
                    rec.workspace_id,
                    rec.project_id,
                    rec.name,
                    rec.scope_id,
                    rec.scope_version,
                    rec.scope_authorization_status,
                    rec.status,
                    rec.mode,
                    rec.created_by,
                    _fmt_ts(rec.created_at),
                    _fmt_ts(rec.updated_at),
                    json.dumps(rec.metadata, sort_keys=True),
                ),
            )
            await self._audit(
                conn,
                workspace_id=workspace_id,
                session_id=rec.session_id,
                entity_type="session",
                entity_id=rec.session_id,
                action="CREATED",
                actor=actor,
                role=role,
                details={
                    "scope_id": rec.scope_id,
                    "scope_version": rec.scope_version,
                    "scope_authorization_status": rec.scope_authorization_status,
                    "mode": rec.mode,
                },
            )
            return rec

    async def get_session(self, session_id: str, *, workspace_id: str) -> Optional[AdminSessionRecord]:
        async with self._require_conn().execute(
            "SELECT * FROM platform_sessions WHERE session_id = ? AND workspace_id = ?",
            (session_id, workspace_id),
        ) as cur:
            row = await cur.fetchone()
            return _row_to_session(row) if row else None

    async def list_sessions(self, *, workspace_id: str) -> List[AdminSessionRecord]:
        async with self._require_conn().execute(
            "SELECT * FROM platform_sessions WHERE workspace_id = ? ORDER BY created_at DESC",
            (workspace_id,),
        ) as cur:
            return [_row_to_session(r) for r in await cur.fetchall()]

    # ------------------------------------------------------------ Findings
    async def record_session_findings(
        self,
        *,
        workspace_id: str,
        session_id: str,
        findings: Sequence[SessionFindingRecord],
        actor: str,
        role: str,
        fixture_id: str,
        mark_replayed: bool = True,
    ) -> int:
        async with self._tx() as conn:
            async with conn.execute(
                "SELECT session_id FROM platform_sessions WHERE session_id = ? AND workspace_id = ?",
                (session_id, workspace_id),
            ) as cur:
                if not await cur.fetchone():
                    raise SessionNotFoundError(f"Session not found: {session_id}")

            for f in findings:
                async with conn.execute(
                    """
                    SELECT lifecycle_json FROM platform_session_findings
                    WHERE workspace_id = ? AND session_id = ? AND fingerprint = ?
                    """,
                    (workspace_id, session_id, f.fingerprint),
                ) as cur:
                    prev = await cur.fetchone()
                hist = json.loads(prev["lifecycle_json"]) if prev else []
                hist.extend(f.lifecycle_history)
                await conn.execute(
                    """
                    INSERT OR REPLACE INTO platform_session_findings (
                        workspace_id, session_id, fingerprint, finding_id, scan_id, finding_type,
                        target, parameter, method, severity, confidence, cvss_score, risk_score,
                        status, observation_status, cwe_id, source, remediation, requires_human_review,
                        evidence_json, provenance_json, lifecycle_json, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        workspace_id,
                        session_id,
                        f.fingerprint,
                        f.finding_id,
                        f.scan_id,
                        f.finding_type,
                        f.target,
                        f.parameter,
                        f.method,
                        f.severity,
                        f.confidence,
                        f.cvss_score,
                        f.risk_score,
                        f.status,
                        f.observation_status,
                        f.cwe_id,
                        f.source,
                        f.remediation,
                        int(f.requires_human_review),
                        json.dumps(f.evidence),
                        json.dumps(f.evidence_provenance, sort_keys=True),
                        json.dumps(hist, sort_keys=True),
                        _fmt_ts(f.recorded_at),
                    ),
                )

            if mark_replayed:
                await conn.execute(
                    """
                    UPDATE platform_sessions SET status = 'REPLAYED', updated_at = ?
                    WHERE session_id = ? AND workspace_id = ?
                    """,
                    (_fmt_ts(_utc_now()), session_id, workspace_id),
                )
            await self._audit(
                conn,
                workspace_id=workspace_id,
                session_id=session_id,
                entity_type="replay",
                entity_id=fixture_id,
                action="OFFLINE_REPLAY_RECORDED",
                actor=actor,
                role=role,
                details={"finding_count": len(findings), "network_used": False},
            )
            return len(findings)

    async def list_session_findings(
        self,
        *,
        workspace_id: str,
        session_id: str,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        source: Optional[str] = None,
        cwe_id: Optional[str] = None,
    ) -> List[SessionFindingRecord]:
        clauses = ["workspace_id = ?", "session_id = ?"]
        params: List[Any] = [workspace_id, session_id]
        if severity:
            clauses.append("UPPER(severity) = ?")
            params.append(severity.strip().upper())
        if status:
            clauses.append("UPPER(status) = ?")
            params.append(status.strip().upper())
        if source:
            clauses.append("UPPER(source) LIKE ?")
            params.append(f"%{source.strip().upper()}%")
        if cwe_id:
            clauses.append("UPPER(COALESCE(cwe_id, '')) = ?")
            params.append(cwe_id.strip().upper())
        sql = f"SELECT * FROM platform_session_findings WHERE {' AND '.join(clauses)} ORDER BY risk_score DESC, finding_type ASC"
        async with self._require_conn().execute(sql, params) as cur:
            return [_row_to_finding(r) for r in await cur.fetchall()]

    async def get_session_finding(
        self, *, workspace_id: str, session_id: str, finding_id_or_fp: str
    ) -> Optional[SessionFindingRecord]:
        async with self._require_conn().execute(
            """
            SELECT * FROM platform_session_findings
            WHERE workspace_id = ? AND session_id = ?
              AND (finding_id = ? OR fingerprint = ?)
            """,
            (workspace_id, session_id, finding_id_or_fp, finding_id_or_fp),
        ) as cur:
            row = await cur.fetchone()
            return _row_to_finding(row) if row else None

    # ------------------------------------------------------------ Audit
    async def list_audit_events(
        self,
        *,
        workspace_id: str,
        session_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[GovernanceAuditRecord]:
        clamped = max(1, min(500, int(limit)))
        if session_id:
            sql = """
                SELECT * FROM platform_audit_log
                WHERE workspace_id = ? AND (session_id = ? OR session_id IS NULL)
                ORDER BY audit_id DESC LIMIT ?
            """
            params: Sequence[Any] = (workspace_id, session_id, clamped)
        else:
            sql = """
                SELECT * FROM platform_audit_log
                WHERE workspace_id = ?
                ORDER BY audit_id DESC LIMIT ?
            """
            params = (workspace_id, clamped)
        async with self._require_conn().execute(sql, params) as cur:
            return [_row_to_audit(r) for r in await cur.fetchall()]
