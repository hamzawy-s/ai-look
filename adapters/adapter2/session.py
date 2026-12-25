"""AssessmentSession composition and aiosqlite persistence (Phase 7).

Stores sessions, assets, asset edges, SHA-256 evidence artifacts, ledger
nodes, ledger edges, and asset anchors transactionally in SQLite with
``PRAGMA foreign_keys = ON``. Reloading recomputes live scope status from the
supplied ScopeEngine and verifies every evidence SHA-256 digest.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, List, Optional

import aiosqlite

from core_engine import normalize_scan_date

from .assets import (
    AssetInventory,
    AssetRecord,
    AssetRelationship,
    DiscoverySource,
    PassiveAssetExtractor,
)
from .ledger import (
    EvidenceArtifact,
    EvidenceIntegrityError,
    ExplorationLedger,
    LedgerEdge,
    LedgerNode,
)
from .models import AdapterContext


@dataclass
class AssessmentSession:
    project_id: str
    scan_id: str
    scan_date: str
    target_url: str
    assets: AssetInventory
    ledger: ExplorationLedger
    extractor: PassiveAssetExtractor
    root_goal_id: str
    target_endpoint_asset_id: Optional[str]

    @classmethod
    def from_context(
        cls,
        context: AdapterContext,
        *,
        goal_title: str = "Authorized web application security assessment",
    ) -> "AssessmentSession":
        scan_date = normalize_scan_date(context.scan_date)
        allow_private_ips = bool(
            getattr(getattr(context.request_engine, "config", None), "allow_private_ips", False)
        )
        assets = AssetInventory(
            context.scope_engine,
            scan_date=scan_date,
            allow_private_ips=allow_private_ips,
        )
        target_asset_id: Optional[str] = None
        goal_anchors: List[str] = []
        try:
            endpoint = assets.register_url_hierarchy(
                context.target_url,
                method="GET",
                discovery_source=DiscoverySource.TARGET_SEED,
                provenance="assessment target seed",
                observed_at=scan_date,
            )
            target_asset_id = endpoint.asset_id
            goal_anchors.append(endpoint.asset_id)
        except ValueError:
            pass
        ledger = ExplorationLedger(
            session_id=context.scan_id,
            asset_inventory=assets,
            created_at=scan_date,
        )
        goal = ledger.add_goal(
            goal_title,
            f"Assess authorized scope for target {context.target_url}",
            asset_ids=goal_anchors,
            observed_at=scan_date,
        )
        return cls(
            project_id=context.project_id,
            scan_id=context.scan_id,
            scan_date=scan_date,
            target_url=context.target_url,
            assets=assets,
            ledger=ledger,
            extractor=PassiveAssetExtractor(),
            root_goal_id=goal.node_id,
            target_endpoint_asset_id=target_asset_id,
        )


class AssessmentLedgerStore:
    """Transactional SQLite store for AssessmentSession graphs."""

    def __init__(self, db_path: str = "lifecycle.db") -> None:
        self.db_path = db_path
        self.conn: Optional[aiosqlite.Connection] = None

    async def connect(self) -> None:
        if self.conn is not None:
            return
        self.conn = await aiosqlite.connect(self.db_path)
        await self.conn.execute("PRAGMA foreign_keys = ON")
        await self._create_tables()

    async def close(self) -> None:
        if self.conn is not None:
            await self.conn.close()
            self.conn = None

    async def __aenter__(self) -> "AssessmentLedgerStore":
        await self.connect()
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    async def _create_tables(self) -> None:
        assert self.conn is not None
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS assessment_sessions (
                scan_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                scan_date TEXT NOT NULL,
                target_url TEXT NOT NULL,
                allow_private_ips INTEGER NOT NULL,
                root_goal_id TEXT NOT NULL,
                target_endpoint_asset_id TEXT
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS assessment_assets (
                scan_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                asset_json TEXT NOT NULL,
                PRIMARY KEY (scan_id, asset_id),
                FOREIGN KEY (scan_id) REFERENCES assessment_sessions(scan_id) ON DELETE CASCADE
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS assessment_asset_edges (
                scan_id TEXT NOT NULL,
                source_asset_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                target_asset_id TEXT NOT NULL,
                discovered_at TEXT NOT NULL,
                PRIMARY KEY (scan_id, source_asset_id, relation, target_asset_id),
                FOREIGN KEY (scan_id) REFERENCES assessment_sessions(scan_id) ON DELETE CASCADE
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS assessment_evidence (
                scan_id TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                content_sha256 TEXT NOT NULL,
                is_deterministic_proof INTEGER NOT NULL,
                artifact_json TEXT NOT NULL,
                PRIMARY KEY (scan_id, evidence_id),
                FOREIGN KEY (scan_id) REFERENCES assessment_sessions(scan_id) ON DELETE CASCADE
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS assessment_ledger_nodes (
                scan_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                status TEXT NOT NULL,
                node_json TEXT NOT NULL,
                PRIMARY KEY (scan_id, node_id),
                FOREIGN KEY (scan_id) REFERENCES assessment_sessions(scan_id) ON DELETE CASCADE
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS assessment_ledger_edges (
                scan_id TEXT NOT NULL,
                source_node_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                target_node_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (scan_id, source_node_id, relation, target_node_id),
                FOREIGN KEY (scan_id) REFERENCES assessment_sessions(scan_id) ON DELETE CASCADE
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS assessment_node_anchors (
                scan_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                PRIMARY KEY (scan_id, node_id, asset_id),
                FOREIGN KEY (scan_id) REFERENCES assessment_sessions(scan_id) ON DELETE CASCADE
            )
        """)
        await self.conn.commit()

    async def save_session(self, session: AssessmentSession) -> None:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        session.ledger.verify_integrity()
        try:
            await self.conn.execute(
                """
                INSERT INTO assessment_sessions (
                    scan_id, project_id, scan_date, target_url,
                    allow_private_ips, root_goal_id, target_endpoint_asset_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    project_id = excluded.project_id,
                    scan_date = excluded.scan_date,
                    target_url = excluded.target_url,
                    allow_private_ips = excluded.allow_private_ips,
                    root_goal_id = excluded.root_goal_id,
                    target_endpoint_asset_id = excluded.target_endpoint_asset_id
                """,
                (
                    session.scan_id,
                    session.project_id,
                    session.scan_date,
                    session.target_url,
                    int(session.assets.allow_private_ips),
                    session.root_goal_id,
                    session.target_endpoint_asset_id,
                ),
            )
            for asset in session.assets.all_assets():
                await self.conn.execute(
                    """
                    INSERT INTO assessment_assets (scan_id, asset_id, asset_json)
                    VALUES (?, ?, ?)
                    ON CONFLICT(scan_id, asset_id) DO UPDATE SET
                        asset_json = excluded.asset_json
                    """,
                    (session.scan_id, asset.asset_id, json.dumps(asset.to_dict(), ensure_ascii=False)),
                )
            await self.conn.execute("DELETE FROM assessment_asset_edges WHERE scan_id = ?", (session.scan_id,))
            await self.conn.execute("DELETE FROM assessment_ledger_edges WHERE scan_id = ?", (session.scan_id,))
            await self.conn.execute("DELETE FROM assessment_node_anchors WHERE scan_id = ?", (session.scan_id,))
            for rel in session.assets.relationships():
                await self.conn.execute(
                    """
                    INSERT INTO assessment_asset_edges (
                        scan_id, source_asset_id, relation, target_asset_id, discovered_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(scan_id, source_asset_id, relation, target_asset_id) DO NOTHING
                    """,
                    (
                        session.scan_id,
                        rel.source_asset_id,
                        rel.relation.value,
                        rel.target_asset_id,
                        rel.discovered_at,
                    ),
                )
            for art in session.ledger.evidence_artifacts():
                await self.conn.execute(
                    """
                    INSERT INTO assessment_evidence (
                        scan_id, evidence_id, content_sha256, is_deterministic_proof, artifact_json
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(scan_id, evidence_id) DO UPDATE SET
                        content_sha256 = excluded.content_sha256,
                        is_deterministic_proof = excluded.is_deterministic_proof,
                        artifact_json = excluded.artifact_json
                    """,
                    (
                        session.scan_id,
                        art.evidence_id,
                        art.content_sha256,
                        int(art.is_deterministic_proof),
                        json.dumps(art.to_dict(), ensure_ascii=False),
                    ),
                )
            for node in session.ledger.nodes():
                await self.conn.execute(
                    """
                    INSERT INTO assessment_ledger_nodes (scan_id, node_id, kind, status, node_json)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(scan_id, node_id) DO UPDATE SET
                        kind = excluded.kind,
                        status = excluded.status,
                        node_json = excluded.node_json
                    """,
                    (
                        session.scan_id,
                        node.node_id,
                        node.kind.value,
                        node.status,
                        json.dumps(node.to_dict(), ensure_ascii=False),
                    ),
                )
                for asset_id in node.asset_ids:
                    await self.conn.execute(
                        """
                        INSERT INTO assessment_node_anchors (scan_id, node_id, asset_id)
                        VALUES (?, ?, ?)
                        ON CONFLICT(scan_id, node_id, asset_id) DO NOTHING
                        """,
                        (session.scan_id, node.node_id, asset_id),
                    )
            for edge in session.ledger.edges():
                await self.conn.execute(
                    """
                    INSERT INTO assessment_ledger_edges (
                        scan_id, source_node_id, relation, target_node_id, created_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(scan_id, source_node_id, relation, target_node_id) DO NOTHING
                    """,
                    (
                        session.scan_id,
                        edge.source_node_id,
                        edge.relation.value,
                        edge.target_node_id,
                        edge.created_at,
                    ),
                )
            await self.conn.commit()
        except Exception:
            await self.conn.rollback()
            raise

    async def load_session(
        self,
        scan_id: str,
        *,
        scope_engine: Any,
    ) -> AssessmentSession:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        async with self.conn.execute(
            """
            SELECT project_id, scan_date, target_url, allow_private_ips,
                   root_goal_id, target_endpoint_asset_id
            FROM assessment_sessions WHERE scan_id = ?
            """,
            (scan_id,),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            raise KeyError(f"assessment session not found: {scan_id!r}")
        project_id, scan_date, target_url, allow_private_ips, root_goal_id, target_endpoint_asset_id = row

        asset_records: List[AssetRecord] = []
        async with self.conn.execute(
            "SELECT asset_json FROM assessment_assets WHERE scan_id = ?", (scan_id,)
        ) as cur:
            async for (asset_json,) in cur:
                asset_records.append(AssetRecord.from_dict(json.loads(asset_json)))

        asset_edges: List[AssetRelationship] = []
        async with self.conn.execute(
            """
            SELECT source_asset_id, relation, target_asset_id, discovered_at
            FROM assessment_asset_edges WHERE scan_id = ?
            """,
            (scan_id,),
        ) as cur:
            async for src, rel, dst, discovered_at in cur:
                asset_edges.append(
                    AssetRelationship.from_dict({
                        "source_asset_id": src,
                        "relation": rel,
                        "target_asset_id": dst,
                        "discovered_at": discovered_at,
                    })
                )

        inventory = AssetInventory(
            scope_engine,
            scan_date=scan_date,
            allow_private_ips=bool(allow_private_ips),
        )
        inventory.restore(asset_records, asset_edges)

        evidence_artifacts: List[EvidenceArtifact] = []
        async with self.conn.execute(
            "SELECT evidence_id, content_sha256, is_deterministic_proof, artifact_json FROM assessment_evidence WHERE scan_id = ?",
            (scan_id,),
        ) as cur:
            async for stored_id, stored_hash, stored_proof, artifact_json in cur:
                artifact = EvidenceArtifact.from_dict(json.loads(artifact_json))
                if artifact.evidence_id != stored_id:
                    raise EvidenceIntegrityError(
                        f"stored evidence_id mismatch for evidence {artifact.evidence_id!r}"
                    )
                if artifact.content_sha256 != stored_hash:
                    raise EvidenceIntegrityError(
                        f"stored hash column mismatch for evidence {artifact.evidence_id!r}"
                    )
                if int(artifact.is_deterministic_proof) != int(stored_proof):
                    raise EvidenceIntegrityError(
                        f"stored proof column mismatch for evidence {artifact.evidence_id!r}"
                    )
                evidence_artifacts.append(artifact)

        ledger_nodes: List[LedgerNode] = []
        async with self.conn.execute(
            "SELECT node_id, kind, status, node_json FROM assessment_ledger_nodes WHERE scan_id = ?", (scan_id,)
        ) as cur:
            async for stored_node_id, stored_kind, stored_status, node_json in cur:
                node = LedgerNode.from_dict(json.loads(node_json))
                if node.node_id != stored_node_id or node.kind.value != stored_kind or node.status != stored_status:
                    raise EvidenceIntegrityError(
                        f"stored ledger node column mismatch for node {stored_node_id!r}"
                    )
                ledger_nodes.append(node)

        stored_anchors = set()
        async with self.conn.execute(
            "SELECT node_id, asset_id FROM assessment_node_anchors WHERE scan_id = ?", (scan_id,)
        ) as cur:
            async for anchor_node_id, anchor_asset_id in cur:
                stored_anchors.add((str(anchor_node_id), str(anchor_asset_id)))
        expected_anchors = {
            (node.node_id, asset_id)
            for node in ledger_nodes
            for asset_id in node.asset_ids
        }
        if stored_anchors != expected_anchors:
            raise EvidenceIntegrityError(
                f"stored node anchor mismatch for session {scan_id!r}"
            )

        ledger_edges: List[LedgerEdge] = []
        async with self.conn.execute(
            """
            SELECT source_node_id, relation, target_node_id, created_at
            FROM assessment_ledger_edges WHERE scan_id = ?
            """,
            (scan_id,),
        ) as cur:
            async for src, rel, dst, created_at in cur:
                ledger_edges.append(
                    LedgerEdge.from_dict({
                        "source_node_id": src,
                        "relation": rel,
                        "target_node_id": dst,
                        "created_at": created_at,
                    })
                )

        ledger = ExplorationLedger(
            session_id=scan_id,
            asset_inventory=inventory,
            created_at=scan_date,
        )
        ledger.restore(evidence=evidence_artifacts, nodes=ledger_nodes, edges=ledger_edges)

        return AssessmentSession(
            project_id=project_id,
            scan_id=scan_id,
            scan_date=scan_date,
            target_url=target_url,
            assets=inventory,
            ledger=ledger,
            extractor=PassiveAssetExtractor(),
            root_goal_id=root_goal_id,
            target_endpoint_asset_id=target_endpoint_asset_id,
        )
