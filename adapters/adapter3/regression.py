"""Adapter 3 M1 Historical Regression Comparison & Snapshot Persistence.

Compares generic already-recorded observations deterministically and persists
reproducible snapshots via ``Adapter3Store`` without mutating ``core_engine.py``
or inventing authoritative state transitions.

Critical invariant:
- Missing observations and ``ObservationStatus.NOT_TESTED`` ALWAYS map to
  ``HistoricalLifecycleState.NOT_TESTED`` / ``RegressionState.UNOBSERVED`` and
  NEVER to ``AUTHORITATIVELY_RESOLVED`` / ``RESOLVED``.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core_engine import ObservationStatus

from .contracts import (
    ComparisonEntry,
    ComparisonSnapshotRecord,
    HistoricalLifecycleState,
    HistoricalObservation,
    classify_historical_observation,
)
from .store import Adapter3Store


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _deterministic_snapshot_id(
    tenant_id: str,
    workspace_id: str,
    project_id: str,
    baseline_revision: str,
    current_revision: str,
    idempotency_key: str,
) -> str:
    payload = json.dumps(
        {
            "tenant_id": tenant_id,
            "workspace_id": workspace_id,
            "project_id": project_id,
            "baseline_revision": baseline_revision,
            "current_revision": current_revision,
            "idempotency_key": idempotency_key,
        },
        sort_keys=True,
    )
    return f"snap-{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]}"


class RegressionAdapter:
    """Deterministic historical observation comparator backed by ``Adapter3Store``."""

    def __init__(self, store: Optional[Adapter3Store] = None) -> None:
        self.store = store

    def compare_observations(
        self,
        *,
        baseline: Sequence[HistoricalObservation],
        current: Sequence[HistoricalObservation],
    ) -> Tuple[List[ComparisonEntry], Dict[str, int]]:
        """Return sorted, reproducible comparison entries and lifecycle counts."""
        base_map: Dict[str, HistoricalObservation] = {obs.record_key: obs for obs in baseline}
        curr_map: Dict[str, HistoricalObservation] = {obs.record_key: obs for obs in current}
        all_keys = sorted(set(base_map) | set(curr_map))

        entries: List[ComparisonEntry] = []
        counts: Counter[str] = Counter()
        for key in all_keys:
            b = base_map.get(key)
            c = curr_map.get(key)
            lc_state, reg_state, reason = classify_historical_observation(b, c)
            counts[lc_state.value] += 1
            prov: Dict[str, Any] = {
                "baseline_source_type": b.source_type if b else None,
                "baseline_revision": b.source_revision if b else None,
                "current_source_type": c.source_type if c else None,
                "current_revision": c.source_revision if c else None,
            }
            if c and c.provenance:
                prov["current_meta"] = c.provenance
            elif b and b.provenance:
                prov["baseline_meta"] = b.provenance

            entries.append(
                ComparisonEntry(
                    record_key=key,
                    lifecycle_state=lc_state,
                    regression_state=reg_state,
                    previous_observation_status=b.observation_status if b else None,
                    current_observation_status=(
                        c.observation_status if c is not None else ObservationStatus.NOT_TESTED
                    ),
                    previous_upstream_status=b.upstream_status if b else None,
                    current_upstream_status=c.upstream_status if c else None,
                    authoritative_upstream=bool(c.authoritative_upstream) if c else False,
                    provenance=prov,
                    reason=reason,
                )
            )

        summary = {state.value: int(counts.get(state.value, 0)) for state in HistoricalLifecycleState}
        return entries, summary

    async def compare(self, previous_findings, current_findings):
        """Async helper comparing sequences of ``HistoricalObservation`` objects."""
        entries, summary = self.compare_observations(
            baseline=list(previous_findings),
            current=list(current_findings),
        )
        return {"summary": summary, "entries": [e.model_dump(mode="json") for e in entries]}

    async def compare_and_persist(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        project_id: str,
        baseline_revision: str,
        current_revision: str,
        baseline: Sequence[HistoricalObservation],
        current: Sequence[HistoricalObservation],
        idempotency_key: str,
        actor: str,
        snapshot_at: Optional[datetime] = None,
    ) -> Tuple[ComparisonSnapshotRecord, bool]:
        if self.store is None:
            raise RuntimeError("RegressionAdapter requires a connected Adapter3Store for persistence.")
        entries, summary = self.compare_observations(baseline=baseline, current=current)
        snap = ComparisonSnapshotRecord(
            snapshot_id=_deterministic_snapshot_id(
                tenant_id,
                workspace_id,
                project_id,
                baseline_revision,
                current_revision,
                idempotency_key,
            ),
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            project_id=project_id,
            baseline_revision=baseline_revision,
            current_revision=current_revision,
            idempotency_key=idempotency_key,
            snapshot_at=snapshot_at or _utc_now(),
            summary=summary,
            entries=entries,
            provenance={
                "adapter": "adapter3_m1_regression",
                "core_engine_mutated": False,
                "not_tested_never_resolved": True,
                "baseline_count": len(baseline),
                "current_count": len(current),
            },
        )
        return await self.store.save_comparison_snapshot(snap, actor=actor)
