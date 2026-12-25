"""Persistent Exploration & Hypothesis Ledger (Phase 7).

Tracks assessment goals, structured intents, hypotheses, observations,
integrity-hashed redacted evidence, unverified candidates, and confirmed
Core Finding references as one typed causal graph anchored to AssetInventory.

Hard invariants:
* Every INTENT must anchor to at least one existing AUTHORIZED asset.
* Worker execution uses 128-bit random claim tokens (CAS fencing).
* Only EvidenceArtifact(is_deterministic_proof=True) can authorize a PROVES
  edge to a FINDING_REF or transition a hypothesis to PROVEN.
* DetectionCandidate transitions a hypothesis to SUPPORTED, never PROVEN.
* INCONCLUSIVE, BLOCKED, SKIPPED, and ERROR never reject a hypothesis.
* Reopening REJECTED or EXHAUSTED requires both evidence_node_id and reopen_reason.
"""
from __future__ import annotations

import copy
import hashlib
import json
import secrets
import threading
import uuid
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from core_engine import Finding, ObservationStatus, normalize_scan_date

from .assets import AssetInventory, AssetScopeStatus
from .data_envelope import UntrustedDataEnvelope, sanitize_utf8_text
from .framework import DetectionCandidate
from .redaction import redact_url
from .sqli_verification import candidate_fingerprint


class LedgerError(ValueError):
    """Base error for ExplorationLedger contract violations."""


class LedgerScopeError(LedgerError):
    """Raised when an intent attempts to target a missing or non-AUTHORIZED asset."""


class ClaimConflictError(LedgerError):
    """Raised when worker ownership or claim_token CAS fencing fails."""


class HypothesisTransitionError(LedgerError):
    """Raised on illegal hypothesis lifecycle or proof-edge transitions."""


class EvidenceIntegrityError(LedgerError):
    """Raised when an EvidenceArtifact fails SHA-256 verification."""


class LedgerNodeKind(str, Enum):
    GOAL = "GOAL"
    INTENT = "INTENT"
    HYPOTHESIS = "HYPOTHESIS"
    OBSERVATION = "OBSERVATION"
    EVIDENCE = "EVIDENCE"
    CANDIDATE = "CANDIDATE"
    FINDING_REF = "FINDING_REF"


class EdgeRelation(str, Enum):
    SPAWNS = "SPAWNS"
    DERIVED_FROM = "DERIVED_FROM"
    YIELDS = "YIELDS"
    PROVES = "PROVES"
    TESTED_AGAINST = "TESTED_AGAINST"


class GoalStatus(str, Enum):
    OPEN = "OPEN"
    SATISFIED = "SATISFIED"
    PARTIAL = "PARTIAL"
    BLOCKED = "BLOCKED"
    STOPPED = "STOPPED"


class IntentStatus(str, Enum):
    PENDING = "PENDING"
    CLAIMED = "CLAIMED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class HypothesisStatus(str, Enum):
    OPEN = "OPEN"
    TESTING = "TESTING"
    SUPPORTED = "SUPPORTED"
    PROVEN = "PROVEN"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"
    EXHAUSTED = "EXHAUSTED"


def _compute_evidence_sha256(fields: Dict[str, Any]) -> str:
    canonical = json.dumps(fields, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EvidenceArtifact:
    """Redacted, content-hashed evidence record linked to graph identities."""

    evidence_id: str
    session_id: str
    kind: str
    summary: str
    source: str
    is_deterministic_proof: bool
    content_sha256: str
    request_method: Optional[str] = None
    request_url: Optional[str] = None
    response_status: Optional[int] = None
    matched_signature: Optional[str] = None
    elapsed_ms: Optional[float] = None
    asset_ids: Tuple[str, ...] = ()
    hypothesis_id: Optional[str] = None
    candidate_fingerprint: Optional[str] = None
    finding_fingerprint: Optional[str] = None
    created_at: str = ""
    metadata: Tuple[Tuple[str, str], ...] = ()

    def _hash_payload(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "session_id": self.session_id,
            "kind": self.kind,
            "summary": self.summary,
            "source": self.source,
            "is_deterministic_proof": self.is_deterministic_proof,
            "request_method": self.request_method,
            "request_url": self.request_url,
            "response_status": self.response_status,
            "matched_signature": self.matched_signature,
            "elapsed_ms": self.elapsed_ms,
            "asset_ids": list(self.asset_ids),
            "hypothesis_id": self.hypothesis_id,
            "candidate_fingerprint": self.candidate_fingerprint,
            "finding_fingerprint": self.finding_fingerprint,
            "created_at": self.created_at,
            "metadata": [list(item) for item in self.metadata],
        }

    def verify_hash(self) -> bool:
        return self.content_sha256 == _compute_evidence_sha256(self._hash_payload())

    @classmethod
    def create(
        cls,
        *,
        session_id: str,
        kind: str,
        summary: str,
        source: str,
        created_at: str,
        is_deterministic_proof: bool = False,
        request_method: Optional[str] = None,
        request_url: Optional[str] = None,
        response_status: Optional[int] = None,
        matched_signature: Optional[str] = None,
        elapsed_ms: Optional[float] = None,
        asset_ids: Sequence[str] = (),
        hypothesis_id: Optional[str] = None,
        candidate_fingerprint_value: Optional[str] = None,
        finding_fingerprint: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        evidence_id: Optional[str] = None,
    ) -> "EvidenceArtifact":
        clean_meta: Tuple[Tuple[str, str], ...] = ()
        if metadata:
            clean_meta = tuple(
                sorted(
                    (
                        sanitize_utf8_text(k, max_length=64),
                        sanitize_utf8_text(v, max_length=512),
                    )
                    for k, v in metadata.items()
                    if str(k)
                )
            )
        draft = cls(
            evidence_id=evidence_id or str(uuid.uuid4()),
            session_id=str(session_id),
            kind=sanitize_utf8_text(kind, max_length=64).upper(),
            summary=sanitize_utf8_text(summary, max_length=1500),
            source=sanitize_utf8_text(source, max_length=128),
            is_deterministic_proof=bool(is_deterministic_proof),
            content_sha256="",
            request_method=request_method.upper() if request_method else None,
            request_url=redact_url(request_url) if request_url else None,
            response_status=int(response_status) if response_status is not None else None,
            matched_signature=(
                sanitize_utf8_text(matched_signature, max_length=256)
                if matched_signature is not None else None
            ),
            elapsed_ms=float(elapsed_ms) if elapsed_ms is not None else None,
            asset_ids=tuple(dict.fromkeys(str(a) for a in asset_ids if a)),
            hypothesis_id=hypothesis_id,
            candidate_fingerprint=candidate_fingerprint_value,
            finding_fingerprint=finding_fingerprint,
            created_at=normalize_scan_date(created_at),
            metadata=clean_meta,
        )
        digest = _compute_evidence_sha256(draft._hash_payload())
        return replace(draft, content_sha256=digest)

    def to_dict(self) -> Dict[str, Any]:
        return {
            **self._hash_payload(),
            "content_sha256": self.content_sha256,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvidenceArtifact":
        raw_meta = data.get("metadata") or {}
        if isinstance(raw_meta, dict):
            meta_tuple = tuple(sorted((str(k), str(v)) for k, v in raw_meta.items()))
        else:
            meta_tuple = tuple(sorted((str(k), str(v)) for k, v in raw_meta))
        artifact = cls(
            evidence_id=str(data["evidence_id"]),
            session_id=str(data["session_id"]),
            kind=str(data["kind"]),
            summary=str(data["summary"]),
            source=str(data["source"]),
            is_deterministic_proof=bool(data["is_deterministic_proof"]),
            content_sha256=str(data["content_sha256"]),
            request_method=data.get("request_method"),
            request_url=data.get("request_url"),
            response_status=data.get("response_status"),
            matched_signature=data.get("matched_signature"),
            elapsed_ms=data.get("elapsed_ms"),
            asset_ids=tuple(str(a) for a in data.get("asset_ids", ())),
            hypothesis_id=data.get("hypothesis_id"),
            candidate_fingerprint=data.get("candidate_fingerprint"),
            finding_fingerprint=data.get("finding_fingerprint"),
            created_at=str(data.get("created_at", "")),
            metadata=meta_tuple,
        )
        if not artifact.verify_hash():
            raise EvidenceIntegrityError(
                f"evidence artifact {artifact.evidence_id!r} failed SHA-256 integrity check"
            )
        return artifact


@dataclass(frozen=True)
class LedgerNode:
    node_id: str
    kind: LedgerNodeKind
    title: str
    status: str
    rationale: str
    asset_ids: Tuple[str, ...]
    created_at: str
    updated_at: str
    owner_worker: Optional[str] = None
    claim_token: Optional[str] = None
    payload: Tuple[Tuple[str, Any], ...] = ()

    def payload_dict(self) -> Dict[str, Any]:
        return copy.deepcopy(dict(self.payload))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "kind": self.kind.value,
            "title": self.title,
            "status": self.status,
            "rationale": self.rationale,
            "asset_ids": list(self.asset_ids),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "owner_worker": self.owner_worker,
            "claim_token": self.claim_token,
            "payload": self.payload_dict(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LedgerNode":
        raw_payload = data.get("payload") or {}
        if isinstance(raw_payload, dict):
            payload_tuple = tuple(sorted(copy.deepcopy(raw_payload).items()))
        else:
            payload_tuple = tuple(sorted((str(k), copy.deepcopy(v)) for k, v in raw_payload))
        return cls(
            node_id=str(data["node_id"]),
            kind=LedgerNodeKind(data["kind"]),
            title=str(data["title"]),
            status=str(data["status"]),
            rationale=str(data.get("rationale", "")),
            asset_ids=tuple(str(a) for a in data.get("asset_ids", ())),
            created_at=str(data["created_at"]),
            updated_at=str(data["updated_at"]),
            owner_worker=data.get("owner_worker"),
            claim_token=data.get("claim_token"),
            payload=payload_tuple,
        )


@dataclass(frozen=True)
class LedgerEdge:
    source_node_id: str
    relation: EdgeRelation
    target_node_id: str
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_node_id": self.source_node_id,
            "relation": self.relation.value,
            "target_node_id": self.target_node_id,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LedgerEdge":
        return cls(
            source_node_id=str(data["source_node_id"]),
            relation=EdgeRelation(data["relation"]),
            target_node_id=str(data["target_node_id"]),
            created_at=str(data["created_at"]),
        )


def _freeze_payload(data: Optional[Dict[str, Any]]) -> Tuple[Tuple[str, Any], ...]:
    if not data:
        return ()
    return tuple(sorted(copy.deepcopy(data).items()))


class ExplorationLedger:
    """Typed, asset-anchored causal exploration graph for one assessment."""

    def __init__(
        self,
        *,
        session_id: str,
        asset_inventory: AssetInventory,
        created_at: str,
    ) -> None:
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string")
        self.session_id = session_id
        self.asset_inventory = asset_inventory
        self.created_at = normalize_scan_date(created_at)
        self._lock = threading.RLock()
        self._nodes: Dict[str, LedgerNode] = {}
        self._edges: Dict[Tuple[str, EdgeRelation, str], LedgerEdge] = {}
        self._evidence: Dict[str, EvidenceArtifact] = {}
        self._hypothesis_index: Dict[Tuple[str, Tuple[str, ...], str, str, str], str] = {}
        self._candidate_index: Dict[str, str] = {}
        self._finding_index: Dict[str, str] = {}

    def _ts(self, observed_at: Optional[str]) -> str:
        return normalize_scan_date(observed_at) if observed_at else self.created_at

    def _validate_assets_exist(self, asset_ids: Sequence[str]) -> Tuple[str, ...]:
        unique = tuple(dict.fromkeys(str(a) for a in asset_ids if a))
        for asset_id in unique:
            if self.asset_inventory.get(asset_id) is None:
                raise LedgerScopeError(f"anchored asset {asset_id!r} does not exist in AssetInventory")
        return unique

    def _require_authorized_assets(self, asset_ids: Sequence[str]) -> Tuple[str, ...]:
        unique = self._validate_assets_exist(asset_ids)
        if not unique:
            raise LedgerScopeError("an active INTENT must anchor to at least one AUTHORIZED asset")
        for asset_id in unique:
            asset = self.asset_inventory.get(asset_id)
            if asset is None or asset.scope_status != AssetScopeStatus.AUTHORIZED:
                status = asset.scope_status.value if asset else "MISSING"
                raise LedgerScopeError(
                    f"INTENT rejected: asset {asset_id!r} is not AUTHORIZED (status={status})"
                )
        return unique

    def _has_dependency_path(self, start_id: str, target_id: str) -> bool:
        visited: Set[str] = set()
        stack = [start_id]
        while stack:
            current = stack.pop()
            if current == target_id:
                return True
            if current in visited:
                continue
            visited.add(current)
            node = self._nodes.get(current)
            if node is None:
                continue
            for dep in node.payload_dict().get("depends_on", []):
                if dep not in visited:
                    stack.append(dep)
        return False

    def _node_has_deterministic_proof(self, finding_ref_id: str) -> bool:
        for edge in self._edges.values():
            if edge.target_node_id != finding_ref_id or edge.relation != EdgeRelation.PROVES:
                continue
            src = self._nodes.get(edge.source_node_id)
            if src is None or src.kind != LedgerNodeKind.EVIDENCE:
                continue
            ev_id = src.payload_dict().get("evidence_id")
            artifact = self._evidence.get(str(ev_id))
            if artifact is not None and artifact.is_deterministic_proof and artifact.verify_hash():
                return True
        return False

    def _node_has_linked_evidence_or_observation(self, node_id: str) -> bool:
        for edge in self._edges.values():
            other_id = None
            if edge.source_node_id == node_id:
                other_id = edge.target_node_id
            elif edge.target_node_id == node_id:
                other_id = edge.source_node_id
            if other_id is None:
                continue
            other = self._nodes.get(other_id)
            if other is not None and other.kind in (LedgerNodeKind.EVIDENCE, LedgerNodeKind.OBSERVATION):
                return True
        return False

    def _linked_hypotheses_for_intent(self, intent_id: str) -> List[str]:
        hyp_ids = []
        for edge in self._edges.values():
            if edge.target_node_id == intent_id and edge.relation == EdgeRelation.SPAWNS:
                src = self._nodes.get(edge.source_node_id)
                if src is not None and src.kind == LedgerNodeKind.HYPOTHESIS:
                    hyp_ids.append(src.node_id)
        intent = self._nodes.get(intent_id)
        if intent is not None:
            hint_id = intent.payload_dict().get("hypothesis_id")
            if hint_id and hint_id not in hyp_ids and hint_id in self._nodes:
                hyp_ids.append(hint_id)
        return hyp_ids

    # ---------------- edge management ----------------

    def link(
        self,
        source_node_id: str,
        relation: EdgeRelation,
        target_node_id: str,
        *,
        observed_at: Optional[str] = None,
    ) -> LedgerEdge:
        with self._lock:
            return self._link_unlocked(source_node_id, relation, target_node_id, observed_at=observed_at)

    def _link_unlocked(
        self,
        source_node_id: str,
        relation: EdgeRelation,
        target_node_id: str,
        *,
        observed_at: Optional[str] = None,
    ) -> LedgerEdge:
        if source_node_id == target_node_id:
            raise LedgerError("self-loop edges are not allowed")
        src = self._nodes.get(source_node_id)
        dst = self._nodes.get(target_node_id)
        if src is None or dst is None:
            raise LedgerError("edge endpoints must exist in ExplorationLedger")
        if relation == EdgeRelation.PROVES:
            if dst.kind != LedgerNodeKind.FINDING_REF:
                raise HypothesisTransitionError("PROVES edges must target a FINDING_REF node")
            if src.kind == LedgerNodeKind.EVIDENCE:
                ev_id = src.payload_dict().get("evidence_id")
                artifact = self._evidence.get(str(ev_id))
                if artifact is None or not artifact.is_deterministic_proof or not artifact.verify_hash():
                    raise HypothesisTransitionError(
                        "PROVES edge from EVIDENCE requires is_deterministic_proof=True and valid SHA-256"
                    )
            else:
                if not self._node_has_deterministic_proof(dst.node_id):
                    raise HypothesisTransitionError(
                        "PROVES edge requires an existing deterministic EVIDENCE -> FINDING_REF proof edge"
                    )
        key = (source_node_id, relation, target_node_id)
        existing = self._edges.get(key)
        if existing is not None:
            return existing
        edge = LedgerEdge(
            source_node_id=source_node_id,
            relation=relation,
            target_node_id=target_node_id,
            created_at=self._ts(observed_at),
        )
        self._edges[key] = edge
        return edge

    # ---------------- node creation ----------------

    def add_goal(
        self,
        title: str,
        rationale: str,
        *,
        asset_ids: Sequence[str] = (),
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        with self._lock:
            anchors = self._validate_assets_exist(asset_ids)
            ts = self._ts(observed_at)
            node = LedgerNode(
                node_id=str(uuid.uuid4()),
                kind=LedgerNodeKind.GOAL,
                title=sanitize_utf8_text(title, max_length=256),
                status=GoalStatus.OPEN.value,
                rationale=sanitize_utf8_text(rationale, max_length=1024),
                asset_ids=anchors,
                created_at=ts,
                updated_at=ts,
            )
            self._nodes[node.node_id] = node
            return node

    def update_goal_status(
        self,
        goal_id: str,
        status: GoalStatus,
        *,
        rationale: Optional[str] = None,
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        with self._lock:
            node = self._nodes.get(goal_id)
            if node is None or node.kind != LedgerNodeKind.GOAL:
                raise LedgerError(f"goal node not found: {goal_id!r}")
            updated = replace(
                node,
                status=status.value,
                rationale=sanitize_utf8_text(rationale, max_length=1024) if rationale is not None else node.rationale,
                updated_at=self._ts(observed_at),
            )
            self._nodes[goal_id] = updated
            return updated

    def create_hypothesis(
        self,
        *,
        title: str,
        rationale: str,
        vuln_class: str,
        asset_ids: Sequence[str],
        parameter: str = "",
        method: str = "GET",
        auth_role: str = "anonymous",
        parent_node_id: Optional[str] = None,
        confidence: float = 0.5,
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        if isinstance(confidence, bool) or not 0.0 <= confidence <= 1.0:
            raise ValueError("hypothesis confidence must be in [0.0, 1.0]")
        with self._lock:
            anchors = self._validate_assets_exist(asset_ids)
            if not anchors:
                raise LedgerError("hypothesis must anchor to at least one asset")
            dedup_key = (
                vuln_class.strip().upper(),
                tuple(sorted(anchors)),
                str(parameter),
                method.upper(),
                auth_role.strip().lower() or "anonymous",
            )
            existing_id = self._hypothesis_index.get(dedup_key)
            if existing_id is not None and existing_id in self._nodes:
                existing = self._nodes[existing_id]
                if parent_node_id and parent_node_id in self._nodes and parent_node_id != existing_id:
                    self._link_unlocked(parent_node_id, EdgeRelation.SPAWNS, existing_id, observed_at=observed_at)
                return existing
            ts = self._ts(observed_at)
            payload = {
                "vuln_class": dedup_key[0],
                "parameter": dedup_key[2],
                "method": dedup_key[3],
                "auth_role": dedup_key[4],
                "confidence": float(confidence),
                "close_reason": "",
                "reopen_reason": "",
            }
            node = LedgerNode(
                node_id=str(uuid.uuid4()),
                kind=LedgerNodeKind.HYPOTHESIS,
                title=sanitize_utf8_text(title, max_length=256),
                status=HypothesisStatus.OPEN.value,
                rationale=sanitize_utf8_text(rationale, max_length=1024),
                asset_ids=anchors,
                created_at=ts,
                updated_at=ts,
                payload=_freeze_payload(payload),
            )
            self._nodes[node.node_id] = node
            self._hypothesis_index[dedup_key] = node.node_id
            if parent_node_id:
                self._link_unlocked(parent_node_id, EdgeRelation.SPAWNS, node.node_id, observed_at=ts)
            return node

    def create_intent(
        self,
        *,
        title: str,
        rationale: str,
        capability: str,
        asset_ids: Sequence[str],
        parent_node_id: Optional[str] = None,
        hypothesis_id: Optional[str] = None,
        depends_on: Sequence[str] = (),
        budget_cost_estimate: int = 1,
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        with self._lock:
            anchors = self._require_authorized_assets(asset_ids)
            if isinstance(budget_cost_estimate, bool) or not isinstance(budget_cost_estimate, int) or budget_cost_estimate < 0:
                raise ValueError("budget_cost_estimate must be a non-negative integer")
            deps = tuple(dict.fromkeys(str(d) for d in depends_on if d))
            for dep_id in deps:
                dep_node = self._nodes.get(dep_id)
                if dep_node is None or dep_node.kind != LedgerNodeKind.INTENT:
                    raise LedgerError(f"depends_on references unknown INTENT: {dep_id!r}")
            if hypothesis_id is not None:
                hyp_node = self._nodes.get(hypothesis_id)
                if hyp_node is None or hyp_node.kind != LedgerNodeKind.HYPOTHESIS:
                    raise LedgerError(f"hypothesis_id not found: {hypothesis_id!r}")
            ts = self._ts(observed_at)
            node_id = str(uuid.uuid4())
            for dep_id in deps:
                if self._has_dependency_path(dep_id, node_id):
                    raise LedgerError("cyclic INTENT dependency detected")
            payload = {
                "capability": sanitize_utf8_text(capability, max_length=128),
                "hypothesis_id": hypothesis_id,
                "depends_on": list(deps),
                "budget_cost_estimate": budget_cost_estimate,
                "budget_spent": 0,
                "summary": "",
            }
            node = LedgerNode(
                node_id=node_id,
                kind=LedgerNodeKind.INTENT,
                title=sanitize_utf8_text(title, max_length=256),
                status=IntentStatus.PENDING.value,
                rationale=sanitize_utf8_text(rationale, max_length=1024),
                asset_ids=anchors,
                created_at=ts,
                updated_at=ts,
                payload=_freeze_payload(payload),
            )
            self._nodes[node.node_id] = node
            if parent_node_id:
                self._link_unlocked(parent_node_id, EdgeRelation.SPAWNS, node.node_id, observed_at=ts)
            if hypothesis_id and hypothesis_id != parent_node_id:
                self._link_unlocked(hypothesis_id, EdgeRelation.SPAWNS, node.node_id, observed_at=ts)
            return node

    # ---------------- CAS worker intent execution ----------------

    def claim_intent(
        self,
        intent_id: str,
        worker_id: str,
        *,
        observed_at: Optional[str] = None,
    ) -> Tuple[LedgerNode, str]:
        with self._lock:
            node = self._nodes.get(intent_id)
            if node is None or node.kind != LedgerNodeKind.INTENT:
                raise LedgerError(f"intent not found: {intent_id!r}")
            if not worker_id or not str(worker_id).strip():
                raise ValueError("worker_id must be non-empty")
            if node.status != IntentStatus.PENDING.value:
                raise ClaimConflictError(f"intent {intent_id!r} cannot be claimed in status {node.status}")
            # Re-verify scope fail-closed right before claiming.
            self._require_authorized_assets(node.asset_ids)
            for dep_id in node.payload_dict().get("depends_on", []):
                dep = self._nodes.get(dep_id)
                if dep is None or dep.status != IntentStatus.COMPLETED.value:
                    raise ClaimConflictError(f"intent dependency {dep_id!r} is not COMPLETED")
            token = secrets.token_hex(16)
            updated = replace(
                node,
                status=IntentStatus.CLAIMED.value,
                owner_worker=str(worker_id),
                claim_token=token,
                updated_at=self._ts(observed_at),
            )
            self._nodes[intent_id] = updated
            return updated, token

    def _assert_claim(self, intent_id: str, worker_id: str, claim_token: str) -> LedgerNode:
        node = self._nodes.get(intent_id)
        if node is None or node.kind != LedgerNodeKind.INTENT:
            raise LedgerError(f"intent not found: {intent_id!r}")
        if node.owner_worker != worker_id or not claim_token or node.claim_token != claim_token:
            raise ClaimConflictError(f"claim fence mismatch for intent {intent_id!r}")
        return node

    def start_intent(
        self,
        intent_id: str,
        worker_id: str,
        claim_token: str,
        *,
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        with self._lock:
            node = self._assert_claim(intent_id, worker_id, claim_token)
            if node.status != IntentStatus.CLAIMED.value:
                raise ClaimConflictError(f"intent {intent_id!r} must be CLAIMED to start (got {node.status})")
            ts = self._ts(observed_at)
            updated = replace(node, status=IntentStatus.RUNNING.value, updated_at=ts)
            self._nodes[intent_id] = updated
            for hyp_id in self._linked_hypotheses_for_intent(intent_id):
                hyp = self._nodes.get(hyp_id)
                if hyp is not None and hyp.status == HypothesisStatus.OPEN.value:
                    self._nodes[hyp_id] = replace(hyp, status=HypothesisStatus.TESTING.value, updated_at=ts)
            return updated

    def complete_intent(
        self,
        intent_id: str,
        worker_id: str,
        claim_token: str,
        *,
        budget_spent: int = 0,
        summary: str = "",
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        with self._lock:
            node = self._assert_claim(intent_id, worker_id, claim_token)
            if node.status not in (IntentStatus.CLAIMED.value, IntentStatus.RUNNING.value):
                raise ClaimConflictError(f"intent {intent_id!r} cannot complete from status {node.status}")
            payload = node.payload_dict()
            payload["budget_spent"] = int(budget_spent)
            payload["summary"] = sanitize_utf8_text(summary, max_length=1024)
            updated = replace(
                node,
                status=IntentStatus.COMPLETED.value,
                payload=_freeze_payload(payload),
                updated_at=self._ts(observed_at),
            )
            self._nodes[intent_id] = updated
            return updated

    def fail_intent(
        self,
        intent_id: str,
        worker_id: str,
        claim_token: str,
        *,
        status: IntentStatus = IntentStatus.FAILED,
        reason: str = "",
        budget_spent: int = 0,
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        if status not in (IntentStatus.BLOCKED, IntentStatus.FAILED, IntentStatus.CANCELLED):
            raise ValueError("fail_intent status must be BLOCKED, FAILED, or CANCELLED")
        with self._lock:
            node = self._assert_claim(intent_id, worker_id, claim_token)
            if node.status not in (IntentStatus.CLAIMED.value, IntentStatus.RUNNING.value):
                raise ClaimConflictError(f"intent {intent_id!r} cannot fail from status {node.status}")
            payload = node.payload_dict()
            payload["budget_spent"] = int(budget_spent)
            payload["summary"] = sanitize_utf8_text(reason, max_length=1024)
            updated = replace(
                node,
                status=status.value,
                payload=_freeze_payload(payload),
                updated_at=self._ts(observed_at),
            )
            self._nodes[intent_id] = updated
            return updated

    def recover_interrupted_intents(
        self,
        *,
        reason: str = "session restarted before worker completion",
        observed_at: Optional[str] = None,
    ) -> List[LedgerNode]:
        """Reset CLAIMED/RUNNING intents to PENDING and invalidate stale claim tokens."""
        with self._lock:
            ts = self._ts(observed_at)
            clean_reason = sanitize_utf8_text(reason, max_length=512)
            recovered: List[LedgerNode] = []
            for node_id, node in list(self._nodes.items()):
                if node.kind != LedgerNodeKind.INTENT:
                    continue
                if node.status not in (IntentStatus.CLAIMED.value, IntentStatus.RUNNING.value):
                    continue
                payload = node.payload_dict()
                payload["recovery_count"] = int(payload.get("recovery_count", 0)) + 1
                payload["last_recovery_reason"] = clean_reason
                updated = replace(
                    node,
                    status=IntentStatus.PENDING.value,
                    owner_worker=None,
                    claim_token=None,
                    payload=_freeze_payload(payload),
                    updated_at=ts,
                )
                self._nodes[node_id] = updated
                recovered.append(updated)
            return recovered

    # ---------------- observations, evidence, candidates, findings ----------------

    def record_observation(
        self,
        *,
        title: str,
        summary: str,
        source: str,
        asset_ids: Sequence[str],
        intent_id: Optional[str] = None,
        hypothesis_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        with self._lock:
            anchors = self._validate_assets_exist(asset_ids)
            ts = self._ts(observed_at)
            clean_payload = {
                "source": sanitize_utf8_text(source, max_length=128),
                "summary": sanitize_utf8_text(summary, max_length=1500),
            }
            if payload:
                for k, v in payload.items():
                    clean_payload[sanitize_utf8_text(k, max_length=64)] = sanitize_utf8_text(v, max_length=512)
            node = LedgerNode(
                node_id=str(uuid.uuid4()),
                kind=LedgerNodeKind.OBSERVATION,
                title=sanitize_utf8_text(title, max_length=256),
                status="RECORDED",
                rationale=sanitize_utf8_text(summary, max_length=1024),
                asset_ids=anchors,
                created_at=ts,
                updated_at=ts,
                payload=_freeze_payload(clean_payload),
            )
            self._nodes[node.node_id] = node
            if intent_id:
                self._link_unlocked(intent_id, EdgeRelation.YIELDS, node.node_id, observed_at=ts)
            if hypothesis_id:
                self._link_unlocked(node.node_id, EdgeRelation.DERIVED_FROM, hypothesis_id, observed_at=ts)
            return node

    def record_evidence(
        self,
        *,
        kind: str,
        summary: str,
        source: str,
        is_deterministic_proof: bool = False,
        asset_ids: Sequence[str] = (),
        intent_id: Optional[str] = None,
        hypothesis_id: Optional[str] = None,
        candidate_fingerprint_value: Optional[str] = None,
        finding_fingerprint: Optional[str] = None,
        request_method: Optional[str] = None,
        request_url: Optional[str] = None,
        response_status: Optional[int] = None,
        matched_signature: Optional[str] = None,
        elapsed_ms: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
        observed_at: Optional[str] = None,
    ) -> Tuple[EvidenceArtifact, LedgerNode]:
        with self._lock:
            anchors = self._validate_assets_exist(asset_ids)
            ts = self._ts(observed_at)
            artifact = EvidenceArtifact.create(
                session_id=self.session_id,
                kind=kind,
                summary=summary,
                source=source,
                created_at=ts,
                is_deterministic_proof=is_deterministic_proof,
                request_method=request_method,
                request_url=request_url,
                response_status=response_status,
                matched_signature=matched_signature,
                elapsed_ms=elapsed_ms,
                asset_ids=anchors,
                hypothesis_id=hypothesis_id,
                candidate_fingerprint_value=candidate_fingerprint_value,
                finding_fingerprint=finding_fingerprint,
                metadata=metadata,
            )
            self._evidence[artifact.evidence_id] = artifact
            node = LedgerNode(
                node_id=str(uuid.uuid4()),
                kind=LedgerNodeKind.EVIDENCE,
                title=sanitize_utf8_text(f"{artifact.kind}: {artifact.source}", max_length=256),
                status="PROVEN_ARTIFACT" if is_deterministic_proof else "RECORDED",
                rationale=artifact.summary,
                asset_ids=anchors,
                created_at=ts,
                updated_at=ts,
                payload=_freeze_payload({
                    "evidence_id": artifact.evidence_id,
                    "content_sha256": artifact.content_sha256,
                    "is_deterministic_proof": artifact.is_deterministic_proof,
                    "kind": artifact.kind,
                    "source": artifact.source,
                    "candidate_fingerprint": artifact.candidate_fingerprint,
                    "finding_fingerprint": artifact.finding_fingerprint,
                }),
            )
            self._nodes[node.node_id] = node
            if intent_id:
                self._link_unlocked(intent_id, EdgeRelation.YIELDS, node.node_id, observed_at=ts)
            if hypothesis_id:
                self._link_unlocked(node.node_id, EdgeRelation.DERIVED_FROM, hypothesis_id, observed_at=ts)
            return artifact, node

    def record_candidate(
        self,
        candidate: DetectionCandidate,
        *,
        asset_ids: Sequence[str],
        intent_id: Optional[str] = None,
        hypothesis_id: Optional[str] = None,
        evidence_node_ids: Sequence[str] = (),
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        if not isinstance(candidate, DetectionCandidate):
            raise TypeError("candidate must be a DetectionCandidate")
        with self._lock:
            anchors = self._validate_assets_exist(asset_ids)
            ts = self._ts(observed_at)
            cand_fp = candidate_fingerprint(candidate)
            existing_id = self._candidate_index.get(cand_fp)
            if existing_id is not None and existing_id in self._nodes:
                node = self._nodes[existing_id]
            else:
                node = LedgerNode(
                    node_id=str(uuid.uuid4()),
                    kind=LedgerNodeKind.CANDIDATE,
                    title=sanitize_utf8_text(
                        f"{candidate.finding_type} candidate ({candidate.parameter or candidate.target})",
                        max_length=256,
                    ),
                    status="UNVERIFIED",
                    rationale=sanitize_utf8_text(candidate.reason, max_length=1024),
                    asset_ids=anchors,
                    created_at=ts,
                    updated_at=ts,
                    payload=_freeze_payload({
                        "candidate_fingerprint": cand_fp,
                        "finding_type": candidate.finding_type,
                        "target": redact_url(candidate.target),
                        "parameter": candidate.parameter,
                        "method": candidate.method.upper(),
                        "technique": candidate.technique,
                        "confidence": candidate.confidence,
                        "verification_required": candidate.verification_required,
                    }),
                )
                self._nodes[node.node_id] = node
                self._candidate_index[cand_fp] = node.node_id
            if intent_id:
                self._link_unlocked(intent_id, EdgeRelation.YIELDS, node.node_id, observed_at=ts)
            if hypothesis_id:
                self._link_unlocked(node.node_id, EdgeRelation.DERIVED_FROM, hypothesis_id, observed_at=ts)
                hyp = self._nodes.get(hypothesis_id)
                if hyp is not None and hyp.status in (HypothesisStatus.OPEN.value, HypothesisStatus.TESTING.value):
                    self._nodes[hypothesis_id] = replace(hyp, status=HypothesisStatus.SUPPORTED.value, updated_at=ts)
            for ev_node_id in evidence_node_ids:
                if ev_node_id in self._nodes:
                    self._link_unlocked(node.node_id, EdgeRelation.DERIVED_FROM, ev_node_id, observed_at=ts)
            return node

    def record_confirmed_finding(
        self,
        finding: Finding,
        *,
        asset_ids: Sequence[str],
        proof_evidence_node_id: str,
        candidate_node_id: Optional[str] = None,
        hypothesis_id: Optional[str] = None,
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        if not isinstance(finding, Finding):
            raise TypeError("finding must be a core_engine.Finding")
        if finding.observation_status != ObservationStatus.PRESENT:
            raise HypothesisTransitionError("only PRESENT Core Findings may create a FINDING_REF")
        if not finding.fingerprint:
            raise HypothesisTransitionError("Core Finding fingerprint is required")
        with self._lock:
            proof_node = self._nodes.get(proof_evidence_node_id)
            if proof_node is None or proof_node.kind != LedgerNodeKind.EVIDENCE:
                raise HypothesisTransitionError("proof_evidence_node_id must reference an EVIDENCE node")
            ev_id = proof_node.payload_dict().get("evidence_id")
            artifact = self._evidence.get(str(ev_id))
            if artifact is None or not artifact.is_deterministic_proof or not artifact.verify_hash():
                raise HypothesisTransitionError(
                    "FINDING_REF promotion requires deterministic proof evidence with valid SHA-256"
                )
            anchors = self._validate_assets_exist(asset_ids)
            ts = self._ts(observed_at)
            existing_id = self._finding_index.get(finding.fingerprint)
            if existing_id is not None and existing_id in self._nodes:
                node = self._nodes[existing_id]
            else:
                node = LedgerNode(
                    node_id=str(uuid.uuid4()),
                    kind=LedgerNodeKind.FINDING_REF,
                    title=sanitize_utf8_text(
                        f"{finding.type} on {redact_url(finding.target)} ({finding.parameter})",
                        max_length=256,
                    ),
                    status=finding.status.value,
                    rationale=sanitize_utf8_text(f"Core Finding confirmed via {finding.source}", max_length=1024),
                    asset_ids=anchors,
                    created_at=ts,
                    updated_at=ts,
                    payload=_freeze_payload({
                        "finding_id": finding.id,
                        "finding_fingerprint": finding.fingerprint,
                        "finding_type": finding.type,
                        "target": redact_url(finding.target),
                        "parameter": finding.parameter,
                        "method": (finding.method or "GET").upper(),
                        "severity": finding.severity.value,
                        "confidence": finding.confidence,
                        "source": finding.source,
                    }),
                )
                self._nodes[node.node_id] = node
                self._finding_index[finding.fingerprint] = node.node_id
            self._link_unlocked(proof_evidence_node_id, EdgeRelation.PROVES, node.node_id, observed_at=ts)
            if candidate_node_id and candidate_node_id in self._nodes:
                cand = self._nodes[candidate_node_id]
                self._nodes[candidate_node_id] = replace(cand, status="PROMOTED", updated_at=ts)
                self._link_unlocked(candidate_node_id, EdgeRelation.PROVES, node.node_id, observed_at=ts)
            if hypothesis_id and hypothesis_id in self._nodes:
                self._link_unlocked(hypothesis_id, EdgeRelation.PROVES, node.node_id, observed_at=ts)
                self.transition_hypothesis(
                    hypothesis_id,
                    HypothesisStatus.PROVEN,
                    reason=f"proven by finding_ref {finding.fingerprint[:12]}",
                    evidence_node_id=proof_evidence_node_id,
                    observed_at=ts,
                )
            return node

    def sync_finding_ref(self, finding: Finding, *, observed_at: Optional[str] = None) -> Optional[LedgerNode]:
        """Synchronize authoritative Core Finding.id and status onto an existing FINDING_REF."""
        if not finding.fingerprint:
            return None
        with self._lock:
            node_id = self._finding_index.get(finding.fingerprint)
            if node_id is None or node_id not in self._nodes:
                return None
            node = self._nodes[node_id]
            payload = node.payload_dict()
            payload["finding_id"] = finding.id
            payload["severity"] = finding.severity.value
            payload["confidence"] = finding.confidence
            updated = replace(
                node,
                status=finding.status.value,
                payload=_freeze_payload(payload),
                updated_at=self._ts(observed_at),
            )
            self._nodes[node_id] = updated
            return updated

    # ---------------- hypothesis lifecycle ----------------

    def transition_hypothesis(
        self,
        hypothesis_id: str,
        new_status: HypothesisStatus,
        *,
        reason: str = "",
        evidence_node_id: Optional[str] = None,
        reopen_reason: str = "",
        observed_at: Optional[str] = None,
    ) -> LedgerNode:
        with self._lock:
            node = self._nodes.get(hypothesis_id)
            if node is None or node.kind != LedgerNodeKind.HYPOTHESIS:
                raise LedgerError(f"hypothesis node not found: {hypothesis_id!r}")
            current = HypothesisStatus(node.status)
            if current == new_status:
                return node
            payload = node.payload_dict()
            ts = self._ts(observed_at)

            # Reopening REJECTED or EXHAUSTED requires BOTH new evidence AND reopen_reason.
            if current in (HypothesisStatus.REJECTED, HypothesisStatus.EXHAUSTED) and new_status in (
                HypothesisStatus.OPEN,
                HypothesisStatus.TESTING,
            ):
                if not evidence_node_id or evidence_node_id not in self._nodes:
                    raise HypothesisTransitionError(
                        "reopening a REJECTED/EXHAUSTED hypothesis requires a linked evidence_node_id"
                    )
                ev_node = self._nodes[evidence_node_id]
                if ev_node.kind not in (LedgerNodeKind.EVIDENCE, LedgerNodeKind.OBSERVATION):
                    raise HypothesisTransitionError(
                        "reopen evidence_node_id must reference an EVIDENCE or OBSERVATION node"
                    )
                if not reopen_reason or not reopen_reason.strip():
                    raise HypothesisTransitionError(
                        "reopening a REJECTED/EXHAUSTED hypothesis requires a non-empty reopen_reason"
                    )
                payload["reopen_reason"] = sanitize_utf8_text(reopen_reason, max_length=512)
                self._link_unlocked(ev_node.node_id, EdgeRelation.DERIVED_FROM, hypothesis_id, observed_at=ts)

            elif new_status == HypothesisStatus.PROVEN:
                # Must have a PROVES edge to a FINDING_REF backed by deterministic proof evidence.
                has_proof = False
                for edge in self._edges.values():
                    if (
                        edge.source_node_id == hypothesis_id
                        and edge.relation == EdgeRelation.PROVES
                        and self._node_has_deterministic_proof(edge.target_node_id)
                    ):
                        has_proof = True
                        break
                if not has_proof:
                    raise HypothesisTransitionError(
                        "hypothesis cannot transition to PROVEN without a FINDING_REF backed by deterministic proof"
                    )

            elif new_status == HypothesisStatus.REJECTED:
                if current in (HypothesisStatus.INCONCLUSIVE, HypothesisStatus.BLOCKED):
                    raise HypothesisTransitionError(
                        f"hypothesis in {current.value} cannot be marked REJECTED without a new deterministic negative control"
                    )
                if current == HypothesisStatus.PROVEN:
                    raise HypothesisTransitionError("PROVEN hypothesis cannot be directly marked REJECTED")
                if not reason or not reason.strip():
                    raise HypothesisTransitionError("REJECTED hypothesis requires a non-empty close reason")
                if evidence_node_id is not None:
                    if evidence_node_id not in self._nodes:
                        raise HypothesisTransitionError("rejection evidence_node_id does not exist")
                    ev_node = self._nodes[evidence_node_id]
                    if ev_node.kind not in (LedgerNodeKind.EVIDENCE, LedgerNodeKind.OBSERVATION):
                        raise HypothesisTransitionError(
                            "rejection evidence_node_id must reference an EVIDENCE or OBSERVATION node"
                        )
                    self._link_unlocked(ev_node.node_id, EdgeRelation.DERIVED_FROM, hypothesis_id, observed_at=ts)
                if not self._node_has_linked_evidence_or_observation(hypothesis_id):
                    raise HypothesisTransitionError(
                        "REJECTED hypothesis requires at least one linked EVIDENCE or OBSERVATION node"
                    )
                payload["close_reason"] = sanitize_utf8_text(reason, max_length=512)

            elif current == HypothesisStatus.PROVEN and new_status != HypothesisStatus.PROVEN:
                raise HypothesisTransitionError("PROVEN hypothesis cannot be downgraded")

            if reason and new_status != HypothesisStatus.REJECTED:
                payload["last_reason"] = sanitize_utf8_text(reason, max_length=512)

            updated = replace(
                node,
                status=new_status.value,
                payload=_freeze_payload(payload),
                updated_at=ts,
            )
            self._nodes[hypothesis_id] = updated
            return updated

    # ---------------- restore, integrity, rendering, summary ----------------

    def restore(
        self,
        *,
        evidence: Iterable[EvidenceArtifact],
        nodes: Iterable[LedgerNode],
        edges: Iterable[LedgerEdge],
    ) -> None:
        """Restore persisted ledger state while verifying hashes and node/asset links."""
        with self._lock:
            for art in evidence:
                if not art.verify_hash():
                    raise EvidenceIntegrityError(f"evidence {art.evidence_id!r} hash mismatch on restore")
                self._evidence[art.evidence_id] = art
            for node in nodes:
                self._nodes[node.node_id] = node
                if node.kind == LedgerNodeKind.HYPOTHESIS:
                    p = node.payload_dict()
                    key = (
                        str(p.get("vuln_class", "")).upper(),
                        tuple(sorted(node.asset_ids)),
                        str(p.get("parameter", "")),
                        str(p.get("method", "GET")).upper(),
                        str(p.get("auth_role", "anonymous")).lower(),
                    )
                    self._hypothesis_index[key] = node.node_id
                elif node.kind == LedgerNodeKind.CANDIDATE:
                    fp = node.payload_dict().get("candidate_fingerprint")
                    if fp:
                        self._candidate_index[str(fp)] = node.node_id
                elif node.kind == LedgerNodeKind.FINDING_REF:
                    fp = node.payload_dict().get("finding_fingerprint")
                    if fp:
                        self._finding_index[str(fp)] = node.node_id
            for edge in edges:
                self._edges[(edge.source_node_id, edge.relation, edge.target_node_id)] = edge
            self.verify_integrity()

    def verify_integrity(self) -> bool:
        """Verify evidence SHA-256 digests, proof invariants, asset anchors, and edges."""
        with self._lock:
            for art in self._evidence.values():
                if not art.verify_hash():
                    raise EvidenceIntegrityError(f"tampered evidence artifact: {art.evidence_id!r}")
            for node in self._nodes.values():
                for asset_id in node.asset_ids:
                    if self.asset_inventory.get(asset_id) is None:
                        raise LedgerError(f"node {node.node_id!r} references missing asset {asset_id!r}")
                if node.kind == LedgerNodeKind.EVIDENCE:
                    payload = node.payload_dict()
                    ev_id = payload.get("evidence_id")
                    art = self._evidence.get(str(ev_id))
                    if art is None:
                        raise EvidenceIntegrityError(f"EVIDENCE node {node.node_id!r} missing artifact {ev_id!r}")
                    if payload.get("content_sha256") != art.content_sha256:
                        raise EvidenceIntegrityError(
                            f"EVIDENCE node {node.node_id!r} content_sha256 mismatch against artifact {ev_id!r}"
                        )
                    if bool(payload.get("is_deterministic_proof")) != art.is_deterministic_proof:
                        raise EvidenceIntegrityError(
                            f"EVIDENCE node {node.node_id!r} proof flag mismatch against artifact {ev_id!r}"
                        )
                elif node.kind == LedgerNodeKind.FINDING_REF:
                    if not self._node_has_deterministic_proof(node.node_id):
                        raise EvidenceIntegrityError(
                            f"FINDING_REF node {node.node_id!r} lacks deterministic proof evidence"
                        )
                elif node.kind == LedgerNodeKind.HYPOTHESIS and node.status == HypothesisStatus.PROVEN.value:
                    has_proof = any(
                        edge.source_node_id == node.node_id
                        and edge.relation == EdgeRelation.PROVES
                        and self._nodes.get(edge.target_node_id) is not None
                        and self._nodes[edge.target_node_id].kind == LedgerNodeKind.FINDING_REF
                        and self._node_has_deterministic_proof(edge.target_node_id)
                        for edge in self._edges.values()
                    )
                    if not has_proof:
                        raise EvidenceIntegrityError(
                            f"PROVEN hypothesis {node.node_id!r} lacks a deterministic PROVES -> FINDING_REF edge"
                        )
            for edge in self._edges.values():
                if edge.source_node_id not in self._nodes or edge.target_node_id not in self._nodes:
                    raise LedgerError("ledger edge references missing node")
            return True

    def get_node(self, node_id: str) -> Optional[LedgerNode]:
        with self._lock:
            return self._nodes.get(node_id)

    def get_evidence(self, evidence_id: str) -> Optional[EvidenceArtifact]:
        with self._lock:
            return self._evidence.get(evidence_id)

    def nodes(self, kind: Optional[LedgerNodeKind] = None) -> List[LedgerNode]:
        with self._lock:
            return [
                n for n in self._nodes.values()
                if kind is None or n.kind == kind
            ]

    def edges(self) -> List[LedgerEdge]:
        with self._lock:
            return list(self._edges.values())

    def evidence_artifacts(self) -> List[EvidenceArtifact]:
        with self._lock:
            return list(self._evidence.values())

    def render_for_planner(self, envelope: Optional[UntrustedDataEnvelope] = None) -> str:
        """Render untrusted ledger state inside a nonce-framed data envelope."""
        with self._lock:
            env = envelope or UntrustedDataEnvelope()
            lines = [env.preamble()]
            for node in sorted(self._nodes.values(), key=lambda n: (n.kind.value, n.created_at, n.node_id)):
                body = json.dumps(
                    {
                        "node_id": node.node_id,
                        "kind": node.kind.value,
                        "status": node.status,
                        "title": node.title,
                        "rationale": node.rationale,
                        "asset_ids": list(node.asset_ids),
                    },
                    ensure_ascii=False,
                )
                lines.append(env.wrap("ledger_node", body, max_length=2048))
            return "\n\n".join(lines)

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            by_kind: Dict[str, int] = {}
            hyp_by_status: Dict[str, int] = {}
            for node in self._nodes.values():
                by_kind[node.kind.value] = by_kind.get(node.kind.value, 0) + 1
                if node.kind == LedgerNodeKind.HYPOTHESIS:
                    hyp_by_status[node.status] = hyp_by_status.get(node.status, 0) + 1
            return {
                "session_id": self.session_id,
                "node_count": len(self._nodes),
                "edge_count": len(self._edges),
                "evidence_count": len(self._evidence),
                "nodes_by_kind": dict(sorted(by_kind.items())),
                "hypotheses_by_status": dict(sorted(hyp_by_status.items())),
                "nodes": [n.to_dict() for n in self._nodes.values()],
                "edges": [e.to_dict() for e in self._edges.values()],
                "evidence": [a.to_dict() for a in self._evidence.values()],
            }
