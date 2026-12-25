"""Human approval gates for controlled autonomous tool execution (Phase 9)."""
from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple


class ApprovalLevel(str, Enum):
    AUTO = "AUTO"
    OPERATOR_REQUIRED = "OPERATOR_REQUIRED"
    FORBIDDEN = "FORBIDDEN"


class ApprovalDecision(str, Enum):
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    DEFERRED = "DEFERRED"


@dataclass(frozen=True)
class ApprovalRequest:
    scan_id: str
    tool_id: str
    worker_role: str
    asset_ids: Tuple[str, ...]
    rationale: str
    estimated_requests: int


@dataclass(frozen=True)
class ApprovalAuditEntry:
    timestamp: str
    scan_id: str
    tool_id: str
    worker_role: str
    asset_ids: Tuple[str, ...]
    level: ApprovalLevel
    decision: ApprovalDecision
    reason: str


ApprovalCallback = Callable[[ApprovalRequest], ApprovalDecision]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class ApprovalGate:
    """Code-enforced approval policy for AUTO, OPERATOR_REQUIRED, and FORBIDDEN tools."""

    def __init__(self, operator_callback: Optional[ApprovalCallback] = None) -> None:
        self._callback = operator_callback
        self._lock = threading.RLock()
        self._grants: Set[Tuple[str, str, Tuple[str, ...]]] = set()
        self._audit: List[ApprovalAuditEntry] = []

    def grant(self, scan_id: str, tool_id: str, asset_ids: Sequence[str] = ()) -> None:
        """Pre-authorize a specific (scan_id, tool_id, sorted asset_ids) execution."""
        key = (str(scan_id), str(tool_id), tuple(sorted(str(a) for a in asset_ids)))
        with self._lock:
            self._grants.add(key)

    def revoke(self, scan_id: str, tool_id: str, asset_ids: Sequence[str] = ()) -> None:
        key = (str(scan_id), str(tool_id), tuple(sorted(str(a) for a in asset_ids)))
        with self._lock:
            self._grants.discard(key)

    def _has_grant(self, scan_id: str, tool_id: str, asset_ids: Tuple[str, ...]) -> bool:
        sorted_assets = tuple(sorted(asset_ids))
        return (scan_id, tool_id, sorted_assets) in self._grants or (scan_id, tool_id, ()) in self._grants

    def check(self, level: ApprovalLevel, request: ApprovalRequest) -> Tuple[ApprovalDecision, str]:
        if level == ApprovalLevel.FORBIDDEN:
            decision = ApprovalDecision.DENIED
            reason = f"tool {request.tool_id!r} is FORBIDDEN by policy"
        elif level == ApprovalLevel.AUTO:
            decision = ApprovalDecision.APPROVED
            reason = "auto-approved passive or safe-active tool"
        elif level == ApprovalLevel.OPERATOR_REQUIRED:
            with self._lock:
                granted = self._has_grant(request.scan_id, request.tool_id, request.asset_ids)
            if granted:
                decision = ApprovalDecision.APPROVED
                reason = "pre-granted operator approval matched scan, tool, and assets"
            elif self._callback is not None:
                try:
                    cb_decision = self._callback(request)
                except Exception as exc:
                    decision = ApprovalDecision.DEFERRED
                    reason = f"operator approval callback failed: {type(exc).__name__}"
                else:
                    if not isinstance(cb_decision, ApprovalDecision):
                        decision = ApprovalDecision.DENIED
                        reason = "invalid approval callback decision type"
                    else:
                        decision = cb_decision
                        reason = f"operator callback returned {decision.value}"
            else:
                decision = ApprovalDecision.DEFERRED
                reason = f"tool {request.tool_id!r} requires explicit operator approval"
        else:
            decision = ApprovalDecision.DENIED
            reason = "unknown approval level (fail-closed)"

        entry = ApprovalAuditEntry(
            timestamp=_utc_now_iso(),
            scan_id=request.scan_id,
            tool_id=request.tool_id,
            worker_role=request.worker_role,
            asset_ids=tuple(sorted(request.asset_ids)),
            level=level,
            decision=decision,
            reason=reason,
        )
        with self._lock:
            self._audit.append(entry)
        return decision, reason

    def audit_log(self) -> List[ApprovalAuditEntry]:
        with self._lock:
            return list(self._audit)
