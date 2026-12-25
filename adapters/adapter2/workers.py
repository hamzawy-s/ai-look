"""Coordinated Specialist Workers with CAS fencing, timeouts & recovery (Phase 9)."""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .budget import BudgetManager
from .ledger import ClaimConflictError, ExplorationLedger, IntentStatus, LedgerNode, LedgerNodeKind
from .planner import AutonomousPlanner, PlannerStopReason
from .tool_registry import ToolExecutionContext, ToolExecutionResult, ToolRegistry

RECON_DISCOVERY_WORKER = "RECON_DISCOVERY_WORKER"
AUTH_AUTHZ_WORKER = "AUTH_AUTHZ_WORKER"
INJECTION_WORKER = "INJECTION_WORKER"
API_LOGIC_WORKER = "API_LOGIC_WORKER"
VERIFICATION_WORKER = "VERIFICATION_WORKER"

_CAPABILITY_ROLE_DEFAULT = {
    "surface.discover": RECON_DISCOVERY_WORKER,
    "authz.matrix": AUTH_AUTHZ_WORKER,
    "sqli.assess": INJECTION_WORKER,
    "xss.assess": INJECTION_WORKER,
    "api.assess": API_LOGIC_WORKER,
    "verify.independent": VERIFICATION_WORKER,
}


@dataclass(frozen=True)
class WorkerExecutionTrace:
    intent_id: str
    worker_role: str
    capability: str
    status: str
    requests_spent: int
    duration_ms: float
    summary: str


@dataclass(frozen=True)
class AutonomousRunResult:
    cycles_executed: int
    stop_reason: PlannerStopReason
    traces: Tuple[WorkerExecutionTrace, ...]
    rejected_drafts: Tuple[str, ...]
    recovered_intents: int


class WorkerCoordinator:
    """Executes pending ExplorationLedger intents through ToolRegistry with CAS fencing."""

    def __init__(
        self,
        *,
        ledger: ExplorationLedger,
        tool_registry: ToolRegistry,
        scope_engine: Any,
        budget_manager: BudgetManager,
        scan_id: str,
        max_concurrency: int = 3,
        intent_timeout_seconds: float = 30.0,
    ) -> None:
        self.ledger = ledger
        self.tool_registry = tool_registry
        self.scope_engine = scope_engine
        self.budget_manager = budget_manager
        self.scan_id = scan_id
        self.max_concurrency = max(1, int(max_concurrency))
        self.intent_timeout_seconds = max(0.1, float(intent_timeout_seconds))
        self._traces: List[WorkerExecutionTrace] = []

    def _role_for_capability(self, capability: str) -> str:
        spec = self.tool_registry.get(capability)
        if spec is not None and spec.allowed_worker_roles:
            return spec.allowed_worker_roles[0]
        return _CAPABILITY_ROLE_DEFAULT.get(capability, RECON_DISCOVERY_WORKER)

    async def execute_intent(
        self,
        intent_id: str,
        *,
        worker_role: Optional[str] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> WorkerExecutionTrace:
        node = self.ledger.get_node(intent_id)
        if node is None or node.kind != LedgerNodeKind.INTENT:
            raise KeyError(f"intent not found: {intent_id!r}")
        payload = node.payload_dict()
        capability = str(payload.get("capability", ""))
        role = worker_role or self._role_for_capability(capability)
        worker_id = f"{role}:{intent_id[:8]}"
        started = time.monotonic()

        try:
            _claimed, claim_token = self.ledger.claim_intent(intent_id, worker_id)
        except ClaimConflictError as exc:
            trace = WorkerExecutionTrace(
                intent_id=intent_id,
                worker_role=role,
                capability=capability,
                status="CLAIM_CONFLICT",
                requests_spent=0,
                duration_ms=0.0,
                summary=str(exc),
            )
            self._traces.append(trace)
            return trace

        if cancel_event is not None and cancel_event.is_set():
            self.ledger.fail_intent(
                intent_id, worker_id, claim_token,
                status=IntentStatus.CANCELLED, reason="cancelled before start",
            )
            trace = WorkerExecutionTrace(
                intent_id=intent_id,
                worker_role=role,
                capability=capability,
                status="CANCELLED",
                requests_spent=0,
                duration_ms=(time.monotonic() - started) * 1000.0,
                summary="cancelled before start",
            )
            self._traces.append(trace)
            return trace

        self.ledger.start_intent(intent_id, worker_id, claim_token)
        ctx = ToolExecutionContext(
            scan_id=self.scan_id,
            worker_role=role,
            scope_engine=self.scope_engine,
            budget_manager=self.budget_manager,
            asset_ids=node.asset_ids,
            rationale=node.rationale,
        )
        try:
            result: ToolExecutionResult = await asyncio.wait_for(
                self.tool_registry.invoke(capability, dict(payload.get("tool_input") or {}), ctx),
                timeout=self.intent_timeout_seconds,
            )
        except asyncio.TimeoutError:
            self.ledger.fail_intent(
                intent_id, worker_id, claim_token,
                status=IntentStatus.FAILED, reason="intent execution timed out",
            )
            trace = WorkerExecutionTrace(
                intent_id=intent_id,
                worker_role=role,
                capability=capability,
                status="TIMEOUT",
                requests_spent=0,
                duration_ms=(time.monotonic() - started) * 1000.0,
                summary="intent execution timed out",
            )
            self._traces.append(trace)
            return trace
        except asyncio.CancelledError:
            self.ledger.fail_intent(
                intent_id, worker_id, claim_token,
                status=IntentStatus.CANCELLED, reason="worker task cancelled",
            )
            raise
        except Exception as exc:
            self.ledger.fail_intent(
                intent_id, worker_id, claim_token,
                status=IntentStatus.FAILED, reason=f"{type(exc).__name__}: {str(exc)[:180]}",
            )
            trace = WorkerExecutionTrace(
                intent_id=intent_id,
                worker_role=role,
                capability=capability,
                status="ERROR",
                requests_spent=0,
                duration_ms=(time.monotonic() - started) * 1000.0,
                summary=f"{type(exc).__name__}",
            )
            self._traces.append(trace)
            return trace

        if result.status == "OK":
            self.ledger.complete_intent(
                intent_id, worker_id, claim_token,
                budget_spent=result.requests_spent,
                summary=result.summary,
            )
        elif result.status in ("DENIED", "DEFERRED", "SKIPPED"):
            self.ledger.fail_intent(
                intent_id, worker_id, claim_token,
                status=IntentStatus.BLOCKED,
                reason=result.summary,
                budget_spent=result.requests_spent,
            )
        else:
            self.ledger.fail_intent(
                intent_id, worker_id, claim_token,
                status=IntentStatus.FAILED,
                reason=result.summary,
                budget_spent=result.requests_spent,
            )

        trace = WorkerExecutionTrace(
            intent_id=intent_id,
            worker_role=role,
            capability=capability,
            status=result.status,
            requests_spent=result.requests_spent,
            duration_ms=(time.monotonic() - started) * 1000.0,
            summary=result.summary,
        )
        self._traces.append(trace)
        return trace

    async def drain_pending(
        self,
        *,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> List[WorkerExecutionTrace]:
        sem = asyncio.Semaphore(self.max_concurrency)
        pending = [
            node.node_id
            for node in self.ledger.nodes(LedgerNodeKind.INTENT)
            if node.status == IntentStatus.PENDING.value
        ]
        if not pending:
            return []

        async def _run_one(intent_id: str) -> WorkerExecutionTrace:
            async with sem:
                return await self.execute_intent(intent_id, cancel_event=cancel_event)

        results = await asyncio.gather(*[_run_one(iid) for iid in pending])
        return list(results)

    async def run_autonomous(
        self,
        planner: AutonomousPlanner,
        *,
        max_cycles: int = 5,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> AutonomousRunResult:
        recovered = len(self.ledger.recover_interrupted_intents())
        all_traces: List[WorkerExecutionTrace] = []
        rejected: List[str] = []
        stop_reason = PlannerStopReason.MAX_TURNS_REACHED
        cycles = 0

        for _ in range(max(1, int(max_cycles))):
            if cancel_event is not None and cancel_event.is_set():
                stop_reason = PlannerStopReason.CANCELLED
                break
            cycles += 1
            cycle = await planner.plan_cycle()
            rejected.extend(cycle.rejected_drafts)
            if not cycle.created_intents:
                stop_reason = cycle.stop_reason or PlannerStopReason.FRONTIER_EXHAUSTED
                break
            batch_traces = await self.drain_pending(cancel_event=cancel_event)
            all_traces.extend(batch_traces)
            if batch_traces and all(t.status == "DEFERRED" for t in batch_traces):
                stop_reason = PlannerStopReason.AWAITING_APPROVAL
                break
            if cancel_event is not None and cancel_event.is_set():
                stop_reason = PlannerStopReason.CANCELLED
                break

        return AutonomousRunResult(
            cycles_executed=cycles,
            stop_reason=stop_reason,
            traces=tuple(all_traces),
            rejected_drafts=tuple(rejected),
            recovered_intents=recovered,
        )

    def traces(self) -> List[WorkerExecutionTrace]:
        return list(self._traces)
