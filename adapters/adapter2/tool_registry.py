"""Declarative, scope- and approval-enforced Tool Registry (Phase 9).

Zero arbitrary shell or OS-command execution tools are allowed. Every tool
invocation validates: (1) registration & non-FORBIDDEN status, (2) worker role
permission, (3) strict Pydantic input schema, (4) fail-closed ScopeEngine check
on every extracted (url, method), (5) remaining BudgetManager allowance, and
(6) ApprovalGate decision.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple, Type

from pydantic import BaseModel, ConfigDict, ValidationError

from .approvals import ApprovalDecision, ApprovalGate, ApprovalLevel, ApprovalRequest
from .budget import BudgetManager, InvalidBudgetOriginError
from .models import TestOutcome


class ToolRiskLevel(str, Enum):
    PASSIVE = "PASSIVE"
    SAFE_ACTIVE = "SAFE_ACTIVE"
    STATE_CHANGING = "STATE_CHANGING"
    PRIVILEGED = "PRIVILEGED"


class ToolInputBase(BaseModel):
    """Base schema rejecting undeclared/injected fields from model output."""

    model_config = ConfigDict(extra="forbid")


ScopeExtractor = Callable[[BaseModel], Sequence[Tuple[str, str]]]
ToolHandler = Callable[["ToolExecutionContext", BaseModel], Awaitable["ToolExecutionResult"]]


@dataclass(frozen=True)
class ToolSpec:
    tool_id: str
    purpose: str
    risk_level: ToolRiskLevel
    approval_level: ApprovalLevel
    input_schema: Type[BaseModel]
    scope_extractor: ScopeExtractor
    allowed_worker_roles: Tuple[str, ...]
    estimated_requests: int = 1
    supported_evidence_types: Tuple[str, ...] = ()
    handler: Optional[ToolHandler] = None

    def __post_init__(self) -> None:
        if not self.tool_id or not self.purpose:
            raise ValueError("tool_id and purpose must be non-empty")
        if self.estimated_requests < 0:
            raise ValueError("estimated_requests must be non-negative")


@dataclass
class ToolExecutionContext:
    scan_id: str
    worker_role: str
    scope_engine: Any
    budget_manager: BudgetManager
    asset_ids: Tuple[str, ...] = ()
    rationale: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolExecutionResult:
    tool_id: str
    status: str  # OK | DENIED | DEFERRED | SKIPPED | ERROR
    coverage_outcome: TestOutcome
    requests_spent: int = 0
    summary: str = ""
    data: Dict[str, Any] = field(default_factory=dict)


class ToolRegistry:
    """Centralized capability gatekeeper for autonomous and orchestrated workers."""

    def __init__(self, approval_gate: Optional[ApprovalGate] = None) -> None:
        self.approval_gate = approval_gate or ApprovalGate()
        self._specs: Dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if not isinstance(spec, ToolSpec):
            raise TypeError("spec must be a ToolSpec")
        self._specs[spec.tool_id] = spec

    def get(self, tool_id: str) -> Optional[ToolSpec]:
        return self._specs.get(tool_id)

    def list_tools(self) -> List[ToolSpec]:
        return [self._specs[k] for k in sorted(self._specs)]

    def catalog_summary(self) -> List[Dict[str, Any]]:
        return [
            {
                "tool_id": spec.tool_id,
                "purpose": spec.purpose,
                "risk_level": spec.risk_level.value,
                "approval_level": spec.approval_level.value,
                "allowed_worker_roles": list(spec.allowed_worker_roles),
                "estimated_requests": spec.estimated_requests,
            }
            for spec in self.list_tools()
        ]

    async def invoke(
        self,
        tool_id: str,
        raw_input: Dict[str, Any],
        ctx: ToolExecutionContext,
    ) -> ToolExecutionResult:
        # 1. Registration & FORBIDDEN gate.
        spec = self._specs.get(tool_id)
        if spec is None:
            return ToolExecutionResult(
                tool_id=tool_id,
                status="DENIED",
                coverage_outcome=TestOutcome.SKIPPED,
                summary=f"unregistered tool {tool_id!r} rejected",
            )
        if spec.approval_level == ApprovalLevel.FORBIDDEN:
            self.approval_gate.check(
                spec.approval_level,
                ApprovalRequest(
                    scan_id=ctx.scan_id,
                    tool_id=tool_id,
                    worker_role=ctx.worker_role,
                    asset_ids=ctx.asset_ids,
                    rationale=ctx.rationale,
                    estimated_requests=spec.estimated_requests,
                ),
            )
            return ToolExecutionResult(
                tool_id=tool_id,
                status="DENIED",
                coverage_outcome=TestOutcome.BLOCKED,
                summary=f"tool {tool_id!r} is FORBIDDEN by policy",
            )

        # 2. Worker role permission gate (prevents privilege escalation).
        if ctx.worker_role not in spec.allowed_worker_roles:
            return ToolExecutionResult(
                tool_id=tool_id,
                status="DENIED",
                coverage_outcome=TestOutcome.BLOCKED,
                summary=f"worker role {ctx.worker_role!r} is not permitted to invoke {tool_id!r}",
            )

        # 3. Strict input schema validation.
        try:
            validated = spec.input_schema.model_validate(raw_input or {})
        except ValidationError as exc:
            return ToolExecutionResult(
                tool_id=tool_id,
                status="ERROR",
                coverage_outcome=TestOutcome.ERROR,
                summary=f"invalid tool input for {tool_id!r}: {exc.error_count()} validation error(s)",
            )

        # 4. Fail-closed ScopeEngine verification for every extracted target URL/method.
        targets = list(spec.scope_extractor(validated))
        for url, method in targets:
            if ctx.scope_engine is None:
                return ToolExecutionResult(
                    tool_id=tool_id,
                    status="DENIED",
                    coverage_outcome=TestOutcome.SKIPPED,
                    summary="missing ScopeEngine (fail-closed)",
                )
            try:
                authorized = bool(ctx.scope_engine.is_authorized(url, method))
            except Exception:
                authorized = False
            if not authorized:
                return ToolExecutionResult(
                    tool_id=tool_id,
                    status="DENIED",
                    coverage_outcome=TestOutcome.SKIPPED,
                    summary=f"scope rejected {method} {url}",
                )

        # 5. Budget check before dispatch.
        if spec.estimated_requests > 0:
            for url, _method in targets:
                try:
                    remaining = ctx.budget_manager.limit(ctx.scan_id, url) - ctx.budget_manager.used(ctx.scan_id, url)
                except InvalidBudgetOriginError as exc:
                    return ToolExecutionResult(
                        tool_id=tool_id,
                        status="DENIED",
                        coverage_outcome=TestOutcome.ERROR,
                        summary=str(exc),
                    )
                if remaining < spec.estimated_requests:
                    return ToolExecutionResult(
                        tool_id=tool_id,
                        status="SKIPPED",
                        coverage_outcome=TestOutcome.SKIPPED,
                        summary=f"insufficient budget for {tool_id!r}: remaining={remaining}, required={spec.estimated_requests}",
                    )

        # 6. Human approval gate.
        decision, reason = self.approval_gate.check(
            spec.approval_level,
            ApprovalRequest(
                scan_id=ctx.scan_id,
                tool_id=tool_id,
                worker_role=ctx.worker_role,
                asset_ids=ctx.asset_ids,
                rationale=ctx.rationale,
                estimated_requests=spec.estimated_requests,
            ),
        )
        if decision == ApprovalDecision.DEFERRED:
            return ToolExecutionResult(
                tool_id=tool_id,
                status="DEFERRED",
                coverage_outcome=TestOutcome.BLOCKED,
                summary=reason,
            )
        if decision != ApprovalDecision.APPROVED:
            return ToolExecutionResult(
                tool_id=tool_id,
                status="DENIED",
                coverage_outcome=TestOutcome.BLOCKED,
                summary=reason,
            )

        if spec.handler is None:
            return ToolExecutionResult(
                tool_id=tool_id,
                status="ERROR",
                coverage_outcome=TestOutcome.ERROR,
                summary=f"tool {tool_id!r} has no handler registered",
            )
        return await spec.handler(ctx, validated)
