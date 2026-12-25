"""Per-role Model Router with budget-safe failover & Core AIAnalysisLayer adapter (Phase 8)."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from adapters.adapter2.data_envelope import UntrustedDataEnvelope
from core_engine import Finding, ObservationStatus

from .accounting import (
    AIBudgetExceededError,
    AIBudgetTracker,
    ContextWindowExceededError,
    ModelHealthTracker,
    RateLimitExceededError,
    SlidingWindowRateLimiter,
)
from .manager import ModelProviderManager, ProviderNotTestedError
from .models import AIRole, AIRequest, AIResponse, TokenUsageRecord


class NoAvailableModelError(RuntimeError):
    """Raised when no enabled, tested, healthy model is available for an AI role."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class ModelRouter:
    """Routes advisory AI requests by role with circuit-breaking & budget-safe failover."""

    def __init__(
        self,
        manager: ModelProviderManager,
        *,
        budget_tracker: Optional[AIBudgetTracker] = None,
        health_tracker: Optional[ModelHealthTracker] = None,
        rate_limiter: Optional[SlidingWindowRateLimiter] = None,
        role_routes: Optional[Dict[AIRole, List[str]]] = None,
    ) -> None:
        self.manager = manager
        self.budget = budget_tracker or AIBudgetTracker()
        self.health = health_tracker or ModelHealthTracker()
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter()
        self._role_routes: Dict[AIRole, List[str]] = {
            role: list(models) for role, models in (role_routes or {}).items()
        }

    def set_role_route(self, role: AIRole, model_ids: List[str]) -> None:
        for mid in model_ids:
            if self.manager.get_model(mid) is None:
                raise KeyError(f"model not registered: {mid!r}")
        self._role_routes[role] = list(dict.fromkeys(model_ids))

    def candidates_for_role(self, role: AIRole) -> List[str]:
        ordered: List[str] = []
        for mid in self._role_routes.get(role, []):
            if mid not in ordered:
                ordered.append(mid)
        if self.manager.default_model_id and self.manager.default_model_id not in ordered:
            ordered.append(self.manager.default_model_id)
        for mid in self.manager.fallback_model_ids:
            if mid not in ordered:
                ordered.append(mid)
        return ordered

    def _build_framed_prompt(self, request: AIRequest) -> Tuple[str, str]:
        if not request.untrusted_context:
            return request.system_prompt, request.prompt
        env = UntrustedDataEnvelope()
        system_prompt = (
            f"{request.system_prompt}\n\n{env.preamble()}"
            if request.system_prompt
            else env.preamble()
        )
        blocks = [request.prompt]
        for field_name, value in sorted(request.untrusted_context.items()):
            rendered = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            blocks.append(env.wrap(field_name, rendered, max_length=4096))
        return system_prompt, "\n\n".join(blocks)

    async def route(
        self,
        request: AIRequest,
        *,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> AIResponse:
        candidates = self.candidates_for_role(request.role)
        if not candidates:
            raise NoAvailableModelError(f"no models configured for role {request.role.value}")

        system_prompt, prompt = self._build_framed_prompt(request)
        est_input_tokens = max(1, (len(system_prompt) + len(prompt) + 3) // 4)
        attempted: List[str] = []
        errors: List[str] = []
        saw_budget_block = False
        saw_context_block = False

        for model_id in candidates:
            if cancel_event is not None and cancel_event.is_set():
                raise asyncio.CancelledError("AI routing cancelled")
            profile = self.manager.get_model(model_id)
            if profile is None:
                continue
            if not profile.connection_tested:
                errors.append(f"{model_id}: not connection-tested")
                continue
            if not profile.enabled:
                errors.append(f"{model_id}: disabled")
                continue
            if not self.health.is_available(model_id, tested=profile.connection_tested):
                errors.append(f"{model_id}: circuit open")
                continue

            # Enforce context window + budget limits BEFORE invoking fallback or primary.
            try:
                reservation = self.budget.reserve(
                    profile, request.task_id, est_input_tokens, request.max_output_tokens
                )
            except ContextWindowExceededError as exc:
                saw_context_block = True
                errors.append(f"{model_id}: {exc}")
                continue
            except AIBudgetExceededError as exc:
                saw_budget_block = True
                errors.append(f"{model_id}: {exc}")
                continue

            try:
                self.rate_limiter.check_and_record(model_id, profile.rate_limit_rpm)
            except RateLimitExceededError as exc:
                self.budget.settle(
                    reservation,
                    TokenUsageRecord(
                        task_id=request.task_id,
                        role=request.role,
                        model_id=model_id,
                        input_tokens=0,
                        output_tokens=0,
                        cost_usd=0.0,
                        latency_ms=0.0,
                        success=False,
                        timestamp=_utc_now_iso(),
                    ),
                )
                errors.append(f"{model_id}: {exc}")
                continue

            attempted.append(model_id)
            try:
                content, in_tok, out_tok, latency_ms = await self.manager.invoke_model(
                    model_id,
                    prompt=prompt,
                    system_prompt=system_prompt,
                    max_output_tokens=request.max_output_tokens,
                    temperature=request.temperature,
                    extra_parameters=request.extra_parameters,
                )
                cost = profile.estimate_cost_usd(in_tok, out_tok)
                self.budget.settle(
                    reservation,
                    TokenUsageRecord(
                        task_id=request.task_id,
                        role=request.role,
                        model_id=model_id,
                        input_tokens=in_tok,
                        output_tokens=out_tok,
                        cost_usd=cost,
                        latency_ms=latency_ms,
                        success=True,
                        timestamp=_utc_now_iso(),
                    ),
                )
                self.health.record_success(model_id)
                return AIResponse(
                    model_id=model_id,
                    provider_name=profile.provider_name,
                    protocol=profile.protocol,
                    role=request.role,
                    task_id=request.task_id,
                    content=content,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    cost_usd=cost,
                    latency_ms=latency_ms,
                    attempted_models=tuple(attempted),
                    failover_occurred=len(attempted) > 1,
                    authoritative_security_decision=False,
                )
            except ProviderNotTestedError:
                self.budget.settle(
                    reservation,
                    TokenUsageRecord(
                        task_id=request.task_id,
                        role=request.role,
                        model_id=model_id,
                        input_tokens=0,
                        output_tokens=0,
                        cost_usd=0.0,
                        latency_ms=0.0,
                        success=False,
                        timestamp=_utc_now_iso(),
                    ),
                )
                errors.append(f"{model_id}: not connection-tested")
            except Exception as exc:
                self.budget.settle(
                    reservation,
                    TokenUsageRecord(
                        task_id=request.task_id,
                        role=request.role,
                        model_id=model_id,
                        input_tokens=0,
                        output_tokens=0,
                        cost_usd=0.0,
                        latency_ms=0.0,
                        success=False,
                        timestamp=_utc_now_iso(),
                    ),
                )
                self.health.record_failure(model_id)
                errors.append(f"{model_id}: {str(exc)[:180]}")

        detail = "; ".join(errors) or "no eligible models"
        if saw_budget_block and not attempted:
            raise AIBudgetExceededError(f"AI budget prevented routing {request.role.value}: {detail}")
        if saw_context_block and not attempted and not saw_budget_block:
            raise ContextWindowExceededError(f"context window prevented routing {request.role.value}: {detail}")
        raise NoAvailableModelError(f"failed to route {request.role.value}: {detail}")


class RoutedAIAnalysisLayer:
    """Drop-in replacement for core_engine.AIAnalysisLayer without editing core_engine.py.

    Preserves Core invariants: only PRESENT findings are analyzed, untrusted
    evidence is wrapped in UntrustedDataEnvelope, and AI output can never alter
    severity, confidence, status, or observation_status.
    """

    def __init__(self, router: ModelRouter) -> None:
        self.router = router

    async def generate_remediation(self, finding: Finding) -> Finding:
        if finding.observation_status != ObservationStatus.PRESENT:
            return finding
        orig_severity = finding.severity
        orig_confidence = finding.confidence
        orig_status = finding.status
        orig_obs = finding.observation_status
        req = AIRequest(
            role=AIRole.REPORT_GENERATION,
            task_id=f"remediation:{finding.fingerprint or finding.id}",
            system_prompt=(
                "You are a web application security remediation assistant. "
                "Provide a concise technical explanation and practical remediation. "
                "Never alter severity, confidence, or verification status."
            ),
            prompt=(
                f"Vulnerability: {finding.type}\n"
                f"Method: {finding.method}\n"
                f"Parameter: {finding.parameter}"
            ),
            untrusted_context={
                "target": finding.target,
                "evidence": finding.evidence[:8],
            },
            max_output_tokens=250,
            temperature=0.2,
        )
        try:
            response = await self.router.route(req)
            if response.content.strip():
                finding.ai_interpretation = response.content.strip()
                finding.requires_human_review = True
        except Exception:
            # Advisory layer failures must never corrupt or drop confirmed findings.
            pass
        finally:
            finding.severity = orig_severity
            finding.confidence = orig_confidence
            finding.status = orig_status
            finding.observation_status = orig_obs
        return finding

    async def close(self) -> None:
        await self.router.manager.close()
