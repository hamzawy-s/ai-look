"""Safe, loopback-gated Command Injection detector (Phase 16).

Backward-compatible: calling ``scan(request_context)`` without lab authorization
returns ``TestOutcome.SKIPPED`` with zero requests sent.
Active screening via ``scan_parameter_safe()`` uses ONLY a fixed split-nonce
``printf`` canary and produces ``DetectionCandidate`` objects — never confirmed
Findings.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .authorization_policy import ScopeAuthorizationPolicy
from .budget import BudgetManager
from .cmd_verification import (
    build_canary_probe,
    build_cmdi_request,
    canary_executed_not_reflected,
    is_loopback_cmdi_target,
    is_supported_cmdi_parameter_name,
    list_delimiter_templates,
    make_split_nonce,
)
from .framework import (
    AdapterScanResult,
    AttemptStatus,
    BaseVulnerabilityAdapter,
    DetectionCandidate,
    Evidence,
    response_is_analyzable,
)
from .models import TestOutcome
from .redaction import redact_url


class CommandInjectionDetector(BaseVulnerabilityAdapter):
    """Non-destructive split-nonce printf canary Command Injection screener."""

    def __init__(
        self,
        request_engine: Any = None,
        scope_engine: Any = None,
        *,
        budget_manager: Optional[BudgetManager] = None,
        scan_id: Optional[str] = None,
        allow_lab_cmdi: bool = False,
        max_concurrent_requests: int = 3,
    ) -> None:
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )
        self.allow_lab_cmdi = bool(allow_lab_cmdi)

    async def scan(self, request_context: Any = None) -> AdapterScanResult:
        """Legacy zero-arg/context entry point: fails closed unless explicitly configured."""
        return AdapterScanResult(
            findings=[],
            candidates=[],
            coverage_outcome=TestOutcome.SKIPPED,
            reason="CMDi requires explicit scan_parameter_safe() with allow_lab_cmdi=True on loopback lab targets",
            evidence_count=0,
        )

    async def scan_parameter_safe(
        self,
        url: str,
        parameter: str,
        original_value: str = "test",
        *,
        parameter_location: str = "QUERY",
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[AdapterScanResult, Optional[str]]:
        """Screen one input safely and return (AdapterScanResult, matched_delimiter_kind)."""
        loc = (parameter_location or "QUERY").upper()
        eff_method = "GET" if loc == "QUERY" else ("POST" if method.upper() == "GET" else method.upper())
        if not self.allow_lab_cmdi:
            return AdapterScanResult(
                [], [], TestOutcome.SKIPPED,
                "allow_lab_cmdi=False; no Command Injection probe sent", 0,
            ), None
        if not is_supported_cmdi_parameter_name(parameter):
            return AdapterScanResult(
                [], [], TestOutcome.SKIPPED,
                "parameter name outside supported grammar; no request sent", 0,
            ), None
        if not is_loopback_cmdi_target(url):
            return AdapterScanResult(
                [], [], TestOutcome.BLOCKED,
                "Command Injection screening is hard-gated to loopback targets only", 0,
            ), None
        if isinstance(self.scope_engine, ScopeAuthorizationPolicy):
            if not self.scope_engine.is_assessment_type_allowed("LAB_FIXTURE"):
                return AdapterScanResult(
                    [], [], TestOutcome.BLOCKED,
                    "scope policy does not authorize LAB_FIXTURE assessment type", 0,
                ), None
        if not self._is_authorized(url, eff_method):
            return AdapterScanResult(
                [], [], TestOutcome.SKIPPED,
                "target rejected by ScopeEngine before network access", 0,
            ), None

        saw_block = False
        saw_inconclusive = False
        saw_reflection = False
        reasons: List[str] = []

        for delim_kind, tpl in list_delimiter_templates():
            part_a, part_b = make_split_nonce()
            probe = build_canary_probe(original_value, tpl, part_a, part_b)
            req = build_cmdi_request(url, eff_method, parameter, probe, loc, headers=headers)
            out = await self.execute_request(req)
            if out.status == AttemptStatus.SCOPE_REJECTED:
                return AdapterScanResult([], [], TestOutcome.SKIPPED, out.reason, 0), None
            if out.status == AttemptStatus.BUDGET_EXHAUSTED:
                return AdapterScanResult([], [], TestOutcome.SKIPPED, out.reason, 0), None
            if out.status == AttemptStatus.WAF_BLOCKED:
                saw_block = True
                reasons.append(out.reason)
                continue
            if not out.ok or out.response is None or not response_is_analyzable(out.response):
                saw_inconclusive = True
                reasons.append(out.reason)
                continue
            if out.response.status_code in (301, 302, 303, 307, 308):
                saw_inconclusive = True
                reasons.append(f"probe redirected (HTTP {out.response.status_code})")
                continue

            executed, refl_only = canary_executed_not_reflected(out.response.body or "", probe, part_a, part_b)
            if executed:
                ev = Evidence.from_attempt(req, out.response, f"cmdi_split_nonce_{delim_kind}")
                candidate = DetectionCandidate(
                    finding_type="COMMAND_INJECTION",
                    target=redact_url(url),
                    parameter=parameter,
                    method=eff_method,
                    technique=f"split-nonce-printf-{delim_kind}-v1",
                    confidence=0.85,
                    evidence=(ev,),
                    reason=f"split-nonce printf canary executed via {delim_kind} delimiter (not reflected)",
                    verification_required="2-round interleaved split-nonce printf canary verification",
                )
                return AdapterScanResult(
                    findings=[],
                    candidates=[candidate],
                    coverage_outcome=TestOutcome.INCONCLUSIVE,
                    reason=f"unverified COMMAND_INJECTION candidate ({delim_kind})",
                    evidence_count=1,
                ), delim_kind
            if refl_only:
                saw_reflection = True

        if saw_block:
            return AdapterScanResult([], [], TestOutcome.BLOCKED, "; ".join(dict.fromkeys(reasons)), 0), None
        if saw_inconclusive:
            return AdapterScanResult([], [], TestOutcome.INCONCLUSIVE, "; ".join(dict.fromkeys(reasons)), 0), None
        msg = (
            "input reflected without command execution"
            if saw_reflection
            else "no command execution canary observed during screening"
        )
        return AdapterScanResult([], [], TestOutcome.ABSENT, msg, 0), None
