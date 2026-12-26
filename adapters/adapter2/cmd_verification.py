"""Safe, loopback-gated Command Injection verification (Phase 16).

Security invariants:
* Canonical identifier: ``COMMAND_INJECTION`` (CWE-78, Severity.CRITICAL).
* Hard-gated to ``allow_lab_cmdi=True`` AND loopback host (``127.0.0.1``, ``::1``,
  ``localhost``) AND ``ScopeEngine.is_authorized(url, method)`` (plus
  ``LAB_FIXTURE`` assessment-type check when ``ScopeAuthorizationPolicy`` is used).
* Zero arbitrary command execution: uses ONLY a fixed split-nonce ``printf``
  canary template ``printf "%s%s" "<PART_A>" "<PART_B>"`` whose concatenated
  output ``<PART_A><PART_B>`` never exists contiguously in the request.
* Mere input reflection or HTTP error status NEVER confirms Command Injection.
* Bounded to 2 interleaved rounds (Baseline, Canary, SafeInert = 6 requests max),
  ``timeout_seconds=5.0``, and ``follow_redirects=False``.
"""
from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
import secrets
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, quote_plus, urlencode, urlparse

from core_engine import DeduplicationEngine

from .authorization_policy import ScopeAuthorizationPolicy
from .budget import BudgetManager
from .framework import (
    AttemptStatus,
    BaseVulnerabilityAdapter,
    DetectionCandidate,
    TestRequest,
    TestResponse,
    response_is_analyzable,
)
from .redaction import redact_url
from .sqli_verification import candidate_fingerprint
from .taxonomy import is_cmdi_finding_type
from .verification import VerificationOutcome, VerificationReport

_SUPPORTED_LOCATIONS = frozenset({"QUERY", "FORM", "JSON"})
_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_SAFE_INERT_VALUE = "ailook_safe_inert_42"
_DELIMITERS: Tuple[Tuple[str, str], ...] = (
    ("semicolon", '; printf "%s%s" "{a}" "{b}"'),
    ("pipe", '| printf "%s%s" "{a}" "{b}"'),
    ("single_quote_semicolon", '\'; printf "%s%s" "{a}" "{b}" #'),
)
_STRATEGY = "split_nonce_printf_canary_v1"
_REPETITIONS = 2
_TIMEOUT_SECONDS = 5.0


class CommandInjectionVerificationOutcome(str, Enum):
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"
    NOT_TESTED = "NOT_TESTED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class CommandInjectionSample:
    round_num: int
    kind: str  # baseline | canary | safe_inert
    status_code: Optional[int]
    executed_canary_matched: bool
    reflection_only: bool
    completed_exchange: bool
    error_category: Optional[str] = None


@dataclass(frozen=True)
class CommandInjectionVerificationReport:
    candidate_fingerprint: Optional[str]
    finding_fingerprint: str
    finding_type: str
    target: str
    parameter: str
    method: str
    parameter_location: str
    delimiter_kind: str
    strategy: str
    outcome: CommandInjectionVerificationOutcome
    rounds_completed: int
    request_count: int
    proof_sha256: Optional[str]
    samples: Tuple[CommandInjectionSample, ...]
    reason: str

    def to_verification_report(self) -> VerificationReport:
        mapped_outcome = {
            CommandInjectionVerificationOutcome.CONFIRMED: VerificationOutcome.VERIFIED,
            CommandInjectionVerificationOutcome.REJECTED: VerificationOutcome.REJECTED,
            CommandInjectionVerificationOutcome.INCONCLUSIVE: VerificationOutcome.INCONCLUSIVE,
            CommandInjectionVerificationOutcome.BLOCKED: VerificationOutcome.BLOCKED,
            CommandInjectionVerificationOutcome.NOT_TESTED: VerificationOutcome.INCONCLUSIVE,
            CommandInjectionVerificationOutcome.ERROR: VerificationOutcome.ERROR,
        }[self.outcome]
        is_proof = self.outcome == CommandInjectionVerificationOutcome.CONFIRMED and bool(self.proof_sha256)
        return VerificationReport(
            candidate_fingerprint=self.candidate_fingerprint or self.finding_fingerprint,
            finding_fingerprint=self.finding_fingerprint,
            finding_type="COMMAND_INJECTION",
            target=self.target,
            parameter=self.parameter,
            method=self.method,
            strategy=self.strategy,
            outcome=mapped_outcome,
            is_deterministic_proof=is_proof,
            proof_sha256=self.proof_sha256,
            request_count=self.request_count,
            rounds_completed=self.rounds_completed,
            reason=self.reason,
            cwe_id="CWE-78",
            severity="CRITICAL",
            remediation=(
                "Avoid invoking OS shells with user-controlled input. Use safe parameterized "
                "APIs/allowlists and pass arguments as explicit arrays without shell interpretation."
            ),
            evidence_summaries=(
                f"location={self.parameter_location}",
                f"delimiter={self.delimiter_kind}",
                f"rounds={self.rounds_completed}",
                f"proof_sha256={self.proof_sha256 or ''}",
            ),
        )


def is_loopback_cmdi_target(url: str) -> bool:
    host = (urlparse(url).hostname or "").strip().strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_supported_cmdi_parameter_name(parameter: object) -> bool:
    return isinstance(parameter, str) and _PARAM_RE.fullmatch(parameter) is not None


def make_split_nonce() -> Tuple[str, str]:
    """Generate two distinct nonce halves whose concatenation never appears in input."""
    part_a = f"AILK{secrets.token_hex(4).upper()}"
    part_b = secrets.token_hex(6).upper()
    return part_a, part_b


def build_canary_probe(original_value: str, delimiter_template: str, part_a: str, part_b: str) -> str:
    return f"{original_value}{delimiter_template.format(a=part_a, b=part_b)}"


def delimiter_template_for(delimiter_kind: str) -> str:
    for name, tpl in _DELIMITERS:
        if name == delimiter_kind:
            return tpl
    return _DELIMITERS[0][1]


def list_delimiter_templates() -> Tuple[Tuple[str, str], ...]:
    return _DELIMITERS


def canary_executed_not_reflected(body: str, probe: str, part_a: str, part_b: str) -> Tuple[bool, bool]:
    """Return (executed_match, reflection_only) after stripping reflected probe forms."""
    expected = f"{part_a}{part_b}"
    cleaned = body or ""
    for variant in (
        probe,
        html.escape(probe, quote=True),
        html.escape(probe, quote=False),
        quote(probe, safe=""),
        quote_plus(probe),
    ):
        if variant:
            cleaned = cleaned.replace(variant, "")
    raw_has_probe = probe in (body or "") or html.escape(probe, quote=True) in (body or "")
    executed = expected in cleaned
    reflection_only = (not executed) and (raw_has_probe or part_a in (body or "") or part_b in (body or ""))
    return executed, reflection_only


def build_cmdi_request(
    url: str,
    method: str,
    parameter: str,
    value: str,
    parameter_location: str,
    *,
    headers: Optional[Dict[str, str]] = None,
) -> TestRequest:
    loc = parameter_location.upper()
    hdrs = dict(headers or {})
    if loc == "QUERY":
        return TestRequest(
            url=url,
            method="GET",
            headers=hdrs,
            params={parameter: value},
            timeout_seconds=_TIMEOUT_SECONDS,
            follow_redirects=False,
        )
    if loc == "FORM":
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return TestRequest(
            url=url,
            method="POST" if method.upper() == "GET" else method.upper(),
            headers=hdrs,
            body=urlencode({parameter: value}),
            timeout_seconds=_TIMEOUT_SECONDS,
            follow_redirects=False,
        )
    if loc == "JSON":
        hdrs.setdefault("Content-Type", "application/json")
        return TestRequest(
            url=url,
            method="POST" if method.upper() == "GET" else method.upper(),
            headers=hdrs,
            body=json.dumps({parameter: value}),
            timeout_seconds=_TIMEOUT_SECONDS,
            follow_redirects=False,
        )
    raise ValueError(f"unsupported parameter_location: {parameter_location!r}")


class CommandInjectionVerifier(BaseVulnerabilityAdapter):
    """Independent 2-round split-nonce printf verifier for authorized lab targets."""

    def __init__(
        self,
        request_engine: Any,
        scope_engine: Any,
        *,
        budget_manager: BudgetManager,
        scan_id: str,
        allow_lab_cmdi: bool = False,
        max_concurrent_requests: int = 3,
    ) -> None:
        if budget_manager is None:
            raise ValueError("CommandInjectionVerifier requires the shared BudgetManager")
        if not isinstance(scan_id, str) or not scan_id.strip():
            raise ValueError("CommandInjectionVerifier requires a non-empty scan_id")
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )
        self.allow_lab_cmdi = bool(allow_lab_cmdi)
        self._dedup = DeduplicationEngine()

    def _gate_ok(self, url: str, method: str) -> Tuple[bool, str, CommandInjectionVerificationOutcome]:
        if not self.allow_lab_cmdi:
            return False, "allow_lab_cmdi=False; active Command Injection checks disabled", CommandInjectionVerificationOutcome.NOT_TESTED
        if not is_loopback_cmdi_target(url):
            return False, "Command Injection verification is hard-gated to loopback targets only", CommandInjectionVerificationOutcome.BLOCKED
        if isinstance(self.scope_engine, ScopeAuthorizationPolicy):
            if not self.scope_engine.is_assessment_type_allowed("LAB_FIXTURE"):
                return False, "scope policy does not authorize LAB_FIXTURE assessment type", CommandInjectionVerificationOutcome.BLOCKED
        if not self._is_authorized(url, method):
            return False, "target rejected by ScopeEngine before network access", CommandInjectionVerificationOutcome.BLOCKED
        return True, "ok", CommandInjectionVerificationOutcome.INCONCLUSIVE

    async def verify(
        self,
        candidate: DetectionCandidate,
        original_value: str = "test",
        *,
        parameter_location: str = "QUERY",
        delimiter_kind: str = "semicolon",
        headers: Optional[Dict[str, str]] = None,
    ) -> CommandInjectionVerificationReport:
        if not is_cmdi_finding_type(candidate.finding_type):
            raise ValueError(f"unsupported finding_type for CommandInjectionVerifier: {candidate.finding_type!r}")
        loc = parameter_location.upper()
        method = "GET" if loc == "QUERY" else (candidate.method.upper() if candidate.method.upper() != "GET" else "POST")
        cand_fp = candidate_fingerprint(candidate)
        finding_fp = self._dedup.fingerprint_for(method, redact_url(candidate.target), "COMMAND_INJECTION", candidate.parameter)

        if loc not in _SUPPORTED_LOCATIONS:
            return CommandInjectionVerificationReport(
                cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                CommandInjectionVerificationOutcome.NOT_TESTED, 0, 0, None, (),
                f"unsupported parameter_location: {loc}",
            )
        if not is_supported_cmdi_parameter_name(candidate.parameter):
            return CommandInjectionVerificationReport(
                cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                CommandInjectionVerificationOutcome.NOT_TESTED, 0, 0, None, (),
                "parameter name outside supported grammar",
            )
        ok, gate_reason, gate_outcome = self._gate_ok(candidate.target, method)
        if not ok:
            return CommandInjectionVerificationReport(
                cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                gate_outcome, 0, 0, None, (), gate_reason,
            )

        tpl = delimiter_template_for(delimiter_kind)
        samples: List[CommandInjectionSample] = []
        req_count = 0
        matched_rounds = 0
        saw_reflection_only = False
        round_digests: List[str] = []

        for rnd in range(1, _REPETITIONS + 1):
            part_a, part_b = make_split_nonce()
            expected = f"{part_a}{part_b}"
            probe = build_canary_probe(original_value, tpl, part_a, part_b)

            # 1. Baseline
            base_req = build_cmdi_request(candidate.target, method, candidate.parameter, original_value, loc, headers=headers)
            base_out = await self.execute_request(base_req)
            if base_out.response is not None:
                req_count += 1
            if base_out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.BLOCKED, rnd - 1, req_count, None,
                    tuple(samples), base_out.reason,
                )
            if base_out.status == AttemptStatus.BUDGET_EXHAUSTED:
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.NOT_TESTED, rnd - 1, req_count, None,
                    tuple(samples), base_out.reason,
                )
            if not base_out.ok or base_out.response is None or not response_is_analyzable(base_out.response):
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.INCONCLUSIVE, rnd - 1, req_count, None,
                    tuple(samples), f"baseline exchange failed (round {rnd}): {base_out.reason}",
                )
            if expected in (base_out.response.body or ""):
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.INCONCLUSIVE, rnd - 1, req_count, None,
                    tuple(samples), "baseline unexpectedly contained fresh canary nonce",
                )
            samples.append(CommandInjectionSample(rnd, "baseline", base_out.response.status_code, False, False, True))

            # 2. Canary probe
            can_req = build_cmdi_request(candidate.target, method, candidate.parameter, probe, loc, headers=headers)
            can_out = await self.execute_request(can_req)
            if can_out.response is not None:
                req_count += 1
            if can_out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.BLOCKED, rnd - 1, req_count, None,
                    tuple(samples), can_out.reason,
                )
            if can_out.status == AttemptStatus.BUDGET_EXHAUSTED:
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.NOT_TESTED, rnd - 1, req_count, None,
                    tuple(samples), can_out.reason,
                )
            if can_out.status == AttemptStatus.TIMEOUT:
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.INCONCLUSIVE, rnd - 1, req_count, None,
                    tuple(samples), f"canary exchange timed out (round {rnd})",
                )
            if not can_out.ok or can_out.response is None or not response_is_analyzable(can_out.response):
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.INCONCLUSIVE, rnd - 1, req_count, None,
                    tuple(samples), f"canary exchange incomplete (round {rnd}): {can_out.reason}",
                )
            # Redirects are stopped and never treated as command execution proof.
            if can_out.response.status_code in (301, 302, 303, 307, 308):
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.INCONCLUSIVE, rnd - 1, req_count, None,
                    tuple(samples), f"canary probe received redirect HTTP {can_out.response.status_code}",
                )

            executed, refl_only = canary_executed_not_reflected(can_out.response.body or "", probe, part_a, part_b)
            saw_reflection_only = saw_reflection_only or refl_only
            samples.append(CommandInjectionSample(rnd, "canary", can_out.response.status_code, executed, refl_only, True))

            # 3. Safe inert control
            inert_req = build_cmdi_request(candidate.target, method, candidate.parameter, _SAFE_INERT_VALUE, loc, headers=headers)
            inert_out = await self.execute_request(inert_req)
            if inert_out.response is not None:
                req_count += 1
            if not inert_out.ok or inert_out.response is None or not response_is_analyzable(inert_out.response):
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.INCONCLUSIVE, rnd - 1, req_count, None,
                    tuple(samples), f"safe inert control failed (round {rnd}): {inert_out.reason}",
                )
            if expected in (inert_out.response.body or ""):
                return CommandInjectionVerificationReport(
                    cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                    candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                    CommandInjectionVerificationOutcome.INCONCLUSIVE, rnd - 1, req_count, None,
                    tuple(samples), "safe inert control unexpectedly contained canary nonce",
                )
            samples.append(CommandInjectionSample(rnd, "safe_inert", inert_out.response.status_code, False, False, True))

            if executed:
                matched_rounds += 1
                round_digests.append(hashlib.sha256(expected.encode("utf-8")).hexdigest())

        if matched_rounds == _REPETITIONS:
            proof_sha = hashlib.sha256("|".join(round_digests).encode("utf-8")).hexdigest()
            return CommandInjectionVerificationReport(
                cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
                candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
                CommandInjectionVerificationOutcome.CONFIRMED, matched_rounds, req_count, proof_sha,
                tuple(samples),
                f"CONFIRMED COMMAND_INJECTION ({loc}, {delimiter_kind}): split-nonce printf canary "
                f"executed across {matched_rounds}/{_REPETITIONS} interleaved rounds without reflection.",
            )

        reason = (
            "input was reflected without command execution"
            if saw_reflection_only
            else "no command execution canary observed across verification rounds"
        )
        return CommandInjectionVerificationReport(
            cand_fp, finding_fp, "COMMAND_INJECTION", redact_url(candidate.target),
            candidate.parameter, method, loc, delimiter_kind, _STRATEGY,
            CommandInjectionVerificationOutcome.REJECTED, _REPETITIONS, req_count, None,
            tuple(samples), reason,
        )
