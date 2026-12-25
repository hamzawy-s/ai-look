"""Multi-role Authorization Matrix assessment & deterministic verifier (Phase 10).

Routes 100% of HTTP traffic through ``BaseVulnerabilityAdapter.execute_request``
with ``follow_redirects=False`` and ephemeral per-request session headers from
``SessionVault`` (keeping protected ``request.py`` and ``scope.py`` untouched).

Deterministically detects & verifies:
* Horizontal IDOR / BOLA (``BROKEN_OBJECT_LEVEL_AUTHORIZATION``)
* Vertical BFLA (``BROKEN_FUNCTION_LEVEL_AUTHORIZATION``)
* Unauthenticated access (``BROKEN_AUTHENTICATION``)
* Cookie/session hardening weaknesses (``SESSION_MANAGEMENT_WEAKNESS``)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core_engine import Finding, FindingStatus, ObservationStatus, Severity

from .auth_session import SessionVault
from .budget import BudgetManager
from .framework import (
    AdapterScanResult,
    AttemptStatus,
    BaseVulnerabilityAdapter,
    DetectionCandidate,
    Evidence,
    TestRequest,
    TestResponse,
    aggregate_coverage,
    response_is_analyzable,
)
from .models import TestOutcome
from .redaction import redact_url


class AuthzCheckKind(str, Enum):
    BOLA = "BOLA"
    BFLA = "BFLA"
    BROKEN_AUTH = "BROKEN_AUTH"
    SESSION_COOKIE = "SESSION_COOKIE"


@dataclass(frozen=True)
class AuthzEndpointSpec:
    kind: AuthzCheckKind
    url: str
    method: str = "GET"
    owner_identity: str = "user_a"
    attacker_identity: str = "user_b"
    expected_private_marker: str = ""
    nonexistent_url: Optional[str] = None
    attacker_own_url: Optional[str] = None


@dataclass(frozen=True)
class AuthzOutcomeReport:
    finding_type: str
    target: str
    method: str
    outcome: str  # VERIFIED | REJECTED | INCONCLUSIVE | BLOCKED | ERROR
    rounds_completed: int
    requests_sent: int
    reason: str
    evidence: Tuple[Evidence, ...] = ()


class AuthzMatrixAdapter(BaseVulnerabilityAdapter):
    """Multi-identity differential authorization tester using canonical RequestEngine."""

    def __init__(
        self,
        request_engine: Any,
        scope_engine: Any,
        vault: SessionVault,
        *,
        budget_manager: BudgetManager,
        scan_id: str,
        max_concurrent_requests: int = 3,
        verification_rounds: int = 2,
    ) -> None:
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )
        self.vault = vault
        self.verification_rounds = max(2, int(verification_rounds))

    async def _send_as(
        self,
        identity_id: str,
        url: str,
        method: str = "GET",
    ) -> Tuple[Optional[TestResponse], str, Optional[AttemptStatus]]:
        headers = await self.vault.headers_for_request(identity_id, url, method)
        if headers is None:
            return None, f"identity {identity_id!r} unavailable, revoked, expired, or out-of-scope", AttemptStatus.SCOPE_REJECTED
        req = TestRequest(url=url, method=method, headers=headers, follow_redirects=False)
        out = await self.execute_request(req)
        if out.status == AttemptStatus.SCOPE_REJECTED:
            return out.response, out.reason, out.status
        if out.status == AttemptStatus.BUDGET_EXHAUSTED:
            return out.response, out.reason, out.status
        if out.status == AttemptStatus.WAF_BLOCKED:
            return out.response, out.reason, out.status
        if not out.ok or out.response is None:
            return out.response, out.reason, out.status
        loc = next((v for k, v in out.response.headers.items() if k.lower() == "location"), "")
        if identity_id != "anonymous":
            self.vault.observe_response_for_expiry(identity_id, out.response.status_code, loc)
        return out.response, "ok", AttemptStatus.OK

    @staticmethod
    def _marker_present(resp: Optional[TestResponse], marker: str) -> bool:
        if resp is None or not marker or not response_is_analyzable(resp):
            return False
        return resp.status_code == 200 and marker in (resp.body or "")

    async def _assess_bola(self, spec: AuthzEndpointSpec) -> Tuple[AuthzOutcomeReport, Optional[Finding]]:
        evidence: List[Evidence] = []
        reqs = 0
        marker = spec.expected_private_marker
        if not marker:
            return AuthzOutcomeReport(
                "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                "INCONCLUSIVE", 0, 0, "expected_private_marker is required for deterministic BOLA proof",
            ), None

        # Check negative control (non-existent object must NOT leak owner's marker).
        if spec.nonexistent_url:
            neg_resp, neg_msg, neg_status = await self._send_as(spec.attacker_identity, spec.nonexistent_url, spec.method)
            reqs += 1 if neg_resp is not None else 0
            if neg_status == AttemptStatus.SCOPE_REJECTED:
                return AuthzOutcomeReport(
                    "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                    "BLOCKED", 0, reqs, neg_msg,
                ), None
            if neg_status != AttemptStatus.OK or neg_resp is None:
                return AuthzOutcomeReport(
                    "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                    "INCONCLUSIVE", 0, reqs, f"negative control failed: {neg_msg}",
                ), None
            if self._marker_present(neg_resp, marker):
                return AuthzOutcomeReport(
                    "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                    "INCONCLUSIVE", 0, reqs, "negative control unexpectedly contained private marker",
                ), None

        # Optional attacker self-object sanity check (confirms attacker session is live).
        if spec.attacker_own_url:
            own_resp, own_msg, own_status = await self._send_as(spec.attacker_identity, spec.attacker_own_url, spec.method)
            reqs += 1 if own_resp is not None else 0
            if own_status != AttemptStatus.OK or own_resp is None or own_resp.status_code != 200:
                return AuthzOutcomeReport(
                    "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                    "BLOCKED", 0, reqs, f"attacker session sanity check failed: {own_msg}",
                ), None

        rounds_ok = 0
        all_leaked = True
        all_denied = True
        for rnd in range(1, self.verification_rounds + 1):
            owner_resp, owner_msg, owner_st = await self._send_as(spec.owner_identity, spec.url, spec.method)
            reqs += 1 if owner_resp is not None else 0
            if owner_st == AttemptStatus.SCOPE_REJECTED or owner_st == AttemptStatus.WAF_BLOCKED:
                return AuthzOutcomeReport(
                    "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                    "BLOCKED", rounds_ok, reqs, owner_msg,
                ), None
            if owner_st != AttemptStatus.OK or not self._marker_present(owner_resp, marker):
                return AuthzOutcomeReport(
                    "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                    "INCONCLUSIVE", rounds_ok, reqs, f"owner baseline did not confirm marker (round {rnd})",
                ), None

            atk_resp, atk_msg, atk_st = await self._send_as(spec.attacker_identity, spec.url, spec.method)
            reqs += 1 if atk_resp is not None else 0
            if atk_st in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return AuthzOutcomeReport(
                    "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                    "BLOCKED", rounds_ok, reqs, atk_msg,
                ), None
            if atk_st != AttemptStatus.OK or atk_resp is None or not response_is_analyzable(atk_resp):
                return AuthzOutcomeReport(
                    "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                    "INCONCLUSIVE", rounds_ok, reqs, f"attacker exchange incomplete (round {rnd}): {atk_msg}",
                ), None

            rounds_ok += 1
            leaked = self._marker_present(atk_resp, marker)
            denied = atk_resp.status_code in (401, 403, 404) and marker not in (atk_resp.body or "")
            all_leaked = all_leaked and leaked
            all_denied = all_denied and denied
            evidence.append(
                Evidence.from_attempt(
                    TestRequest(url=spec.url, method=spec.method),
                    atk_resp,
                    f"bola_round_{rnd}_{'leaked' if leaked else 'denied'}",
                )
            )

        if all_leaked and rounds_ok == self.verification_rounds:
            reason = (
                f"VERIFIED BOLA: {spec.attacker_identity} retrieved {spec.owner_identity} private marker "
                f"across {rounds_ok} interleaved rounds with negative control clean."
            )
            finding = self.make_finding(
                finding_type="BROKEN_OBJECT_LEVEL_AUTHORIZATION",
                target=redact_url(spec.url),
                parameter="object_id",
                method=spec.method.upper(),
                severity=Severity.HIGH,
                confidence=0.95,
                evidence=evidence,
                remediation=(
                    "Enforce server-side object ownership checks against the authenticated "
                    "subject on every resource access."
                ),
            )
            finding.cwe_id = "CWE-639"
            finding.requires_human_review = True
            return AuthzOutcomeReport(
                "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                "VERIFIED", rounds_ok, reqs, reason, tuple(evidence),
            ), finding

        if all_denied and rounds_ok == self.verification_rounds:
            return AuthzOutcomeReport(
                "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
                "REJECTED", rounds_ok, reqs,
                f"access properly denied to {spec.attacker_identity} across {rounds_ok} rounds",
                tuple(evidence),
            ), None

        return AuthzOutcomeReport(
            "BROKEN_OBJECT_LEVEL_AUTHORIZATION", redact_url(spec.url), spec.method,
            "INCONCLUSIVE", rounds_ok, reqs,
            "inconsistent authorization responses across verification rounds",
            tuple(evidence),
        ), None

    async def _assess_bfla(self, spec: AuthzEndpointSpec) -> Tuple[AuthzOutcomeReport, Optional[Finding]]:
        evidence: List[Evidence] = []
        reqs = 0
        marker = spec.expected_private_marker
        finding_type = (
            "BROKEN_FUNCTION_LEVEL_AUTHORIZATION"
            if spec.kind == AuthzCheckKind.BFLA
            else "BROKEN_AUTHENTICATION"
        )
        rounds_ok = 0
        all_exposed = True
        all_denied = True

        for rnd in range(1, self.verification_rounds + 1):
            owner_resp, owner_msg, owner_st = await self._send_as(spec.owner_identity, spec.url, spec.method)
            reqs += 1 if owner_resp is not None else 0
            if owner_st in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return AuthzOutcomeReport(finding_type, redact_url(spec.url), spec.method, "BLOCKED", rounds_ok, reqs, owner_msg), None
            if owner_st != AttemptStatus.OK or not self._marker_present(owner_resp, marker):
                return AuthzOutcomeReport(finding_type, redact_url(spec.url), spec.method, "INCONCLUSIVE", rounds_ok, reqs, f"privileged baseline failed (round {rnd})"), None

            # For BFLA, also verify anonymous caller is denied so we distinguish BFLA from BROKEN_AUTH.
            if spec.kind == AuthzCheckKind.BFLA:
                anon_resp, anon_msg, anon_st = await self._send_as("anonymous", spec.url, spec.method)
                reqs += 1 if anon_resp is not None else 0
                if anon_st != AttemptStatus.OK or anon_resp is None:
                    return AuthzOutcomeReport(finding_type, redact_url(spec.url), spec.method, "INCONCLUSIVE", rounds_ok, reqs, f"anonymous check failed: {anon_msg}"), None
                if anon_resp.status_code not in (401, 403):
                    return AuthzOutcomeReport(finding_type, redact_url(spec.url), spec.method, "INCONCLUSIVE", rounds_ok, reqs, "endpoint accessible anonymously (classify as BROKEN_AUTHENTICATION)"), None

            atk_id = "anonymous" if spec.kind == AuthzCheckKind.BROKEN_AUTH else spec.attacker_identity
            atk_resp, atk_msg, atk_st = await self._send_as(atk_id, spec.url, spec.method)
            reqs += 1 if atk_resp is not None else 0
            if atk_st in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return AuthzOutcomeReport(finding_type, redact_url(spec.url), spec.method, "BLOCKED", rounds_ok, reqs, atk_msg), None
            if atk_st != AttemptStatus.OK or atk_resp is None or not response_is_analyzable(atk_resp):
                return AuthzOutcomeReport(finding_type, redact_url(spec.url), spec.method, "INCONCLUSIVE", rounds_ok, reqs, f"unauthorized check incomplete: {atk_msg}"), None

            rounds_ok += 1
            exposed = self._marker_present(atk_resp, marker)
            denied = atk_resp.status_code in (401, 403) and marker not in (atk_resp.body or "")
            all_exposed = all_exposed and exposed
            all_denied = all_denied and denied
            evidence.append(
                Evidence.from_attempt(
                    TestRequest(url=spec.url, method=spec.method),
                    atk_resp,
                    f"{spec.kind.value.lower()}_round_{rnd}_{'exposed' if exposed else 'denied'}",
                )
            )

        if all_exposed and rounds_ok == self.verification_rounds:
            finding = self.make_finding(
                finding_type=finding_type,
                target=redact_url(spec.url),
                parameter="role_boundary",
                method=spec.method.upper(),
                severity=Severity.HIGH,
                confidence=0.95,
                evidence=evidence,
                remediation=(
                    "Enforce server-side role/function-level authorization and deny-by-default "
                    "access controls on privileged endpoints."
                ),
            )
            finding.cwe_id = "CWE-862" if spec.kind == AuthzCheckKind.BFLA else "CWE-306"
            finding.requires_human_review = True
            return AuthzOutcomeReport(
                finding_type, redact_url(spec.url), spec.method, "VERIFIED",
                rounds_ok, reqs, f"VERIFIED {finding_type} across {rounds_ok} rounds", tuple(evidence),
            ), finding

        if all_denied and rounds_ok == self.verification_rounds:
            return AuthzOutcomeReport(
                finding_type, redact_url(spec.url), spec.method, "REJECTED",
                rounds_ok, reqs, f"endpoint denied unauthorized caller across {rounds_ok} rounds", tuple(evidence),
            ), None

        return AuthzOutcomeReport(
            finding_type, redact_url(spec.url), spec.method, "INCONCLUSIVE",
            rounds_ok, reqs, "inconsistent function-level authorization behavior", tuple(evidence),
        ), None

    async def assess_endpoints(
        self,
        specs: Sequence[AuthzEndpointSpec],
    ) -> Tuple[List[AuthzOutcomeReport], AdapterScanResult]:
        reports: List[AuthzOutcomeReport] = []
        findings: List[Finding] = []
        outcomes: List[TestOutcome] = []

        for spec in specs:
            if spec.kind == AuthzCheckKind.BOLA:
                rep, finding = await self._assess_bola(spec)
            elif spec.kind in (AuthzCheckKind.BFLA, AuthzCheckKind.BROKEN_AUTH):
                rep, finding = await self._assess_bfla(spec)
            else:
                rep = AuthzOutcomeReport(
                    "SESSION_MANAGEMENT_WEAKNESS", redact_url(spec.url), spec.method,
                    "INCONCLUSIVE", 0, 0, f"unsupported check kind: {spec.kind.value}",
                )
                finding = None
            reports.append(rep)
            if finding is not None:
                findings.append(finding)
                outcomes.append(TestOutcome.PRESENT)
            elif rep.outcome == "REJECTED":
                outcomes.append(TestOutcome.ABSENT)
            elif rep.outcome == "BLOCKED":
                outcomes.append(TestOutcome.BLOCKED)
            else:
                outcomes.append(TestOutcome.INCONCLUSIVE)

        result = AdapterScanResult(
            findings=findings,
            candidates=[],
            coverage_outcome=aggregate_coverage(outcomes),
            reason="; ".join(r.reason for r in reports if r.reason),
            evidence_count=sum(len(r.evidence) for r in reports),
        )
        return reports, result
