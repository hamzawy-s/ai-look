"""Application Logic, CORS, CSRF, Headers, File Upload, WebSocket & Race verifiers (Phase 11).

All probes execute through ``BaseVulnerabilityAdapter.execute_request`` and
enforce non-destructive, synthetic, operator-approved constraints.
"""
from __future__ import annotations

import asyncio
import hashlib
import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode, urlparse

from core_engine import DeduplicationEngine

from .approvals import ApprovalDecision, ApprovalGate, ApprovalLevel, ApprovalRequest
from .budget import BudgetManager
from .framework import AttemptStatus, BaseVulnerabilityAdapter, DetectionCandidate, Evidence, TestRequest, response_is_analyzable
from .redaction import redact_url
from .verification import VerificationOutcome, VerificationReport

_SYNTHETIC_ORIGIN = "https://ailook-cors-check.invalid"
_REDIRECT_CANARY_HOST = "ailook-redirect-canary.invalid"
_REDIRECT_CANARY_URL = f"https://{_REDIRECT_CANARY_HOST}/check"
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class AppLogicAdapter(BaseVulnerabilityAdapter):
    """Deterministic verifiers for CORS, CSRF, headers, upload, WebSocket origin & race."""

    def __init__(
        self,
        request_engine: Any,
        scope_engine: Any,
        *,
        budget_manager: BudgetManager,
        scan_id: str,
        max_concurrent_requests: int = 3,
        approval_gate: Optional[ApprovalGate] = None,
    ) -> None:
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )
        self.approval_gate = approval_gate or ApprovalGate()
        self._dedup = DeduplicationEngine()

    async def verify_cors(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "CORS_MISCONFIGURATION", "Origin")
        cfp = candidate_fp or fp
        reflected_rounds = 0
        for _ in range(2):
            out = await self.execute_request(
                TestRequest(
                    url=url,
                    method="GET",
                    headers={"Origin": _SYNTHETIC_ORIGIN, **(headers or {})},
                    follow_redirects=False,
                )
            )
            if out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="CORS_MISCONFIGURATION", target=redact_url(url),
                    parameter="Origin", strategy="cors_credentialed_reflection_v1",
                    outcome=VerificationOutcome.BLOCKED, reason=out.reason,
                )
            if not out.ok or out.response is None:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="CORS_MISCONFIGURATION", target=redact_url(url),
                    parameter="Origin", strategy="cors_credentialed_reflection_v1",
                    outcome=VerificationOutcome.INCONCLUSIVE, reason=out.reason,
                )
            hdrs = {k.lower(): v.strip() for k, v in out.response.headers.items()}
            acao = hdrs.get("access-control-allow-origin", "")
            acac = hdrs.get("access-control-allow-credentials", "").lower()
            if acao == _SYNTHETIC_ORIGIN and acac == "true":
                reflected_rounds += 1
            else:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="CORS_MISCONFIGURATION", target=redact_url(url),
                    parameter="Origin", strategy="cors_credentialed_reflection_v1",
                    outcome=VerificationOutcome.REJECTED, request_count=reflected_rounds + 1,
                    rounds_completed=reflected_rounds + 1,
                    reason="synthetic origin was not reflected with Allow-Credentials: true",
                )
        digest = _sha256_text(f"{url}:{_SYNTHETIC_ORIGIN}:true")
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="CORS_MISCONFIGURATION", target=redact_url(url),
            parameter="Origin", strategy="cors_credentialed_reflection_v1",
            outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
            proof_sha256=digest, request_count=2, rounds_completed=2,
            reason="VERIFIED credentialed CORS reflection of arbitrary synthetic origin across 2 rounds",
            cwe_id="CWE-942", severity="HIGH",
            remediation="Validate Origin against a strict exact allowlist and avoid reflecting untrusted origins with credentials.",
        )

    async def verify_csrf(
        self,
        url: str,
        *,
        body: str = "action=test",
        headers: Optional[Dict[str, str]] = None,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("POST", redact_url(url), "CSRF_MISSING_PROTECTION", "csrf_token")
        cfp = candidate_fp or fp
        out = await self.execute_request(
            TestRequest(
                url=url,
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": _SYNTHETIC_ORIGIN,
                    **(headers or {}),
                },
                body=body,
                follow_redirects=False,
            )
        )
        if out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="CSRF_MISSING_PROTECTION", target=redact_url(url),
                parameter="csrf_token", method="POST", strategy="csrf_cross_origin_post_v1",
                outcome=VerificationOutcome.BLOCKED, reason=out.reason,
            )
        if not out.ok or out.response is None:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="CSRF_MISSING_PROTECTION", target=redact_url(url),
                parameter="csrf_token", method="POST", strategy="csrf_cross_origin_post_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, reason=out.reason,
            )
        if out.response.status_code in (401, 403):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="CSRF_MISSING_PROTECTION", target=redact_url(url),
                parameter="csrf_token", method="POST", strategy="csrf_cross_origin_post_v1",
                outcome=VerificationOutcome.REJECTED, request_count=1, rounds_completed=1,
                reason="cross-origin POST without CSRF token was rejected",
            )
        if 200 <= out.response.status_code < 300:
            digest = _sha256_text(f"csrf:{url}:{out.response.status_code}")
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="CSRF_MISSING_PROTECTION", target=redact_url(url),
                parameter="csrf_token", method="POST", strategy="csrf_cross_origin_post_v1",
                outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                proof_sha256=digest, request_count=1, rounds_completed=1,
                reason=f"VERIFIED cross-origin state-changing POST accepted (HTTP {out.response.status_code}) without CSRF token",
                cwe_id="CWE-352", severity="MEDIUM",
                remediation="Require anti-CSRF tokens, validate Origin/Referer headers, and set SameSite=Lax/Strict on session cookies.",
            )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="CSRF_MISSING_PROTECTION", target=redact_url(url),
            parameter="csrf_token", method="POST", strategy="csrf_cross_origin_post_v1",
            outcome=VerificationOutcome.INCONCLUSIVE, request_count=1,
            reason=f"ambiguous HTTP {out.response.status_code} response",
        )

    async def verify_security_misconfiguration(
        self,
        url: str,
        *,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "SECURITY_MISCONFIGURATION", "headers")
        cfp = candidate_fp or fp
        out = await self.execute_request(TestRequest(url=url, method="GET", follow_redirects=False))
        if not out.ok or out.response is None or not response_is_analyzable(out.response):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="SECURITY_MISCONFIGURATION", target=redact_url(url),
                parameter="headers", strategy="security_headers_check_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, reason=out.reason,
            )
        hdrs = {k.lower() for k in out.response.headers}
        missing = [
            name for name in ("x-content-type-options", "content-security-policy")
            if name not in hdrs
        ]
        if missing:
            digest = _sha256_text(f"{url}:{','.join(sorted(missing))}")
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="SECURITY_MISCONFIGURATION", target=redact_url(url),
                parameter="headers", strategy="security_headers_check_v1",
                outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                proof_sha256=digest, request_count=1, rounds_completed=1,
                reason=f"VERIFIED missing defensive headers: {', '.join(missing)}",
                cwe_id="CWE-693", severity="LOW",
                remediation="Configure X-Content-Type-Options: nosniff and a strict Content-Security-Policy header.",
            )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="SECURITY_MISCONFIGURATION", target=redact_url(url),
            parameter="headers", strategy="security_headers_check_v1",
            outcome=VerificationOutcome.REJECTED, request_count=1, rounds_completed=1,
            reason="expected defensive response headers are present",
        )

    async def verify_file_upload_disposable(
        self,
        *,
        upload_url: str,
        field_name: str = "file",
        asset_ids: Tuple[str, ...] = (),
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("POST", redact_url(upload_url), "UNRESTRICTED_FILE_UPLOAD", field_name)
        cfp = candidate_fp or fp
        decision, reason = self.approval_gate.check(
            ApprovalLevel.OPERATOR_REQUIRED,
            ApprovalRequest(
                scan_id=self.scan_id,
                tool_id="upload.disposable_canary",
                worker_role="API_LOGIC_WORKER",
                asset_ids=asset_ids,
                rationale="Upload 32-byte plain-text inert canary to disposable upload fixture",
                estimated_requests=2,
            ),
        )
        if decision != ApprovalDecision.APPROVED:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="UNRESTRICTED_FILE_UPLOAD", target=redact_url(upload_url),
                parameter=field_name, method="POST", strategy="upload_inert_canary_v1",
                outcome=VerificationOutcome.BLOCKED, reason=reason,
            )
        canary = f"AILOOK_UPLOAD_MARKER_{secrets.token_hex(6)}"
        upload_out = await self.execute_request(
            TestRequest(
                url=upload_url,
                method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urlencode({"filename": "ailook_test.html", "content": canary}),
                follow_redirects=False,
            )
        )
        if not upload_out.ok or upload_out.response is None:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="UNRESTRICTED_FILE_UPLOAD", target=redact_url(upload_url),
                parameter=field_name, method="POST", strategy="upload_inert_canary_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, reason=upload_out.reason,
            )
        hdrs = {k.lower(): v.lower() for k, v in upload_out.response.headers.items()}
        ct = hdrs.get("content-type", "")
        cd = hdrs.get("content-disposition", "")
        nosniff = hdrs.get("x-content-type-options", "") == "nosniff"
        if (
            upload_out.response.status_code in (200, 201)
            and canary in upload_out.response.body
            and "text/html" in ct
            and "attachment" not in cd
            and not nosniff
        ):
            digest = _sha256_text(canary)
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="UNRESTRICTED_FILE_UPLOAD", target=redact_url(upload_url),
                parameter=field_name, method="POST", strategy="upload_inert_canary_v1",
                outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                proof_sha256=digest, request_count=1, rounds_completed=1,
                reason="VERIFIED inert HTML canary accepted and served inline as text/html without nosniff/attachment",
                cwe_id="CWE-434", severity="HIGH",
                remediation="Allowlist safe file extensions, serve uploads from an isolated origin as attachment, and set X-Content-Type-Options: nosniff.",
            )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="UNRESTRICTED_FILE_UPLOAD", target=redact_url(upload_url),
            parameter=field_name, method="POST", strategy="upload_inert_canary_v1",
            outcome=VerificationOutcome.REJECTED, request_count=1, rounds_completed=1,
            reason="upload fixture rejected active HTML serving or enforced download/nosniff headers",
        )

    async def verify_websocket_origin(
        self,
        url: str,
        *,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "WEBSOCKET_ORIGIN_MISCONFIGURATION", "Origin")
        cfp = candidate_fp or fp
        out = await self.execute_request(
            TestRequest(
                url=url,
                method="GET",
                headers={
                    "Origin": _SYNTHETIC_ORIGIN,
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                    "Sec-WebSocket-Version": "13",
                },
                follow_redirects=False,
            )
        )
        if out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="WEBSOCKET_ORIGIN_MISCONFIGURATION", target=redact_url(url),
                parameter="Origin", strategy="ws_handshake_origin_check_v1",
                outcome=VerificationOutcome.BLOCKED, reason=out.reason,
            )
        if out.response is None:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="WEBSOCKET_ORIGIN_MISCONFIGURATION", target=redact_url(url),
                parameter="Origin", strategy="ws_handshake_origin_check_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, reason=out.reason,
            )
        if out.response.status_code == 101:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="WEBSOCKET_ORIGIN_MISCONFIGURATION", target=redact_url(url),
                parameter="Origin", strategy="ws_handshake_origin_check_v1",
                outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                proof_sha256=_sha256_text(f"ws101:{url}"), request_count=1, rounds_completed=1,
                reason="VERIFIED WebSocket handshake accepted synthetic cross-origin Origin (HTTP 101)",
                cwe_id="CWE-346", severity="MEDIUM",
                remediation="Validate the Origin header on WebSocket upgrade handshakes against an explicit allowlist.",
            )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="WEBSOCKET_ORIGIN_MISCONFIGURATION", target=redact_url(url),
            parameter="Origin", strategy="ws_handshake_origin_check_v1",
            outcome=VerificationOutcome.REJECTED, request_count=1, rounds_completed=1,
            reason=f"cross-origin WebSocket handshake rejected (HTTP {out.response.status_code})",
        )

    async def verify_race_condition_disposable(
        self,
        *,
        url: str,
        method: str = "POST",
        body: str = "",
        asset_ids: Tuple[str, ...] = (),
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for(method, redact_url(url), "RACE_CONDITION", "concurrency")
        cfp = candidate_fp or fp
        decision, reason = self.approval_gate.check(
            ApprovalLevel.OPERATOR_REQUIRED,
            ApprovalRequest(
                scan_id=self.scan_id,
                tool_id="logic.race_disposable",
                worker_role="API_LOGIC_WORKER",
                asset_ids=asset_ids,
                rationale="Send bounded 4-request burst against disposable single-use fixture",
                estimated_requests=4,
            ),
        )
        if decision != ApprovalDecision.APPROVED:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="RACE_CONDITION", target=redact_url(url),
                parameter="concurrency", method=method, strategy="race_bounded_4req_v1",
                outcome=VerificationOutcome.BLOCKED, reason=reason,
            )

        async def _one():
            return await self.execute_request(
                TestRequest(url=url, method=method, body=body, follow_redirects=False)
            )

        results = await asyncio.gather(*[_one() for _ in range(4)])
        success_200 = sum(1 for r in results if r.response is not None and 200 <= r.response.status_code < 300)
        if success_200 > 1:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="RACE_CONDITION", target=redact_url(url),
                parameter="concurrency", method=method, strategy="race_bounded_4req_v1",
                outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                proof_sha256=_sha256_text(f"race:{url}:{success_200}"),
                request_count=4, rounds_completed=1,
                reason=f"VERIFIED {success_200}/4 concurrent requests succeeded on single-use disposable endpoint",
                cwe_id="CWE-362", severity="HIGH",
                remediation="Enforce atomic transactions, row locking, or idempotency keys on single-use operations.",
            )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="RACE_CONDITION", target=redact_url(url),
            parameter="concurrency", method=method, strategy="race_bounded_4req_v1",
            outcome=VerificationOutcome.REJECTED, request_count=4, rounds_completed=1,
            reason=f"only {success_200}/4 concurrent requests succeeded (atomic guard held)",
        )

    @staticmethod
    def _redirects_to_canary(status_code: int, headers: Dict[str, str]) -> bool:
        if status_code not in _REDIRECT_STATUSES:
            return False
        loc = next((v.strip() for k, v in headers.items() if k.lower() == "location"), "")
        if not loc:
            return False
        parsed = urlparse(loc)
        return (parsed.hostname or "").rstrip(".").lower() == _REDIRECT_CANARY_HOST

    async def screen_open_redirect(
        self,
        url: str,
        parameter: str = "next",
        *,
        headers: Optional[Dict[str, str]] = None,
    ) -> Optional[DetectionCandidate]:
        probe_url = f"{url}?{urlencode({parameter: _REDIRECT_CANARY_URL})}"
        req = TestRequest(url=probe_url, method="GET", headers=headers or {}, follow_redirects=False)
        out = await self.execute_request(req)
        if not out.ok or out.response is None:
            return None
        if self._redirects_to_canary(out.response.status_code, out.response.headers):
            ev = Evidence.from_attempt(req, out.response, "open_redirect_canary_location")
            return DetectionCandidate(
                finding_type="OPEN_REDIRECT",
                target=redact_url(url),
                parameter=parameter,
                method="GET",
                technique="open-redirect-canary-v1",
                confidence=0.75,
                evidence=(ev,),
                reason=f"HTTP {out.response.status_code} Location pointed to synthetic canary host",
                verification_required="repeated open redirect verification with local relative-path control",
            )
        return None

    async def verify_open_redirect(
        self,
        url: str,
        parameter: str = "next",
        *,
        headers: Optional[Dict[str, str]] = None,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "OPEN_REDIRECT", parameter)
        cfp = candidate_fp or fp

        # Negative control: relative local path must NOT redirect to canary host.
        ctrl_url = f"{url}?{urlencode({parameter: '/ailook-local-control'})}"
        ctrl_out = await self.execute_request(
            TestRequest(url=ctrl_url, method="GET", headers=headers or {}, follow_redirects=False)
        )
        if ctrl_out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="OPEN_REDIRECT", target=redact_url(url),
                parameter=parameter, strategy="open_redirect_canary_v1",
                outcome=VerificationOutcome.BLOCKED, reason=ctrl_out.reason,
            )
        if ctrl_out.response is None:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="OPEN_REDIRECT", target=redact_url(url),
                parameter=parameter, strategy="open_redirect_canary_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, reason=ctrl_out.reason,
            )
        if self._redirects_to_canary(ctrl_out.response.status_code, ctrl_out.response.headers):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="OPEN_REDIRECT", target=redact_url(url),
                parameter=parameter, strategy="open_redirect_canary_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=1,
                reason="relative-path negative control unexpectedly redirected to canary host",
            )

        matched_rounds = 0
        req_count = 1
        for _ in range(2):
            probe_url = f"{url}?{urlencode({parameter: _REDIRECT_CANARY_URL})}"
            out = await self.execute_request(
                TestRequest(url=probe_url, method="GET", headers=headers or {}, follow_redirects=False)
            )
            req_count += 1 if out.response is not None else 0
            if out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="OPEN_REDIRECT", target=redact_url(url),
                    parameter=parameter, strategy="open_redirect_canary_v1",
                    outcome=VerificationOutcome.BLOCKED, request_count=req_count, reason=out.reason,
                )
            if out.response is None:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="OPEN_REDIRECT", target=redact_url(url),
                    parameter=parameter, strategy="open_redirect_canary_v1",
                    outcome=VerificationOutcome.INCONCLUSIVE, request_count=req_count, reason=out.reason,
                )
            if self._redirects_to_canary(out.response.status_code, out.response.headers):
                matched_rounds += 1
            else:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="OPEN_REDIRECT", target=redact_url(url),
                    parameter=parameter, strategy="open_redirect_canary_v1",
                    outcome=VerificationOutcome.REJECTED, request_count=req_count, rounds_completed=matched_rounds + 1,
                    reason=f"endpoint did not redirect to synthetic canary host (HTTP {out.response.status_code})",
                )

        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="OPEN_REDIRECT", target=redact_url(url),
            parameter=parameter, strategy="open_redirect_canary_v1",
            outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
            proof_sha256=_sha256_text(f"open_redirect:{url}:{parameter}:{_REDIRECT_CANARY_HOST}"),
            request_count=req_count, rounds_completed=2,
            reason=f"VERIFIED open redirect to {_REDIRECT_CANARY_HOST} across 2 rounds; relative control clean",
            cwe_id="CWE-601", severity="MEDIUM",
            remediation="Validate redirect destinations against an exact allowlist or permit only relative internal paths.",
        )
