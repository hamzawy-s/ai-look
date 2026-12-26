"""Lab-fixture-only verifiers for SSRF & LFI, plus explicit deferred CMDi (Phase 11).

Hard safety gates:
* Require ``allow_lab_fixtures=True`` AND a loopback target host (``127.0.0.1`` / ``::1``).
* SSRF sends ONLY an in-process owned loopback callback URL with a random nonce.
* LFI requests ONLY a test-owned disposable sentinel filename plus a non-existent
  sibling negative control (zero OS paths like /etc/passwd or win.ini).
* COMMAND_INJECTION returns NOT_TESTED / SKIPPED dynamically (deferred to
  Adapter 1 SAST correlation; zero shell or OS commands are ever constructed).
"""
from __future__ import annotations

import hashlib
import ipaddress
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import urlencode, urlparse

from core_engine import DeduplicationEngine

from .budget import BudgetManager
from .framework import AttemptStatus, BaseVulnerabilityAdapter, TestRequest, response_is_analyzable
from .redaction import redact_url
from .verification import VerificationOutcome, VerificationReport


def _is_loopback_target(url: str) -> bool:
    host = (urlparse(url).hostname or "").strip().strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class OwnedLoopbackCallback:
    """In-process ephemeral loopback listener verifying exact SSRF callback nonces."""

    def __init__(self) -> None:
        self._hits: set[str] = set()
        self._lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):
                if self.path.startswith("/cb/"):
                    nonce = self.path[len("/cb/") :].split("?", 1)[0]
                    with owner._lock:
                        owner._hits.add(nonce)
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    def callback_url(self, nonce: str) -> str:
        return f"http://127.0.0.1:{self.port}/cb/{nonce}"

    def saw_nonce(self, nonce: str) -> bool:
        with self._lock:
            return nonce in self._hits

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class FixtureGatedVerifiers(BaseVulnerabilityAdapter):
    """Strict loopback-fixture-only SSRF and LFI verifiers; CMDi stays skipped."""

    def __init__(
        self,
        request_engine: Any,
        scope_engine: Any,
        *,
        budget_manager: BudgetManager,
        scan_id: str,
        allow_lab_fixtures: bool = False,
        max_concurrent_requests: int = 3,
    ) -> None:
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )
        self.allow_lab_fixtures = bool(allow_lab_fixtures)
        self._dedup = DeduplicationEngine()

    async def verify_ssrf_lab_fixture(
        self,
        url: str,
        parameter: str,
        *,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "SSRF", parameter)
        cfp = candidate_fp or fp
        if not self.allow_lab_fixtures or not _is_loopback_target(url):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="SSRF", target=redact_url(url), parameter=parameter,
                strategy="ssrf_owned_loopback_callback_v1",
                outcome=VerificationOutcome.BLOCKED,
                reason="SSRF verifier is gated to allow_lab_fixtures=True on loopback targets only",
            )
        cb = OwnedLoopbackCallback()
        try:
            nonce = secrets.token_hex(12)
            probe_url = f"{url}?{urlencode({parameter: cb.callback_url(nonce)})}"
            out = await self.execute_request(TestRequest(url=probe_url, method="GET", follow_redirects=False))
            if out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="SSRF", target=redact_url(url), parameter=parameter,
                    strategy="ssrf_owned_loopback_callback_v1",
                    outcome=VerificationOutcome.BLOCKED, request_count=1 if out.response else 0,
                    reason=out.reason,
                )
            if cb.saw_nonce(nonce):
                digest = _sha256_text(nonce)
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="SSRF", target=redact_url(url), parameter=parameter,
                    strategy="ssrf_owned_loopback_callback_v1",
                    outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                    proof_sha256=digest, request_count=1, rounds_completed=1,
                    reason="VERIFIED owned loopback callback nonce received by in-process listener",
                    cwe_id="CWE-918", severity="HIGH",
                    remediation="Validate outbound URLs against an explicit host/scheme allowlist and block private/loopback IP ranges.",
                )
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="SSRF", target=redact_url(url), parameter=parameter,
                strategy="ssrf_owned_loopback_callback_v1",
                outcome=VerificationOutcome.REJECTED, request_count=1, rounds_completed=1,
                reason="owned loopback callback listener received no matching nonce",
            )
        finally:
            cb.close()

    async def verify_lfi_lab_fixture(
        self,
        url: str,
        parameter: str,
        *,
        sentinel_filename: str,
        sentinel_token: str,
        missing_filename: str = "ailook_nonexistent_control.txt",
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "LOCAL_FILE_INCLUSION", parameter)
        cfp = candidate_fp or fp
        if not self.allow_lab_fixtures or not _is_loopback_target(url):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="LOCAL_FILE_INCLUSION", target=redact_url(url), parameter=parameter,
                strategy="lfi_disposable_sentinel_v1",
                outcome=VerificationOutcome.BLOCKED,
                reason="LFI verifier is gated to allow_lab_fixtures=True on loopback targets only",
            )
        # Reject any OS system path tokens defensively.
        lowered = sentinel_filename.lower()
        if any(bad in lowered for bad in ("/etc/", "passwd", "win.ini", "system32", "boot.ini")):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="LOCAL_FILE_INCLUSION", target=redact_url(url), parameter=parameter,
                strategy="lfi_disposable_sentinel_v1",
                outcome=VerificationOutcome.BLOCKED,
                reason="only disposable test-owned sentinel filenames are permitted",
            )
        neg_out = await self.execute_request(
            TestRequest(url=f"{url}?{urlencode({parameter: missing_filename})}", method="GET", follow_redirects=False)
        )
        if neg_out.ok and neg_out.response and sentinel_token in neg_out.response.body:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="LOCAL_FILE_INCLUSION", target=redact_url(url), parameter=parameter,
                strategy="lfi_disposable_sentinel_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=1,
                reason="negative control unexpectedly returned sentinel token",
            )
        pos_out = await self.execute_request(
            TestRequest(url=f"{url}?{urlencode({parameter: sentinel_filename})}", method="GET", follow_redirects=False)
        )
        if pos_out.ok and pos_out.response and response_is_analyzable(pos_out.response):
            if pos_out.response.status_code == 200 and sentinel_token in pos_out.response.body:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="LOCAL_FILE_INCLUSION", target=redact_url(url), parameter=parameter,
                    strategy="lfi_disposable_sentinel_v1",
                    outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                    proof_sha256=_sha256_text(sentinel_token), request_count=2, rounds_completed=1,
                    reason="VERIFIED disposable sentinel token read while missing-file control stayed clean",
                    cwe_id="CWE-22", severity="HIGH",
                    remediation="Map user-supplied identifiers to allowlisted keys and avoid passing raw paths to filesystem APIs.",
                )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="LOCAL_FILE_INCLUSION", target=redact_url(url), parameter=parameter,
            strategy="lfi_disposable_sentinel_v1",
            outcome=VerificationOutcome.REJECTED, request_count=2 if pos_out.response else 1, rounds_completed=1,
            reason="disposable sentinel token was not returned by endpoint",
        )

    async def verify_path_traversal_lab_fixture(
        self,
        url: str,
        parameter: str,
        *,
        relative_sentinel_path: str = "../ailook_disposable_sentinel.txt",
        sentinel_token: str,
        missing_filename: str = "../ailook_nonexistent_control.txt",
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        """Loopback-only path traversal proof using a disposable sentinel & control."""
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "PATH_TRAVERSAL", parameter)
        cfp = candidate_fp or fp
        if not self.allow_lab_fixtures or not _is_loopback_target(url):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="PATH_TRAVERSAL", target=redact_url(url), parameter=parameter,
                strategy="path_traversal_disposable_sentinel_v1",
                outcome=VerificationOutcome.BLOCKED,
                reason="PATH_TRAVERSAL verifier is gated to allow_lab_fixtures=True on loopback targets only",
            )
        lowered = relative_sentinel_path.lower()
        if any(bad in lowered for bad in ("/etc/", "passwd", "win.ini", "system32", "boot.ini")):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="PATH_TRAVERSAL", target=redact_url(url), parameter=parameter,
                strategy="path_traversal_disposable_sentinel_v1",
                outcome=VerificationOutcome.BLOCKED,
                reason="only disposable test-owned relative sentinel paths are permitted",
            )
        neg_out = await self.execute_request(
            TestRequest(url=f"{url}?{urlencode({parameter: missing_filename})}", method="GET", follow_redirects=False)
        )
        if neg_out.ok and neg_out.response and sentinel_token in neg_out.response.body:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="PATH_TRAVERSAL", target=redact_url(url), parameter=parameter,
                strategy="path_traversal_disposable_sentinel_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=1,
                reason="negative control unexpectedly returned sentinel token",
            )
        pos_out = await self.execute_request(
            TestRequest(url=f"{url}?{urlencode({parameter: relative_sentinel_path})}", method="GET", follow_redirects=False)
        )
        if pos_out.ok and pos_out.response and response_is_analyzable(pos_out.response):
            if pos_out.response.status_code == 200 and sentinel_token in pos_out.response.body:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="PATH_TRAVERSAL", target=redact_url(url), parameter=parameter,
                    strategy="path_traversal_disposable_sentinel_v1",
                    outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                    proof_sha256=_sha256_text(sentinel_token), request_count=2, rounds_completed=1,
                    reason="VERIFIED relative path traversal read disposable sentinel while control stayed clean",
                    cwe_id="CWE-22", severity="HIGH",
                    remediation="Canonicalize resolved paths and verify they remain strictly within the intended base directory.",
                )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="PATH_TRAVERSAL", target=redact_url(url), parameter=parameter,
            strategy="path_traversal_disposable_sentinel_v1",
            outcome=VerificationOutcome.REJECTED, request_count=2 if pos_out.response else 1, rounds_completed=1,
            reason="disposable sentinel token was not returned by traversal probe",
        )

    async def verify_command_injection_deferred(self, url: str, parameter: str) -> VerificationReport:
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "COMMAND_INJECTION", parameter)
        return VerificationReport(
            candidate_fingerprint=fp, finding_fingerprint=fp,
            finding_type="COMMAND_INJECTION", target=redact_url(url), parameter=parameter,
            strategy="deferred_sast_preferred",
            outcome=VerificationOutcome.INCONCLUSIVE,
            request_count=0,
            reason="Dynamic Command Injection verification is intentionally deferred (prefer Adapter 1 SAST; zero shell payloads sent).",
        )
