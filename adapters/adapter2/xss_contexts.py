"""Extended isolated Chromium XSS context verifiers (Phase 11).

Covers:
* XSS_REFLECTED_ATTRIBUTE (unencoded HTML attribute breakout)
* XSS_REFLECTED_JS_STRING (inline <script> string breakout)
* DOM_XSS (client-side DOM sink reading URL query parameter)
* STORED_XSS (requires explicit ApprovalGate grant + disposable write/read endpoints)

Security guarantees:
* 100% of HTTP traffic inside Chromium is intercepted and fulfilled via the
  canonical scope-gated, DNS-pinned RequestEngine + shared BudgetManager.
* WebSockets, service workers, downloads, and browser DNS fallbacks are blocked.
* Proof payloads ONLY set window.__AI_LOOK_PHASE11_PROOF__ = "<per_attempt_nonce>".
* Captures a SHA-256 digest of the viewport screenshot bytes as redacted proof metadata.
"""
from __future__ import annotations

import hashlib
import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from playwright.async_api import async_playwright

from core_engine import DeduplicationEngine

from .approvals import ApprovalDecision, ApprovalGate, ApprovalLevel, ApprovalRequest
from .budget import BudgetExhaustedError, BudgetManager, InvalidBudgetOriginError
from .framework import AttemptStatus, BaseVulnerabilityAdapter, TestRequest
from .redaction import redact_url
from .verification import VerificationOutcome, VerificationReport

_PROOF_PROP = "__AI_LOOK_PHASE11_PROOF__"
_ALLOWED_BROWSER_HEADERS = {"content-type", "cache-control", "x-content-type-options"}


def _set_query_param(url: str, parameter: str, value: str) -> str:
    parts = urlsplit(url)
    items = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != parameter]
    items.append((parameter, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(items), ""))


def _payload_for_context(context_kind: str, nonce: str) -> str:
    js = f'window.{_PROOF_PROP}="{nonce}";'
    if context_kind == "XSS_REFLECTED_ATTRIBUTE":
        return f'"><script>{js}</script><x y="'
    if context_kind == "XSS_REFLECTED_JS_STRING":
        return f'";{js}//'
    if context_kind == "DOM_XSS":
        return f'<img src=x onerror={js}>'
    if context_kind == "STORED_XSS":
        return f"<script>{js}</script>"
    raise ValueError(f"unsupported extended XSS context: {context_kind!r}")


class ExtendedXSSVerifier(BaseVulnerabilityAdapter):
    """Isolated Chromium verifier for attribute, JS-string, DOM, and disposable stored XSS."""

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

    async def _run_browser_proof(
        self,
        *,
        context_kind: str,
        target_url: str,
        parameter: str,
        render_url: str,
        nonce: str,
        candidate_fp: str,
        finding_fp: str,
        pre_requests: int = 0,
    ) -> VerificationReport:
        req_count = pre_requests
        pw = None
        browser = None
        context = None
        proof_val: Optional[str] = None
        screenshot_sha: Optional[str] = None
        blocked = False
        error_reason: Optional[str] = None

        try:
            pw = await async_playwright().start()
            browser = await pw.chromium.launch(
                headless=True,
                chromium_sandbox=True,
                args=[
                    "--no-proxy-server",
                    "--disable-background-networking",
                    "--disable-default-apps",
                    "--disable-sync",
                ],
            )
            context = await browser.new_context(
                accept_downloads=False,
                service_workers="block",
                ignore_https_errors=False,
            )
            page = await context.new_page()

            async def _route_handler(route):
                nonlocal req_count, blocked
                req = route.request
                req_url = req.url
                scheme = urlsplit(req_url).scheme.lower()
                if scheme in ("ws", "wss"):
                    blocked = True
                    await route.abort("blockedbyclient")
                    return
                if scheme not in ("http", "https"):
                    await route.abort("blockedbyclient")
                    return
                if not self._is_authorized(req_url, req.method):
                    blocked = True
                    await route.abort("blockedbyclient")
                    return
                test_req = TestRequest(
                    url=req_url,
                    method=req.method,
                    body=req.post_data if req.post_data else None,
                    timeout_seconds=5.0,
                    follow_redirects=False,
                )
                out = await self.execute_request(test_req)
                if out.response is not None:
                    req_count += 1
                if out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                    blocked = True
                    await route.abort("blockedbyclient")
                    return
                if not out.ok or out.response is None:
                    await route.abort("failed")
                    return
                safe_headers = {
                    k: v for k, v in out.response.headers.items()
                    if k.lower() in _ALLOWED_BROWSER_HEADERS
                }
                if "content-type" not in {k.lower() for k in safe_headers}:
                    safe_headers["content-type"] = "text/html; charset=utf-8"
                await route.fulfill(
                    status=out.response.status_code,
                    headers=safe_headers,
                    body=out.response.body.encode("utf-8", errors="replace"),
                )

            await context.route("**/*", _route_handler)
            await page.goto(render_url, wait_until="load", timeout=10000)
            await page.wait_for_timeout(120)
            proof_val = await page.evaluate(f"() => window.{_PROOF_PROP} || null")
            shot = await page.screenshot(type="png", full_page=False, timeout=5000)
            screenshot_sha = hashlib.sha256(shot).hexdigest()
        except (BudgetExhaustedError, InvalidBudgetOriginError) as exc:
            blocked = True
            error_reason = str(exc)
        except Exception as exc:
            error_reason = f"{type(exc).__name__}: {str(exc)[:180]}"
        finally:
            if context is not None:
                await context.close()
            if browser is not None:
                await browser.close()
            if pw is not None:
                await pw.stop()

        matched = proof_val == nonce
        token_sha = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        if matched:
            return VerificationReport(
                candidate_fingerprint=candidate_fp,
                finding_fingerprint=finding_fp,
                finding_type=context_kind,
                target=redact_url(target_url),
                parameter=parameter,
                method="GET",
                strategy=f"chromium_{context_kind.lower()}_v1",
                outcome=VerificationOutcome.VERIFIED,
                is_deterministic_proof=True,
                proof_sha256=token_sha,
                request_count=req_count,
                rounds_completed=1,
                reason=f"VERIFIED {context_kind}: exact local proof nonce executed in isolated Chromium",
                cwe_id="CWE-79",
                severity="HIGH",
                remediation=(
                    "Apply context-appropriate output encoding (HTML attribute, JS string, "
                    "or safe DOM textContent APIs) and enforce a strict Content-Security-Policy."
                ),
                evidence_summaries=(
                    f"proof_token_sha256={token_sha}",
                    f"screenshot_sha256={screenshot_sha or ''}",
                ),
                metadata=(
                    ("context_kind", context_kind),
                    ("screenshot_sha256", screenshot_sha or ""),
                ),
            )
        if blocked:
            return VerificationReport(
                candidate_fingerprint=candidate_fp,
                finding_fingerprint=finding_fp,
                finding_type=context_kind,
                target=redact_url(target_url),
                parameter=parameter,
                strategy=f"chromium_{context_kind.lower()}_v1",
                outcome=VerificationOutcome.BLOCKED,
                request_count=req_count,
                reason=error_reason or "request blocked by scope, budget, or WAF during browser verification",
                cwe_id="CWE-79",
                severity="HIGH",
            )
        if error_reason:
            return VerificationReport(
                candidate_fingerprint=candidate_fp,
                finding_fingerprint=finding_fp,
                finding_type=context_kind,
                target=redact_url(target_url),
                parameter=parameter,
                strategy=f"chromium_{context_kind.lower()}_v1",
                outcome=VerificationOutcome.ERROR,
                request_count=req_count,
                reason=error_reason,
                cwe_id="CWE-79",
                severity="HIGH",
            )
        return VerificationReport(
            candidate_fingerprint=candidate_fp,
            finding_fingerprint=finding_fp,
            finding_type=context_kind,
            target=redact_url(target_url),
            parameter=parameter,
            strategy=f"chromium_{context_kind.lower()}_v1",
            outcome=VerificationOutcome.INCONCLUSIVE,
            request_count=req_count,
            reason=f"no matching local proof execution observed for {context_kind}",
            cwe_id="CWE-79",
            severity="HIGH",
        )

    async def verify_reflected_or_dom(
        self,
        *,
        context_kind: str,
        target_url: str,
        parameter: str,
        candidate_fp: str,
    ) -> VerificationReport:
        if context_kind not in ("XSS_REFLECTED_ATTRIBUTE", "XSS_REFLECTED_JS_STRING", "DOM_XSS"):
            raise ValueError(f"unsupported reflected/DOM XSS kind: {context_kind!r}")
        finding_fp = self._dedup.fingerprint_for("GET", redact_url(target_url), context_kind, parameter)
        if not self._is_authorized(target_url, "GET"):
            return VerificationReport(
                candidate_fingerprint=candidate_fp,
                finding_fingerprint=finding_fp,
                finding_type=context_kind,
                target=redact_url(target_url),
                parameter=parameter,
                strategy=f"chromium_{context_kind.lower()}_v1",
                outcome=VerificationOutcome.BLOCKED,
                reason="target rejected by ScopeEngine before browser verification",
            )
        nonce = secrets.token_hex(12)
        payload = _payload_for_context(context_kind, nonce)
        render_url = _set_query_param(target_url, parameter, payload)
        return await self._run_browser_proof(
            context_kind=context_kind,
            target_url=target_url,
            parameter=parameter,
            render_url=render_url,
            nonce=nonce,
            candidate_fp=candidate_fp,
            finding_fp=finding_fp,
        )

    async def verify_stored(
        self,
        *,
        write_url: str,
        read_url: str,
        parameter: str,
        candidate_fp: str,
        asset_ids: Tuple[str, ...] = (),
    ) -> VerificationReport:
        finding_fp = self._dedup.fingerprint_for("POST", redact_url(write_url), "STORED_XSS", parameter)
        decision, reason = self.approval_gate.check(
            ApprovalLevel.OPERATOR_REQUIRED,
            ApprovalRequest(
                scan_id=self.scan_id,
                tool_id="xss.stored_disposable",
                worker_role="VERIFICATION_WORKER",
                asset_ids=asset_ids,
                rationale="Submit inert nonce script marker to disposable test object and verify execution",
                estimated_requests=2,
            ),
        )
        if decision != ApprovalDecision.APPROVED:
            return VerificationReport(
                candidate_fingerprint=candidate_fp,
                finding_fingerprint=finding_fp,
                finding_type="STORED_XSS",
                target=redact_url(write_url),
                parameter=parameter,
                method="POST",
                strategy="chromium_stored_xss_v1",
                outcome=VerificationOutcome.BLOCKED,
                reason=reason,
            )
        nonce = secrets.token_hex(12)
        payload = _payload_for_context("STORED_XSS", nonce)
        write_req = TestRequest(
            url=write_url,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urlencode({parameter: payload}),
            follow_redirects=False,
        )
        write_out = await self.execute_request(write_req)
        if not write_out.ok or write_out.response is None:
            return VerificationReport(
                candidate_fingerprint=candidate_fp,
                finding_fingerprint=finding_fp,
                finding_type="STORED_XSS",
                target=redact_url(write_url),
                parameter=parameter,
                method="POST",
                strategy="chromium_stored_xss_v1",
                outcome=(
                    VerificationOutcome.BLOCKED
                    if write_out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED)
                    else VerificationOutcome.ERROR
                ),
                request_count=1 if write_out.response is not None else 0,
                reason=f"stored XSS write step failed: {write_out.reason}",
            )
        return await self._run_browser_proof(
            context_kind="STORED_XSS",
            target_url=write_url,
            parameter=parameter,
            render_url=read_url,
            nonce=nonce,
            candidate_fp=candidate_fp,
            finding_fp=finding_fp,
            pre_requests=1,
        )
