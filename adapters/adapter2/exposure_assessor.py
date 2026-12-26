"""Exposed Data & Synthetic Canary Leakage Assessor (Phase 11, Section 10).

Detects publicly accessible sensitive resources on authorized targets:
* Seeded synthetic secrets / canaries (``AILOOK_CANARY_*``, ``SYNTHETIC_KEY_*``)
* Exposed OpenAPI/Swagger documentation
* Exposed debug/config/backup artifacts

Safety guarantees:
* Strictly bounded GET preview (<= 4096 bytes inspected).
* Immediately registers discovered secret values in ``redaction`` so zero raw
  canary/secret text ever enters reports, ledger nodes, or logs.
* Never authenticates with or reuses discovered credentials.
* Requires two matching observations before marking VERIFIED.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from adapters.shared.ai.secrets import register_redaction_secret
from core_engine import DeduplicationEngine

from .budget import BudgetManager
from .framework import AttemptStatus, BaseVulnerabilityAdapter, TestRequest, response_is_analyzable
from .redaction import redact_url
from .verification import VerificationOutcome, VerificationReport

_MAX_PREVIEW_BYTES = 4096
_DEFAULT_PATHS: Tuple[Tuple[str, str, str], ...] = (
    ("/openapi.json", "EXPOSED_API_DOCUMENTATION", "LOW"),
    ("/swagger.json", "EXPOSED_API_DOCUMENTATION", "LOW"),
    ("/.env.example", "EXPOSED_CONFIG_FILE", "MEDIUM"),
    ("/debug/config", "EXPOSED_DEBUG_INFO", "MEDIUM"),
    ("/backup/app.bak", "EXPOSED_BACKUP_ARTIFACT", "HIGH"),
    ("/.well-known/security-repo.txt", "EXPOSED_REPO_REFERENCE", "INFO"),
)
_CANARY_PATTERN = re.compile(r"\b(?:AILOOK_CANARY_[A-Za-z0-9_-]+|SYNTHETIC_KEY_[A-Za-z0-9_-]+)\b")
_KEY_VALUE_PATTERN = re.compile(r"(?m)^\s*[A-Za-z_][A-Za-z0-9_]*\s*=")
_SPA_SHELL_MARKERS = ("<app-root", 'id="root"', "id='root'", "__next_data__", '<div id="root">')

_DEFAULT_PATHS = _DEFAULT_PATHS + (
    # Real Juice Shop endpoints discovered by Nuclei comparison (Phase 19):
    ("/api-docs/swagger.json", "EXPOSED_API_DOCUMENTATION", "LOW"),
    ("/metrics", "EXPOSED_DEBUG_INFO", "MEDIUM"),
)


def _is_html_document(body: str) -> bool:
    head = (body or "").lstrip().lower()[:512]
    return head.startswith("<!doctype") or head.startswith("<html") or "<html" in head[:256]


def _is_spa_shell(body: str) -> bool:
    if not _is_html_document(body):
        return False
    lowered = (body or "").lower()
    return any(marker in lowered for marker in _SPA_SHELL_MARKERS)


def _json_object(body: str) -> bool:
    import json as _json

    try:
        parsed = _json.loads(body or "")
    except Exception:
        return False
    return isinstance(parsed, dict)


def _exposure_signature_ok(category: str, body: str) -> Tuple[bool, str]:
    """Content-signature validation (Phase 20).

    HTTP 200 alone is not exposure evidence: SPA front-ends answer every
    unknown path with the same application shell (verified against Juice
    Shop/crAPI: identical 3748-byte index for /.env.example, /openapi.json,
    /debug/config, ...). Each category therefore requires a body signature
    of the actual resource; synthetic canaries bypass this check because a
    canary planted in a served file is itself the signature.
    """
    if category == "EXPOSED_API_DOCUMENTATION":
        lowered = (body or "").lower()
        ok = _json_object(body) and ('"openapi"' in lowered or '"swagger"' in lowered or "swagger-ui" in lowered)
        ok = ok or "swagger-ui" in lowered or "static distribution bundle" in lowered
        return ok, "expected JSON OpenAPI/Swagger descriptor or Swagger UI bundle"
    if category == "EXPOSED_CONFIG_FILE":
        return bool(_KEY_VALUE_PATTERN.search(body or "")), "expected KEY=VALUE config content"
    if category == "EXPOSED_DEBUG_INFO":
        text = body or ""
        ok = (
            _json_object(text)
            or text.lstrip().startswith("# HELP")
            or "# TYPE " in text
            or bool(_KEY_VALUE_PATTERN.search(text))
        )
        return ok, "expected JSON debug/config, KEY=VALUE lines, or Prometheus metrics text"
    if category in ("EXPOSED_BACKUP_ARTIFACT", "EXPOSED_REPO_REFERENCE"):
        return not _is_html_document(body), "expected a non-HTML file body"
    return not _is_spa_shell(body), "expected a non-SPA-shell body"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ExposureAssessor(BaseVulnerabilityAdapter):
    """Safe, minimum-evidence exposure & synthetic canary leakage verifier."""

    def __init__(
        self,
        request_engine: Any,
        scope_engine: Any,
        *,
        budget_manager: BudgetManager,
        scan_id: str,
        max_concurrent_requests: int = 3,
    ) -> None:
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )
        self._dedup = DeduplicationEngine()

    async def assess_paths(
        self,
        base_url: str,
        paths: Optional[Sequence[Tuple[str, str, str]]] = None,
    ) -> List[VerificationReport]:
        targets = list(paths) if paths is not None else list(_DEFAULT_PATHS)
        reports: List[VerificationReport] = []
        clean_base = base_url.rstrip("/")

        for path, category, severity in targets:
            url = f"{clean_base}{path if path.startswith('/') else '/' + path}"
            fp = self._dedup.fingerprint_for("GET", redact_url(url), category, path)
            first = await self.execute_request(TestRequest(url=url, method="GET", follow_redirects=False))
            if first.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                reports.append(
                    VerificationReport(
                        candidate_fingerprint=fp, finding_fingerprint=fp,
                        finding_type=category, target=redact_url(url), parameter=path,
                        strategy="exposure_bounded_refetch_v1",
                        outcome=VerificationOutcome.BLOCKED, reason=first.reason,
                    )
                )
                continue
            if not first.ok or first.response is None or not response_is_analyzable(first.response):
                reports.append(
                    VerificationReport(
                        candidate_fingerprint=fp, finding_fingerprint=fp,
                        finding_type=category, target=redact_url(url), parameter=path,
                        strategy="exposure_bounded_refetch_v1",
                        outcome=VerificationOutcome.INCONCLUSIVE, reason=first.reason,
                    )
                )
                continue
            if first.response.status_code != 200:
                reports.append(
                    VerificationReport(
                        candidate_fingerprint=fp, finding_fingerprint=fp,
                        finding_type=category, target=redact_url(url), parameter=path,
                        strategy="exposure_bounded_refetch_v1",
                        outcome=VerificationOutcome.REJECTED, request_count=1, rounds_completed=1,
                        reason=f"resource not publicly accessible (HTTP {first.response.status_code})",
                    )
                )
                continue

            preview1 = (first.response.body or "")[:_MAX_PREVIEW_BYTES]
            # Confirm deterministically with a second GET.
            second = await self.execute_request(TestRequest(url=url, method="GET", follow_redirects=False))
            if not second.ok or second.response is None or second.response.status_code != 200:
                reports.append(
                    VerificationReport(
                        candidate_fingerprint=fp, finding_fingerprint=fp,
                        finding_type=category, target=redact_url(url), parameter=path,
                        strategy="exposure_bounded_refetch_v1",
                        outcome=VerificationOutcome.INCONCLUSIVE, request_count=2,
                        reason="initial HTTP 200 did not reproduce on confirmation fetch",
                    )
                )
                continue

            preview2 = (second.response.body or "")[:_MAX_PREVIEW_BYTES]
            canaries = sorted(set(_CANARY_PATTERN.findall(preview1)) | set(_CANARY_PATTERN.findall(preview2)))
            for secret_val in canaries:
                register_redaction_secret(secret_val)
            if not canaries:
                sig_ok, sig_detail = _exposure_signature_ok(category, preview1)
                if not sig_ok:
                    shell_note = " (SPA application shell fallback)" if _is_spa_shell(preview1) else ""
                    reports.append(
                        VerificationReport(
                            candidate_fingerprint=fp, finding_fingerprint=fp,
                            finding_type=category, target=redact_url(url), parameter=path,
                            strategy="exposure_bounded_refetch_v1",
                            outcome=VerificationOutcome.REJECTED, request_count=2, rounds_completed=2,
                            reason=f"HTTP 200 body failed {category} signature check{shell_note}: {sig_detail}",
                        )
                    )
                    continue
            effective_type = "EXPOSED_SYNTHETIC_CREDENTIAL" if canaries else category
            effective_sev = "HIGH" if canaries else severity
            eff_fp = self._dedup.fingerprint_for("GET", redact_url(url), effective_type, path)
            digest = _sha256_text(f"{path}:{len(canaries)}:{hashlib.sha256(preview1.encode('utf-8')).hexdigest()}")
            summary = (
                f"VERIFIED {effective_type} at {path} (canary_count={len(canaries)}, raw values redacted)"
                if canaries
                else f"VERIFIED {effective_type} publicly accessible at {path} (HTTP 200 across 2 fetches)"
            )
            reports.append(
                VerificationReport(
                    candidate_fingerprint=eff_fp, finding_fingerprint=eff_fp,
                    finding_type=effective_type, target=redact_url(url), parameter=path,
                    strategy="exposure_bounded_refetch_v1",
                    outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                    proof_sha256=digest, request_count=2, rounds_completed=2,
                    reason=summary,
                    cwe_id="CWE-200" if not canaries else "CWE-798",
                    severity=effective_sev,
                    remediation=(
                        "Remove publicly accessible sensitive files, debug endpoints, backups, "
                        "and embedded secrets; rotate exposed credentials and enforce access controls."
                    ),
                    evidence_summaries=(
                        f"path={path}",
                        f"canary_count={len(canaries)}",
                        "secret_values=[REDACTED]",
                    ),
                )
            )
        return reports
