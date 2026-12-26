"""REST & GraphQL API Security deterministic verifiers (Phase 11).

All probes flow strictly through ``BaseVulnerabilityAdapter.execute_request``.
Covers:
* GRAPHQL_INTROSPECTION_EXPOSED (benign __schema query + negative control)
* MASS_ASSIGNMENT (operator-approved disposable write + independent GET proof)
* EXCESSIVE_DATA_EXPOSURE (sensitive key/synthetic canary exposure, redacted)
* MISSING_RATE_LIMITING (bounded <= 6 request observation)
"""
from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core_engine import DeduplicationEngine

from .approvals import ApprovalDecision, ApprovalGate, ApprovalLevel, ApprovalRequest
from .budget import BudgetManager
from .framework import AttemptStatus, BaseVulnerabilityAdapter, TestRequest, response_is_analyzable
from .redaction import redact_url
from .verification import VerificationOutcome, VerificationReport

from adapters.shared.ai.secrets import register_redaction_secret

_DEFAULT_SENSITIVE_KEYS = frozenset({
    "password_hash", "ssn", "api_key", "private_key", "secret_token", "internal_secret",
})


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _find_sensitive_keys(obj: Any, sensitive_keys: frozenset[str], path: str = "$") -> List[Tuple[str, str]]:
    hits: List[Tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            child = f"{path}.{k}"
            if kl in sensitive_keys and v not in (None, "", []):
                hits.append((child, str(v)))
            else:
                hits.extend(_find_sensitive_keys(v, sensitive_keys, child))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:10]):
            hits.extend(_find_sensitive_keys(item, sensitive_keys, f"{path}[{idx}]"))
    return hits


class APISecurityAdapter(BaseVulnerabilityAdapter):
    """Deterministic REST and GraphQL security assessment module."""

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

    async def verify_graphql_introspection(
        self,
        url: str,
        *,
        candidate_fp: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("POST", redact_url(url), "GRAPHQL_INTROSPECTION_EXPOSED", "__schema")
        cfp = candidate_fp or fp
        req_headers = {"Content-Type": "application/json", **(headers or {})}

        # Negative control: nonexistent root field must not return __schema.
        neg_out = await self.execute_request(
            TestRequest(
                url=url,
                method="POST",
                headers=req_headers,
                body=json.dumps({"query": "{ __ailook_nonexistent_control_field }"}),
                follow_redirects=False,
            )
        )
        if neg_out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="GRAPHQL_INTROSPECTION_EXPOSED", target=redact_url(url),
                parameter="__schema", method="POST", strategy="graphql_introspection_v1",
                outcome=VerificationOutcome.BLOCKED, request_count=1 if neg_out.response else 0,
                reason=neg_out.reason,
            )
        neg_has_schema = bool(
            neg_out.ok and neg_out.response and '"__schema"' in (neg_out.response.body or "")
        )
        if neg_has_schema:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="GRAPHQL_INTROSPECTION_EXPOSED", target=redact_url(url),
                parameter="__schema", method="POST", strategy="graphql_introspection_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=1,
                reason="negative control unexpectedly returned __schema",
            )

        # Benign introspection query.
        intro_out = await self.execute_request(
            TestRequest(
                url=url,
                method="POST",
                headers=req_headers,
                body=json.dumps({"query": "{ __schema { types { name } } }"}),
                follow_redirects=False,
            )
        )
        if intro_out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="GRAPHQL_INTROSPECTION_EXPOSED", target=redact_url(url),
                parameter="__schema", method="POST", strategy="graphql_introspection_v1",
                outcome=VerificationOutcome.BLOCKED, request_count=2 if intro_out.response else 1,
                reason=intro_out.reason,
            )
        if not intro_out.ok or intro_out.response is None or not response_is_analyzable(intro_out.response):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="GRAPHQL_INTROSPECTION_EXPOSED", target=redact_url(url),
                parameter="__schema", method="POST", strategy="graphql_introspection_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=2 if intro_out.response else 1,
                reason=intro_out.reason,
            )
        try:
            parsed = json.loads(intro_out.response.body)
        except ValueError:
            parsed = {}
        types = (((parsed.get("data") or {}).get("__schema") or {}).get("types")) or []
        if intro_out.response.status_code == 200 and isinstance(types, list) and types:
            digest = _sha256_text(json.dumps(types[:20], sort_keys=True))
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="GRAPHQL_INTROSPECTION_EXPOSED", target=redact_url(url),
                parameter="__schema", method="POST", strategy="graphql_introspection_v1",
                outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                proof_sha256=digest, request_count=2, rounds_completed=1,
                reason=f"VERIFIED GraphQL introspection exposed {len(types)} schema type(s); negative control clean",
                cwe_id="CWE-200", severity="MEDIUM",
                remediation="Disable GraphQL introspection in production environments.",
                evidence_summaries=(f"schema_types_count={len(types)}", f"schema_digest={digest}"),
            )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="GRAPHQL_INTROSPECTION_EXPOSED", target=redact_url(url),
            parameter="__schema", method="POST", strategy="graphql_introspection_v1",
            outcome=VerificationOutcome.REJECTED, request_count=2, rounds_completed=1,
            reason="GraphQL introspection disabled or returned no schema types",
        )

    async def verify_mass_assignment(
        self,
        *,
        update_url: str,
        read_url: str,
        disposable_field: str = "role",
        candidate_value: str = "admin",
        headers: Optional[Dict[str, str]] = None,
        candidate_fp: Optional[str] = None,
        asset_ids: Tuple[str, ...] = (),
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("POST", redact_url(update_url), "MASS_ASSIGNMENT", disposable_field)
        cfp = candidate_fp or fp
        decision, reason = self.approval_gate.check(
            ApprovalLevel.OPERATOR_REQUIRED,
            ApprovalRequest(
                scan_id=self.scan_id,
                tool_id="api.mass_assignment_disposable",
                worker_role="API_LOGIC_WORKER",
                asset_ids=asset_ids,
                rationale=f"Test disposable object field {disposable_field!r} persistence",
                estimated_requests=3,
            ),
        )
        if decision != ApprovalDecision.APPROVED:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="MASS_ASSIGNMENT", target=redact_url(update_url),
                parameter=disposable_field, method="POST", strategy="mass_assignment_disposable_v1",
                outcome=VerificationOutcome.BLOCKED, reason=reason,
            )

        req_headers = {"Content-Type": "application/json", **(headers or {})}
        nonce_field = f"ailook_ignored_{secrets.token_hex(4)}"
        write_out = await self.execute_request(
            TestRequest(
                url=update_url,
                method="POST",
                headers=req_headers,
                body=json.dumps({disposable_field: candidate_value, nonce_field: "control"}),
                follow_redirects=False,
            )
        )
        if not write_out.ok or write_out.response is None:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="MASS_ASSIGNMENT", target=redact_url(update_url),
                parameter=disposable_field, method="POST", strategy="mass_assignment_disposable_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=1 if write_out.response else 0,
                reason=write_out.reason,
            )
        read_out = await self.execute_request(
            TestRequest(url=read_url, method="GET", headers=headers or {}, follow_redirects=False)
        )
        if not read_out.ok or read_out.response is None:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="MASS_ASSIGNMENT", target=redact_url(update_url),
                parameter=disposable_field, method="POST", strategy="mass_assignment_disposable_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=2 if read_out.response else 1,
                reason=read_out.reason,
            )
        try:
            obj = json.loads(read_out.response.body)
        except ValueError:
            obj = {}
        persisted = obj.get(disposable_field) == candidate_value
        control_ignored = nonce_field not in obj
        if persisted and control_ignored:
            digest = _sha256_text(f"{disposable_field}={candidate_value}")
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="MASS_ASSIGNMENT", target=redact_url(update_url),
                parameter=disposable_field, method="POST", strategy="mass_assignment_disposable_v1",
                outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                proof_sha256=digest, request_count=2, rounds_completed=1,
                reason=f"VERIFIED mass assignment: {disposable_field!r} persisted while control field ignored",
                cwe_id="CWE-915", severity="HIGH",
                remediation="Use explicit allowlisted DTO schemas for all user-supplied update fields.",
            )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="MASS_ASSIGNMENT", target=redact_url(update_url),
            parameter=disposable_field, method="POST", strategy="mass_assignment_disposable_v1",
            outcome=VerificationOutcome.REJECTED, request_count=2, rounds_completed=1,
            reason=f"protected field {disposable_field!r} was not persisted by update endpoint",
        )

    async def verify_excessive_data_exposure(
        self,
        url: str,
        *,
        sensitive_keys: Sequence[str] = (),
        headers: Optional[Dict[str, str]] = None,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        fp = self._dedup.fingerprint_for("GET", redact_url(url), "EXCESSIVE_DATA_EXPOSURE", "response_json")
        cfp = candidate_fp or fp
        out = await self.execute_request(
            TestRequest(url=url, method="GET", headers=headers or {}, follow_redirects=False)
        )
        if out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="EXCESSIVE_DATA_EXPOSURE", target=redact_url(url),
                parameter="response_json", strategy="api_sensitive_key_exposure_v1",
                outcome=VerificationOutcome.BLOCKED, reason=out.reason,
            )
        if not out.ok or out.response is None or not response_is_analyzable(out.response):
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="EXCESSIVE_DATA_EXPOSURE", target=redact_url(url),
                parameter="response_json", strategy="api_sensitive_key_exposure_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, reason=out.reason,
            )
        try:
            data = json.loads(out.response.body)
        except ValueError:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="EXCESSIVE_DATA_EXPOSURE", target=redact_url(url),
                parameter="response_json", strategy="api_sensitive_key_exposure_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=1,
                reason="response is not valid JSON",
            )
        keys = frozenset(_DEFAULT_SENSITIVE_KEYS | {k.lower() for k in sensitive_keys})
        hits = _find_sensitive_keys(data, keys)
        if hits:
            for _path, raw_val in hits:
                if len(raw_val) >= 4:
                    register_redaction_secret(raw_val)
            paths = sorted({p for p, _ in hits})
            digest = _sha256_text("|".join(paths))
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="EXCESSIVE_DATA_EXPOSURE", target=redact_url(url),
                parameter=",".join(paths[:3]), strategy="api_sensitive_key_exposure_v1",
                outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                proof_sha256=digest, request_count=1, rounds_completed=1,
                reason=f"VERIFIED excessive data exposure: sensitive fields returned ({', '.join(paths[:4])}); values redacted",
                cwe_id="CWE-200", severity="MEDIUM",
                remediation="Return minimal response DTOs and strip internal or secret fields before serialization.",
                evidence_summaries=tuple(f"exposed_field={p} value=[REDACTED]" for p in paths[:6]),
            )
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="EXCESSIVE_DATA_EXPOSURE", target=redact_url(url),
            parameter="response_json", strategy="api_sensitive_key_exposure_v1",
            outcome=VerificationOutcome.REJECTED, request_count=1, rounds_completed=1,
            reason="no sensitive keys detected in JSON response",
        )

    async def verify_missing_rate_limit(
        self,
        url: str,
        *,
        method: str = "GET",
        burst_count: int = 5,
        headers: Optional[Dict[str, str]] = None,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        bounded = max(2, min(6, int(burst_count)))
        fp = self._dedup.fingerprint_for(method, redact_url(url), "MISSING_RATE_LIMITING", "endpoint")
        cfp = candidate_fp or fp
        saw_limit = False
        statuses: List[int] = []
        for _ in range(bounded):
            out = await self.execute_request(
                TestRequest(url=url, method=method, headers=headers or {}, follow_redirects=False)
            )
            if out.status == AttemptStatus.SCOPE_REJECTED:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="MISSING_RATE_LIMITING", target=redact_url(url),
                    parameter="endpoint", method=method, strategy="bounded_rate_limit_check_v1",
                    outcome=VerificationOutcome.BLOCKED, request_count=len(statuses), reason=out.reason,
                )
            if out.response is None:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="MISSING_RATE_LIMITING", target=redact_url(url),
                    parameter="endpoint", method=method, strategy="bounded_rate_limit_check_v1",
                    outcome=VerificationOutcome.INCONCLUSIVE, request_count=len(statuses), reason=out.reason,
                )
            statuses.append(out.response.status_code)
            hdrs_lower = {k.lower() for k in out.response.headers}
            if out.response.status_code == 429 or "retry-after" in hdrs_lower or any(
                h.startswith("x-ratelimit-") for h in hdrs_lower
            ):
                saw_limit = True
                break
        if saw_limit:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="MISSING_RATE_LIMITING", target=redact_url(url),
                parameter="endpoint", method=method, strategy="bounded_rate_limit_check_v1",
                outcome=VerificationOutcome.REJECTED, request_count=len(statuses), rounds_completed=1,
                reason=f"rate-limiting control observed within {len(statuses)} requests",
            )
        digest = _sha256_text(f"{url}:{statuses}")
        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="MISSING_RATE_LIMITING", target=redact_url(url),
            parameter="endpoint", method=method, strategy="bounded_rate_limit_check_v1",
            outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
            proof_sha256=digest, request_count=len(statuses), rounds_completed=1,
            reason=f"VERIFIED no 429 or rate-limit headers across {len(statuses)} bounded requests",
            cwe_id="CWE-770", severity="LOW",
            remediation="Enforce server-side or reverse-proxy rate limiting returning HTTP 429 and Retry-After.",
        )

    async def verify_graphql_authorization(
        self,
        url: str,
        *,
        query: str,
        expected_private_marker: str,
        privileged_headers: Dict[str, str],
        low_priv_headers: Optional[Dict[str, str]] = None,
        candidate_fp: Optional[str] = None,
    ) -> VerificationReport:
        """2-round differential check verifying GraphQL resolver authorization."""
        fp = self._dedup.fingerprint_for("POST", redact_url(url), "GRAPHQL_AUTHORIZATION_WEAKNESS", "query")
        cfp = candidate_fp or fp
        if not expected_private_marker:
            return VerificationReport(
                candidate_fingerprint=cfp, finding_fingerprint=fp,
                finding_type="GRAPHQL_AUTHORIZATION_WEAKNESS", target=redact_url(url),
                parameter="query", method="POST", strategy="graphql_authz_differential_v1",
                outcome=VerificationOutcome.INCONCLUSIVE,
                reason="expected_private_marker is required for deterministic GraphQL authz proof",
            )
        body = json.dumps({"query": query})
        priv_hdrs = {"Content-Type": "application/json", **privileged_headers}
        low_hdrs = {"Content-Type": "application/json", **(low_priv_headers or {})}
        req_count = 0
        leaked_rounds = 0

        for rnd in range(1, 3):
            priv_out = await self.execute_request(
                TestRequest(url=url, method="POST", headers=priv_hdrs, body=body, follow_redirects=False)
            )
            req_count += 1 if priv_out.response is not None else 0
            if priv_out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="GRAPHQL_AUTHORIZATION_WEAKNESS", target=redact_url(url),
                    parameter="query", method="POST", strategy="graphql_authz_differential_v1",
                    outcome=VerificationOutcome.BLOCKED, request_count=req_count, reason=priv_out.reason,
                )
            if not priv_out.ok or priv_out.response is None or expected_private_marker not in priv_out.response.body:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="GRAPHQL_AUTHORIZATION_WEAKNESS", target=redact_url(url),
                    parameter="query", method="POST", strategy="graphql_authz_differential_v1",
                    outcome=VerificationOutcome.INCONCLUSIVE, request_count=req_count,
                    reason=f"privileged GraphQL baseline did not return marker (round {rnd})",
                )

            low_out = await self.execute_request(
                TestRequest(url=url, method="POST", headers=low_hdrs, body=body, follow_redirects=False)
            )
            req_count += 1 if low_out.response is not None else 0
            if low_out.status in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="GRAPHQL_AUTHORIZATION_WEAKNESS", target=redact_url(url),
                    parameter="query", method="POST", strategy="graphql_authz_differential_v1",
                    outcome=VerificationOutcome.BLOCKED, request_count=req_count, reason=low_out.reason,
                )
            if not low_out.ok or low_out.response is None or not response_is_analyzable(low_out.response):
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="GRAPHQL_AUTHORIZATION_WEAKNESS", target=redact_url(url),
                    parameter="query", method="POST", strategy="graphql_authz_differential_v1",
                    outcome=VerificationOutcome.INCONCLUSIVE, request_count=req_count, reason=low_out.reason,
                )

            if low_out.response.status_code == 200 and expected_private_marker in low_out.response.body:
                leaked_rounds += 1
            else:
                return VerificationReport(
                    candidate_fingerprint=cfp, finding_fingerprint=fp,
                    finding_type="GRAPHQL_AUTHORIZATION_WEAKNESS", target=redact_url(url),
                    parameter="query", method="POST", strategy="graphql_authz_differential_v1",
                    outcome=VerificationOutcome.REJECTED, request_count=req_count, rounds_completed=rnd,
                    reason="GraphQL resolver denied unauthorized caller access to private marker",
                )

        return VerificationReport(
            candidate_fingerprint=cfp, finding_fingerprint=fp,
            finding_type="GRAPHQL_AUTHORIZATION_WEAKNESS", target=redact_url(url),
            parameter="query", method="POST", strategy="graphql_authz_differential_v1",
            outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
            proof_sha256=_sha256_text(f"gql_authz:{url}:{query}"),
            request_count=req_count, rounds_completed=leaked_rounds,
            reason=f"VERIFIED GraphQL authorization bypass across {leaked_rounds} interleaved rounds",
            cwe_id="CWE-862", severity="HIGH",
            remediation="Enforce server-side object and field authorization inside every GraphQL resolver.",
        )
