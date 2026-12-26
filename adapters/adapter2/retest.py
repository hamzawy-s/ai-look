"""Deterministic Retest Engine reusing Core fingerprints & lifecycle (Phase 12).

Strictly keeps Core's FindingsPipeline as the lifecycle authority:
* VERIFIED           -> raw PRESENT Finding (OPEN/CONFIRMED, or FIXED -> REOPENED)
* REJECTED           -> included in tested_fingerprints without raw Finding (ABSENT -> FIXED)
* INCONCLUSIVE/BLOCKED/ERROR -> excluded from tested_fingerprints (NOT_TESTED; preserves prior status)

Never moves Adapter 3 scheduling, regression notifications, or monitoring SDK
responsibilities into Adapter 2.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Set, Tuple

from core_engine import (
    Finding,
    FindingStatus,
    FindingsPipeline,
    ObservationStatus,
    Severity,
    normalize_scan_date,
)

from .verification import VerificationOutcome, VerificationReport


class RetestDisposition(str, Enum):
    PRESENT_CONFIRMED = "PRESENT_CONFIRMED"
    FIXED_VERIFIED = "FIXED_VERIFIED"
    REOPENED = "REOPENED"
    NOT_TESTED_UNCERTAIN = "NOT_TESTED_UNCERTAIN"


@dataclass(frozen=True)
class RetestRecord:
    finding_fingerprint: str
    prior_status: FindingStatus
    new_status: FindingStatus
    observation_status: ObservationStatus
    disposition: RetestDisposition
    prior_evidence_sha256: Optional[str]
    new_evidence_sha256: Optional[str]
    evidence_changed: bool
    verification_outcome: VerificationOutcome
    reason: str


@dataclass(frozen=True)
class RetestSuiteResult:
    project_id: str
    scan_id: str
    scan_date: str
    records: Tuple[RetestRecord, ...]
    findings: List[Finding]
    present_count: int
    fixed_count: int
    reopened_count: int
    uncertain_count: int


def _evidence_digest(items: Sequence[str]) -> str:
    payload = json.dumps(list(items), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


RetestRunner = Callable[[Finding], Awaitable[VerificationReport]]


class RetestEngine:
    """Re-executes deterministic verification contracts for historical findings."""

    def __init__(self, pipeline: FindingsPipeline) -> None:
        self.pipeline = pipeline

    async def retest_project(
        self,
        *,
        project_id: str,
        scan_id: str,
        scan_date: str,
        runners: Dict[str, RetestRunner],
        default_runner: Optional[RetestRunner] = None,
    ) -> RetestSuiteResult:
        await self.pipeline.db_manager.connect()
        norm_date = normalize_scan_date(scan_date)
        prior_findings = await self.pipeline.db_manager.get_active_findings(project_id)

        raw_present: List[Finding] = []
        tested_fingerprints: Set[str] = set()
        report_by_fp: Dict[str, Tuple[Finding, VerificationReport]] = {}

        for finding in prior_findings:
            fp = finding.fingerprint or self.pipeline.dedup_engine.generate_fingerprint(finding)
            runner = runners.get(fp) or runners.get(finding.type.upper()) or default_runner
            if runner is None:
                continue
            report = await runner(finding)
            report_by_fp[fp] = (finding, report)
            if report.finding_fingerprint != fp:
                # Identity mismatch must fail safe to NOT_TESTED (never fix unrelated finding).
                continue
            if (
                report.outcome == VerificationOutcome.VERIFIED
                and report.is_deterministic_proof
                and report.proof_sha256
            ):
                tested_fingerprints.add(fp)
                updated = finding.model_copy(deep=True)
                updated.fingerprint = fp
                updated.observation_status = ObservationStatus.PRESENT
                updated.source = report.strategy
                updated.evidence = [report.reason, *report.evidence_summaries[:6]]
                raw_present.append(updated)
            elif report.outcome == VerificationOutcome.REJECTED:
                # Deterministic negative control authorizes ABSENT -> FIXED in Core.
                tested_fingerprints.add(fp)
            else:
                # INCONCLUSIVE / BLOCKED / ERROR must NOT enter tested_fingerprints.
                pass

        processed = await self.pipeline.process(
            project_id=project_id,
            scan_id=scan_id,
            scan_date=norm_date,
            tested_fingerprints=tested_fingerprints,
            raw_findings=raw_present,
        )
        processed_by_fp = {f.fingerprint: f for f in processed if f.fingerprint}

        records: List[RetestRecord] = []
        present_cnt = fixed_cnt = reopened_cnt = uncertain_cnt = 0
        for fp, (prior, report) in report_by_fp.items():
            after = processed_by_fp.get(fp, prior)
            prior_sha = _evidence_digest(prior.evidence)
            new_sha = report.proof_sha256 or _evidence_digest(after.evidence)
            if after.observation_status == ObservationStatus.PRESENT:
                if prior.status == FindingStatus.FIXED and after.status == FindingStatus.REOPENED:
                    disp = RetestDisposition.REOPENED
                    reopened_cnt += 1
                else:
                    disp = RetestDisposition.PRESENT_CONFIRMED
                    present_cnt += 1
            elif after.observation_status == ObservationStatus.ABSENT:
                disp = RetestDisposition.FIXED_VERIFIED
                fixed_cnt += 1
            else:
                disp = RetestDisposition.NOT_TESTED_UNCERTAIN
                uncertain_cnt += 1
            records.append(
                RetestRecord(
                    finding_fingerprint=fp,
                    prior_status=prior.status,
                    new_status=after.status,
                    observation_status=after.observation_status,
                    disposition=disp,
                    prior_evidence_sha256=prior_sha,
                    new_evidence_sha256=new_sha,
                    evidence_changed=(prior_sha != new_sha),
                    verification_outcome=report.outcome,
                    reason=report.reason,
                )
            )

        return RetestSuiteResult(
            project_id=project_id,
            scan_id=scan_id,
            scan_date=norm_date,
            records=tuple(records),
            findings=processed,
            present_count=present_cnt,
            fixed_count=fixed_cnt,
            reopened_count=reopened_cnt,
            uncertain_count=uncertain_cnt,
        )


def build_default_retest_runners(
    request_engine: Any,
    scope_engine: Any,
    *,
    budget_manager: Any,
    scan_id: str,
    enable_lab_fixtures: bool = False,
    seed_parameter_values: Optional[Dict[str, str]] = None,
) -> Dict[str, RetestRunner]:
    """Build real deterministic RetestRunner callbacks for all supported families."""
    from .api_security import APISecurityAdapter
    from .app_logic import AppLogicAdapter
    from .cmd_verification import CommandInjectionVerifier
    from .exposure_assessor import ExposureAssessor
    from .fixture_verifiers import FixtureGatedVerifiers
    from .framework import DetectionCandidate
    from .models import TestOutcome
    from .sqli_verification import SQLiVerificationOutcome, SQLiVerifier
    from .verification import VerificationOutcome, VerificationReport
    from .xss import XSSDetector
    from .xss_contexts import ExtendedXSSVerifier
    from .xss_verification import XSSVerificationOutcome, XSSVerifier

    seeds = dict(seed_parameter_values or {})
    api = APISecurityAdapter(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id)
    logic = AppLogicAdapter(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id)
    exposure = ExposureAssessor(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id)
    ext_xss = ExtendedXSSVerifier(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id)
    fixtures = FixtureGatedVerifiers(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id, allow_lab_fixtures=enable_lab_fixtures)
    cmdi_v = CommandInjectionVerifier(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id, allow_lab_cmdi=enable_lab_fixtures)
    sqli_v = SQLiVerifier(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id)
    xss_det = XSSDetector(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id)
    xss_v = XSSVerifier(request_engine, scope_engine, budget_manager=budget_manager, scan_id=scan_id)

    async def _retest_sqli(f: Finding) -> VerificationReport:
        orig = seeds.get(f.parameter, "1")
        cand = DetectionCandidate("SQL_INJECTION", f.target, f.parameter, f.method or "GET", "boolean-differential-retest", f.confidence, (), "retest", "boolean")
        rep = await sqli_v.verify(cand, orig)
        out = {
            SQLiVerificationOutcome.VERIFIED: VerificationOutcome.VERIFIED,
            SQLiVerificationOutcome.NOT_CONFIRMED: VerificationOutcome.REJECTED,
        }.get(rep.outcome, VerificationOutcome.INCONCLUSIVE)
        return VerificationReport(
            candidate_fingerprint=rep.candidate_fingerprint or f.fingerprint or f.id,
            finding_fingerprint=f.fingerprint or rep.finding_fingerprint,
            finding_type="SQL_INJECTION", target=f.target, parameter=f.parameter,
            method=f.method or "GET", strategy=rep.strategy, outcome=out,
            is_deterministic_proof=(out == VerificationOutcome.VERIFIED),
            proof_sha256=rep.finding_fingerprint if out == VerificationOutcome.VERIFIED else None,
            request_count=rep.request_count, rounds_completed=rep.completed_repetitions,
            reason=rep.reason, cwe_id="CWE-89", severity=f.severity.value,
        )

    async def _retest_xss(f: Finding) -> VerificationReport:
        scan_res = await xss_det.scan_parameter_safe(f.target, f.parameter)
        if not scan_res.candidates:
            reason = scan_res.reason or "xss retest screen"
            if "the inert marker was not reflected" in reason:
                out = VerificationOutcome.REJECTED
            elif scan_res.coverage_outcome == TestOutcome.BLOCKED:
                out = VerificationOutcome.BLOCKED
            elif scan_res.coverage_outcome == TestOutcome.ERROR:
                out = VerificationOutcome.ERROR
            else:
                out = VerificationOutcome.INCONCLUSIVE
            return VerificationReport(
                candidate_fingerprint=f.fingerprint or f.id,
                finding_fingerprint=f.fingerprint or f.id,
                finding_type="XSS",
                target=f.target,
                parameter=f.parameter,
                method=f.method or "GET",
                strategy="reflected_html_body_script_v1",
                outcome=out,
                is_deterministic_proof=False,
                proof_sha256=None,
                request_count=1,
                rounds_completed=1 if out == VerificationOutcome.REJECTED else 0,
                reason=reason,
                cwe_id="CWE-79",
                severity=f.severity.value,
            )
        rep = await xss_v.verify(scan_res.candidates[0])
        if rep.outcome == XSSVerificationOutcome.VERIFIED:
            out = VerificationOutcome.VERIFIED
        elif rep.outcome == XSSVerificationOutcome.NOT_VERIFIED and rep.browser_started and rep.request_telemetry_complete:
            out = VerificationOutcome.REJECTED
        elif rep.outcome == XSSVerificationOutcome.BLOCKED:
            out = VerificationOutcome.BLOCKED
        elif rep.outcome == XSSVerificationOutcome.ERROR:
            out = VerificationOutcome.ERROR
        else:
            out = VerificationOutcome.INCONCLUSIVE
        return VerificationReport(
            candidate_fingerprint=rep.candidate_fingerprint or f.fingerprint or f.id,
            finding_fingerprint=f.fingerprint or rep.finding_fingerprint,
            finding_type="XSS", target=f.target, parameter=f.parameter,
            method=f.method or "GET", strategy=rep.strategy, outcome=out,
            is_deterministic_proof=(out == VerificationOutcome.VERIFIED),
            proof_sha256=rep.proof_token_sha256,
            request_count=1 + rep.request_count,
            rounds_completed=1 if out in (VerificationOutcome.VERIFIED, VerificationOutcome.REJECTED) else 0,
            reason=rep.reason, cwe_id="CWE-79", severity=f.severity.value,
        )

    async def _retest_cmdi(f: Finding) -> VerificationReport:
        loc = "QUERY" if (f.method or "GET").upper() == "GET" else "FORM"
        orig = seeds.get(f.parameter, "127.0.0.1")
        cand = DetectionCandidate("COMMAND_INJECTION", f.target, f.parameter, f.method or "GET", "split-nonce-printf-semicolon-v1", f.confidence, (), "retest", "2-round")
        return (await cmdi_v.verify(cand, orig, parameter_location=loc)).to_verification_report()

    async def _retest_exposure(f: Finding) -> VerificationReport:
        from urllib.parse import urlsplit
        parts = urlsplit(f.target)
        base = f"{parts.scheme}://{parts.netloc}"
        reps = await exposure.assess_paths(base, paths=[(parts.path or "/", f.type, f.severity.value)])
        rep = reps[0]
        if rep.finding_fingerprint != f.fingerprint:
            return rep.model_copy(update={"finding_fingerprint": f.fingerprint or rep.finding_fingerprint})
        return rep

    async def _retest_ext_xss(f: Finding) -> VerificationReport:
        return await ext_xss.verify_reflected_or_dom(
            context_kind=f.type, target_url=f.target, parameter=f.parameter,
            candidate_fp=f.fingerprint or f.id,
        )

    return {
        "SQL_INJECTION": _retest_sqli,
        "XSS": _retest_xss,
        "DOM_XSS": _retest_ext_xss,
        "XSS_REFLECTED_ATTRIBUTE": _retest_ext_xss,
        "XSS_REFLECTED_JS_STRING": _retest_ext_xss,
        "COMMAND_INJECTION": _retest_cmdi,
        "OPEN_REDIRECT": lambda f: logic.verify_open_redirect(f.target, f.parameter),
        "CORS_MISCONFIGURATION": lambda f: logic.verify_cors(f.target),
        "CSRF_MISSING_PROTECTION": lambda f: logic.verify_csrf(f.target),
        "SECURITY_MISCONFIGURATION": lambda f: logic.verify_security_misconfiguration(f.target),
        "GRAPHQL_INTROSPECTION_EXPOSED": lambda f: api.verify_graphql_introspection(f.target),
        "EXCESSIVE_DATA_EXPOSURE": lambda f: api.verify_excessive_data_exposure(f.target),
        "MISSING_RATE_LIMITING": lambda f: api.verify_missing_rate_limit(f.target),
        "WEBSOCKET_ORIGIN_MISCONFIGURATION": lambda f: logic.verify_websocket_origin(f.target),
        "EXPOSED_API_DOCUMENTATION": _retest_exposure,
        "EXPOSED_CONFIG_FILE": _retest_exposure,
        "EXPOSED_DEBUG_INFO": _retest_exposure,
        "EXPOSED_BACKUP_ARTIFACT": _retest_exposure,
        "EXPOSED_REPO_REFERENCE": _retest_exposure,
        "EXPOSED_SYNTHETIC_CREDENTIAL": _retest_exposure,
        "SSRF": lambda f: fixtures.verify_ssrf_lab_fixture(f.target, f.parameter),
        "LOCAL_FILE_INCLUSION": lambda f: fixtures.verify_lfi_lab_fixture(f.target, f.parameter, sentinel_filename="sentinel_test.txt", sentinel_token=seeds.get(f.parameter, "AILOOK_LFI")),
        "PATH_TRAVERSAL": lambda f: fixtures.verify_path_traversal_lab_fixture(f.target, f.parameter, sentinel_token=seeds.get(f.parameter, "AILOOK_TRAV")),
    }
