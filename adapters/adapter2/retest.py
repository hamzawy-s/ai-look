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
