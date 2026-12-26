"""Bridge adapter results to coverage, the existing Core pipeline, and reports."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from core_engine import Finding, FindingStatus, ObservationStatus, Severity

from .assets import (
    AssetInventory,
    AssetRecord,
    AssetScopeStatus,
    DiscoverySource,
    SurfaceDiscoveryResult,
    TargetSurfaceDiscoveryAdapter,
)
from .cmd import CommandInjectionDetector
from .cmd_verification import (
    CommandInjectionVerificationOutcome,
    CommandInjectionVerificationReport,
    CommandInjectionVerifier,
)
from .coverage import CoverageCollector
from .taxonomy import is_cmdi_finding_type
from .framework import AdapterScanResult, DetectionCandidate, aggregate_coverage
from .ledger import (
    EdgeRelation,
    ExplorationLedger,
    GoalStatus,
    HypothesisStatus,
    IntentStatus,
    LedgerNode,
)
from .models import AdapterContext, CoverageRecord, TestOutcome
from .redaction import redact_url, sanitize_snippet
from .session import AssessmentLedgerStore, AssessmentSession
from .sqli import SQLiDetector
from .sqli_verification import (
    SQLiVerificationOutcome,
    SQLiVerificationReport,
    SQLiVerifier,
    candidate_fingerprint,
    classify_original_value,
    is_sqli_finding_type,
    is_supported_parameter_name,
)
from .verification import VerificationOutcome, VerificationReport
from .xss import XSSDetector
from .xss_verification import (
    XSSVerificationOutcome,
    XSSVerificationReport,
    XSSVerifier,
    is_xss_finding_type,
    is_supported_xss_parameter_name,
)


@dataclass
class AssessmentResult:
    project_id: str
    scan_id: str
    target: str
    findings: List[Finding] = field(default_factory=list)
    candidates: List[DetectionCandidate] = field(default_factory=list)
    coverage_records: List[CoverageRecord] = field(default_factory=list)
    verification_reports: List[SQLiVerificationReport] = field(default_factory=list)
    coverage_outcome: TestOutcome = TestOutcome.SKIPPED
    reason: str = ""
    xss_verification_reports: List[XSSVerificationReport] = field(default_factory=list)
    generic_verification_reports: List[VerificationReport] = field(default_factory=list)
    assets: List[AssetRecord] = field(default_factory=list)
    exploration_ledger: Dict[str, Any] = field(default_factory=dict)

    @property
    def evidence_count(self) -> int:
        """Count reportable candidate and confirmed-finding evidence items."""
        candidate_evidence = sum(len(candidate.evidence) for candidate in self.candidates)
        finding_evidence = sum(len(finding.evidence) for finding in self.findings)
        return candidate_evidence + finding_evidence


class AssessmentOrchestrator:
    """Accumulate adapter observations and send only Core Findings to Core."""

    def __init__(
        self,
        context: AdapterContext,
        findings_pipeline,
        reporter=None,
        *,
        session: Optional[AssessmentSession] = None,
        ledger_store: Optional[AssessmentLedgerStore] = None,
    ):
        if not isinstance(context.coverage, CoverageCollector):
            raise TypeError("AssessmentOrchestrator requires the shared CoverageCollector")
        if context.coverage.scan_id != context.scan_id:
            raise ValueError("CoverageCollector scan_id does not match AdapterContext")
        if not context.scan_id or not context.project_id or not context.target_url:
            raise ValueError("assessment context requires project, scan, and target identity")
        self.context = context
        self.pipeline = findings_pipeline
        self.reporter = reporter
        self.session = session or AssessmentSession.from_context(context)
        self.ledger_store = ledger_store
        self._raw_findings: Dict[str, Finding] = {}
        self._candidates: Dict[Tuple[str, str, str, str, str], DetectionCandidate] = {}
        self._verification_reports: Dict[str, SQLiVerificationReport] = {}
        self._xss_verification_reports: Dict[str, XSSVerificationReport] = {}
        self._generic_verification_reports: Dict[str, VerificationReport] = {}
        self._outcomes: List[TestOutcome] = []
        self._reasons: List[str] = []
        self._finalized = False

    @property
    def asset_inventory(self) -> AssetInventory:
        return self.session.assets

    @property
    def ledger(self) -> ExplorationLedger:
        return self.session.ledger

    def _register_asset_anchor(
        self,
        target_url: str,
        *,
        method: str = "GET",
        parameter: str = "",
        parameter_location: str = "QUERY",
        pinned_ip: Optional[str] = None,
        discovery_source: DiscoverySource = DiscoverySource.ADAPTER_OBSERVATION,
        provenance: str = "",
    ) -> Tuple[Optional[str], List[str]]:
        try:
            if parameter:
                rec = self.asset_inventory.register_parameter(
                    target_url,
                    parameter,
                    method=method,
                    parameter_location=parameter_location,
                    discovery_source=discovery_source,
                    provenance=provenance,
                    pinned_ip=pinned_ip,
                )
            else:
                rec = self.asset_inventory.register_url_hierarchy(
                    target_url,
                    method=method,
                    discovery_source=discovery_source,
                    provenance=provenance,
                    pinned_ip=pinned_ip,
                )
        except ValueError:
            return None, []
        return rec.asset_id, [rec.asset_id]

    def _attach_coverage_to_asset(
        self,
        asset_id: Optional[str],
        *,
        method: str,
        target: str,
        finding_type: str,
        parameter: str,
    ) -> None:
        if not asset_id or self.context.dedup_engine is None:
            return
        fp = self.context.dedup_engine.fingerprint_for(method, target, finding_type, parameter)
        self.asset_inventory.attach_coverage_fingerprint(asset_id, fp)

    def _extract_pinned_ip_from_candidate(self, candidate: DetectionCandidate) -> Optional[str]:
        for item in candidate.evidence:
            if getattr(item, "pinned_ip", None):
                return item.pinned_ip
        return None

    async def discover_surface(
        self,
        adapter: TargetSurfaceDiscoveryAdapter,
        seed_urls: Optional[Sequence[str]] = None,
    ) -> SurfaceDiscoveryResult:
        """Run bounded, scope-enforced surface discovery into AssetInventory & ledger."""
        if self._finalized:
            raise RuntimeError("assessment has already been finalized")
        if not isinstance(adapter, TargetSurfaceDiscoveryAdapter):
            raise TypeError("adapter must be a TargetSurfaceDiscoveryAdapter")
        if adapter.request_engine is not self.context.request_engine:
            raise ValueError("discovery adapter must reuse the assessment RequestEngine")
        if adapter.scope_engine is not self.context.scope_engine:
            raise ValueError("discovery adapter must reuse the assessment ScopeEngine")
        if self.context.budget_manager is None or adapter.budget_manager is not self.context.budget_manager:
            raise ValueError("discovery adapter must reuse the assessment BudgetManager")
        if adapter.scan_id != self.context.scan_id:
            raise ValueError("discovery adapter scan_id must match the assessment")

        urls = list(seed_urls) if seed_urls is not None else [self.context.target_url]
        authorized_seed_ids: List[str] = []
        for url in urls:
            asset_id, _ = self._register_asset_anchor(
                url, method="GET", discovery_source=DiscoverySource.TARGET_SEED,
                provenance="surface discovery seed",
            )
            if asset_id:
                rec = self.asset_inventory.get(asset_id)
                if rec is not None and rec.scope_status == AssetScopeStatus.AUTHORIZED:
                    authorized_seed_ids.append(asset_id)

        intent_node: Optional[LedgerNode] = None
        claim_token = ""
        worker_id = "surface-discovery"
        if authorized_seed_ids:
            intent_node = self.ledger.create_intent(
                title="Bounded surface discovery",
                rationale="Fetch authorized seed URLs and extract endpoints, forms, parameters, and auth surfaces",
                capability="surface_discovery.discover",
                asset_ids=authorized_seed_ids,
                parent_node_id=self.session.root_goal_id,
                budget_cost_estimate=len(urls),
            )
            intent_node, claim_token = self.ledger.claim_intent(intent_node.node_id, worker_id)
            self.ledger.start_intent(intent_node.node_id, worker_id, claim_token)

        discovery_result = await adapter.discover(urls, self.asset_inventory)
        self._outcomes.append(discovery_result.coverage_outcome)
        if discovery_result.reason:
            self._reasons.append(f"SURFACE_DISCOVERY: {discovery_result.reason}")

        obs_anchors = authorized_seed_ids or (
            [self.session.target_endpoint_asset_id] if self.session.target_endpoint_asset_id else []
        )
        self.ledger.record_observation(
            title="Surface discovery completed",
            summary=discovery_result.reason,
            source="TargetSurfaceDiscoveryAdapter",
            asset_ids=obs_anchors,
            intent_id=intent_node.node_id if intent_node else None,
            payload={
                "requests_sent": discovery_result.requests_sent,
                "discovered_count": len(discovery_result.discovered_asset_ids),
                "out_of_scope_count": len(discovery_result.out_of_scope_urls_seen),
            },
        )
        if intent_node is not None:
            if discovery_result.coverage_outcome == TestOutcome.ERROR:
                self.ledger.fail_intent(
                    intent_node.node_id, worker_id, claim_token,
                    status=IntentStatus.FAILED,
                    reason=discovery_result.reason,
                    budget_spent=discovery_result.requests_sent,
                )
            elif discovery_result.coverage_outcome == TestOutcome.BLOCKED:
                self.ledger.fail_intent(
                    intent_node.node_id, worker_id, claim_token,
                    status=IntentStatus.BLOCKED,
                    reason=discovery_result.reason,
                    budget_spent=discovery_result.requests_sent,
                )
            else:
                self.ledger.complete_intent(
                    intent_node.node_id, worker_id, claim_token,
                    budget_spent=discovery_result.requests_sent,
                    summary=discovery_result.reason,
                )
        self.context.coverage.record(
            input_id="surface",
            test_family="SURFACE_DISCOVERY",
            outcome=discovery_result.coverage_outcome,
            target=self.context.target_url,
            finding_type="SURFACE_DISCOVERY",
            parameter="",
            method="GET",
            parameter_location="PATH",
            evidence=[discovery_result.reason] if discovery_result.reason else [],
            reason=discovery_result.reason,
        )
        self._attach_coverage_to_asset(
            self.session.target_endpoint_asset_id,
            method="GET",
            target=self.context.target_url,
            finding_type="SURFACE_DISCOVERY",
            parameter="",
        )
        return discovery_result

    def add_result(
        self,
        adapter_name: str,
        result: AdapterScanResult,
        *,
        target: Optional[str] = None,
        finding_type: Optional[str] = None,
        parameter: str = "",
        method: str = "GET",
        test_family: Optional[str] = None,
        input_id: Optional[str] = None,
        parameter_location: str = "QUERY",
    ) -> None:
        if self._finalized:
            raise RuntimeError("assessment has already been finalized")
        if not adapter_name:
            raise ValueError("adapter_name must be non-empty")
        if not isinstance(result, AdapterScanResult):
            raise TypeError("result must be an AdapterScanResult")
        if not isinstance(result.coverage_outcome, TestOutcome):
            raise TypeError("coverage_outcome must be TestOutcome")
        destination = target or self.context.target_url
        family = test_family or adapter_name.upper()
        result_outcome = result.coverage_outcome
        if result.findings and result_outcome == TestOutcome.ABSENT:
            result_outcome = TestOutcome.PRESENT
        if result.candidates and result_outcome == TestOutcome.ABSENT:
            result_outcome = TestOutcome.INCONCLUSIVE
        self._outcomes.append(result_outcome)
        if result.reason:
            self._reasons.append(f"{adapter_name}: {result.reason}")

        identities = set()
        for finding in result.findings:
            if not isinstance(finding, Finding):
                raise TypeError("AdapterScanResult.findings may contain only Core Finding values")
            if finding.observation_status.value != "PRESENT":
                raise ValueError("adapters may submit only confirmed PRESENT Core Findings")
            if is_sqli_finding_type(finding.type):
                raise ValueError(
                    "SQLi Findings must be promoted by assess_sqli after a matching VERIFIED report"
                )
            if is_xss_finding_type(finding.type):
                raise ValueError(
                    "XSS Findings must be promoted by assess_xss after a matching VERIFIED report"
                )
            if is_cmdi_finding_type(finding.type):
                raise ValueError(
                    "COMMAND_INJECTION Findings must be promoted by assess_cmdi after a matching CONFIRMED report"
                )
            fingerprint = self.context.dedup_engine.generate_fingerprint(finding)
            finding.fingerprint = fingerprint
            self._raw_findings.setdefault(fingerprint, finding)
            f_method = finding.method or method
            identities.add((finding.type, finding.target, finding.parameter, f_method))
            asset_id, anchors = self._register_asset_anchor(
                finding.target, method=f_method, parameter=finding.parameter,
                parameter_location=parameter_location,
                provenance=f"{adapter_name} confirmed finding",
            )
            self._attach_coverage_to_asset(
                asset_id, method=f_method, target=finding.target,
                finding_type=finding.type, parameter=finding.parameter,
            )
            _art, ev_node = self.ledger.record_evidence(
                kind="ADAPTER_FINDING_EVIDENCE",
                summary="; ".join(finding.evidence[:4]) or result.reason or finding.type,
                source=finding.source or adapter_name,
                is_deterministic_proof=True,
                asset_ids=anchors,
                finding_fingerprint=fingerprint,
                request_method=f_method,
                request_url=finding.target,
            )
            self.ledger.record_confirmed_finding(
                finding,
                asset_ids=anchors,
                proof_evidence_node_id=ev_node.node_id,
            )

        for candidate in result.candidates:
            if not isinstance(candidate, DetectionCandidate):
                raise TypeError("AdapterScanResult.candidates may contain only DetectionCandidate values")
            key = self._candidate_key(candidate)
            report = self._verification_reports.get(candidate_fingerprint(candidate))
            if report is not None and report.outcome == SQLiVerificationOutcome.VERIFIED:
                continue
            xss_report = self._xss_verification_reports.get(candidate_fingerprint(candidate))
            if xss_report is not None and xss_report.outcome == XSSVerificationOutcome.VERIFIED:
                continue
            candidate = self._store_candidate(candidate)
            identities.add((candidate.finding_type, candidate.target,
                            candidate.parameter, candidate.method))
            asset_id, anchors = self._register_asset_anchor(
                candidate.target, method=candidate.method, parameter=candidate.parameter,
                parameter_location=parameter_location,
                pinned_ip=self._extract_pinned_ip_from_candidate(candidate),
                provenance=f"{adapter_name} candidate",
            )
            if anchors:
                hyp_node = self.ledger.create_hypothesis(
                    title=f"{candidate.finding_type} on {candidate.parameter or candidate.target}",
                    rationale=candidate.reason,
                    vuln_class=candidate.finding_type,
                    asset_ids=anchors,
                    parameter=candidate.parameter,
                    method=candidate.method,
                    parent_node_id=self.session.root_goal_id,
                    confidence=candidate.confidence,
                )
                ev_node_ids: List[str] = []
                if candidate.evidence:
                    first_ev = candidate.evidence[0]
                    _art, ev_node = self.ledger.record_evidence(
                        kind="CANDIDATE_SIGNAL",
                        summary=f"{first_ev.matched_signature}: {first_ev.response_body_snippet}",
                        source=adapter_name,
                        is_deterministic_proof=False,
                        asset_ids=anchors,
                        hypothesis_id=hyp_node.node_id,
                        candidate_fingerprint_value=candidate_fingerprint(candidate),
                        request_method=first_ev.request_method,
                        request_url=first_ev.request_url,
                        response_status=first_ev.response_status,
                        matched_signature=first_ev.matched_signature,
                        elapsed_ms=first_ev.elapsed_ms,
                    )
                    ev_node_ids.append(ev_node.node_id)
                self.ledger.record_candidate(
                    candidate,
                    asset_ids=anchors,
                    hypothesis_id=hyp_node.node_id,
                    evidence_node_ids=ev_node_ids,
                )

        if not identities:
            identities.add((finding_type or adapter_name.upper(), destination, parameter, method))
        for type_name, item_target, item_parameter, item_method in identities:
            self.context.coverage.record(
                input_id=input_id or item_parameter or adapter_name,
                test_family=family,
                outcome=result_outcome,
                target=item_target,
                finding_type=type_name,
                parameter=item_parameter,
                method=item_method,
                parameter_location=parameter_location,
                evidence=[result.reason] if result.reason else [],
                reason=result.reason,
            )
            cov_asset_id, _ = self._register_asset_anchor(
                item_target, method=item_method, parameter=item_parameter,
                parameter_location=parameter_location,
                provenance=f"{adapter_name} coverage",
            )
            self._attach_coverage_to_asset(
                cov_asset_id, method=item_method, target=item_target,
                finding_type=type_name, parameter=item_parameter,
            )

    @staticmethod
    def _candidate_key(candidate: DetectionCandidate) -> Tuple[str, str, str, str, str]:
        return (
            candidate.finding_type.strip().upper(),
            candidate.target,
            candidate.parameter,
            candidate.method.upper(),
            candidate.technique.lower(),
        )

    def _store_candidate(self, candidate: DetectionCandidate) -> DetectionCandidate:
        """Deduplicate candidates without merging different identities."""
        key = self._candidate_key(candidate)
        existing = self._candidates.get(key)
        if existing is None:
            self._candidates[key] = candidate
            return candidate
        evidence_by_key = {
            (item.request_url, item.request_method, item.response_status,
             item.matched_signature, item.elapsed_ms): item
            for item in (*existing.evidence, *candidate.evidence)
        }
        merged = DetectionCandidate(
            candidate.finding_type,
            candidate.target,
            candidate.parameter,
            candidate.method,
            candidate.technique,
            max(existing.confidence, candidate.confidence),
            tuple(evidence_by_key.values()),
            candidate.reason,
            candidate.verification_required,
        )
        self._candidates[key] = merged
        return merged

    def _record_sqli_coverage(
        self,
        *,
        parameter: str,
        outcome: TestOutcome,
        reason: str,
        family: str,
    ) -> None:
        self.context.coverage.record(
            input_id=parameter or "SQLI",
            test_family=family,
            outcome=outcome,
            target=self.context.target_url,
            finding_type="SQL_INJECTION",
            parameter=parameter,
            method="GET",
            parameter_location="QUERY",
            evidence=[reason] if reason else [],
            reason=reason,
        )

    def _input_report(
        self,
        parameter: str,
        outcome: SQLiVerificationOutcome,
        reason: str,
    ) -> SQLiVerificationReport:
        fingerprint = self.context.dedup_engine.fingerprint_for(
            "GET", self.context.target_url, "SQL_INJECTION", parameter
        )
        return SQLiVerificationReport(
            candidate_fingerprint=None,
            finding_fingerprint=fingerprint,
            finding_type="SQL_INJECTION",
            target=redact_url(self.context.target_url),
            parameter=parameter,
            method="GET",
            technique="not_run",
            strategy="repeated_boolean_differential_v1",
            context=None,
            outcome=outcome,
            planned_repetitions=3,
            completed_repetitions=0,
            request_count=0,
            baseline_matches_true=None,
            false_differs=None,
            samples=(),
            reason=reason,
            additional_verification_requirements="a supported original value and authorized HTTP endpoint are required",
        )

    async def assess_sqli(
        self,
        detector: SQLiDetector,
        parameters: Mapping[str, str],
    ) -> List[SQLiVerificationReport]:
        """Run safe SQLi detection, verify its candidates, and gate promotion.

        Callers explicitly invoke this method because Phase 4 has no automatic
        scan runner. Detection uses only SQLiDetector.scan_parameter_safe,
        which sends a baseline and read-only AND controls; it never invokes the
        legacy quote-breakout, OR, time, or UNION probes. The detector must
        share this assessment's exact engine, scope, budget, and scan ID.
        """
        if self._finalized:
            raise RuntimeError("assessment has already been finalized")
        if not isinstance(detector, SQLiDetector):
            raise TypeError("detector must be an SQLiDetector")
        if not isinstance(parameters, Mapping):
            raise TypeError("parameters must map query names to original string values")
        if detector.request_engine is not self.context.request_engine:
            raise ValueError("SQLi detector must reuse the assessment RequestEngine")
        if detector.scope_engine is not self.context.scope_engine:
            raise ValueError("SQLi detector must reuse the assessment ScopeEngine")
        if self.context.budget_manager is None or detector.budget_manager is not self.context.budget_manager:
            raise ValueError("SQLi detector must reuse the assessment BudgetManager")
        if detector.scan_id != self.context.scan_id:
            raise ValueError("SQLi detector scan_id must match the assessment")
        if detector.enable_time_based or detector.enable_union_based:
            raise ValueError("Phase 5 orchestration requires time-based and UNION probes to be disabled")

        verifier = SQLiVerifier(
            detector.request_engine,
            detector.scope_engine,
            budget_manager=detector.budget_manager,
            scan_id=detector.scan_id,
            max_concurrent_requests=detector.max_concurrent_requests,
        )
        new_reports: List[SQLiVerificationReport] = []
        valid_parameters: Dict[str, str] = {}

        for parameter, original_value in parameters.items():
            if not is_supported_parameter_name(parameter):
                parameter_label = sanitize_snippet(parameter, 64)
                report = self._input_report(
                    parameter_label, SQLiVerificationOutcome.NOT_TESTED,
                    "query parameter name is outside the supported grammar; no request was sent",
                )
                self._verification_reports[f"input:{report.finding_fingerprint}:{parameter_label}"] = report
                new_reports.append(report)
                self._record_sqli_coverage(parameter=parameter_label, outcome=TestOutcome.SKIPPED,
                                           reason=report.reason, family="SQLI_VERIFICATION")
                self._outcomes.append(TestOutcome.SKIPPED)
                self._reasons.append(f"SQLI {parameter_label}: {report.reason}")
                continue
            value_context = classify_original_value(original_value)
            if value_context is None:
                report = self._input_report(
                    str(parameter), SQLiVerificationOutcome.NOT_TESTED,
                    "original value is outside the supported literal grammars; no request was sent",
                )
                self._verification_reports[f"input:{report.finding_fingerprint}:{parameter}"] = report
                new_reports.append(report)
                self._record_sqli_coverage(parameter=str(parameter), outcome=TestOutcome.SKIPPED,
                                           reason=report.reason, family="SQLI_VERIFICATION")
                self._outcomes.append(TestOutcome.SKIPPED)
                self._reasons.append(f"SQLI {parameter}: {report.reason}")
                continue
            valid_parameters[str(parameter)] = original_value

        if not SQLiVerifier._is_supported_target(self.context.target_url):
            for parameter in valid_parameters:
                report = self._input_report(
                    parameter, SQLiVerificationOutcome.NOT_TESTED,
                    "assessment target is not a supported query-free HTTP endpoint",
                )
                self._verification_reports[f"input:{report.finding_fingerprint}:{parameter}"] = report
                new_reports.append(report)
                self._record_sqli_coverage(parameter=parameter, outcome=TestOutcome.SKIPPED,
                                           reason=report.reason, family="SQLI_VERIFICATION")
                self._outcomes.append(TestOutcome.SKIPPED)
                self._reasons.append(f"SQLI {parameter}: {report.reason}")
            return new_reports

        for parameter, original_value in valid_parameters.items():
            try:
                result = await detector.scan_parameter_safe(
                    self.context.target_url, parameter, original_value
                )
            except Exception as exc:
                reason = f"SQLi detection failed: {type(exc).__name__}"
                report = self._input_report(parameter, SQLiVerificationOutcome.ERROR, reason)
                self._verification_reports[f"input:{report.finding_fingerprint}:{parameter}"] = report
                new_reports.append(report)
                self._record_sqli_coverage(parameter=parameter, outcome=TestOutcome.ERROR,
                                           reason=reason, family="SQLI_DETECTION")
                self._outcomes.append(TestOutcome.ERROR)
                self._reasons.append(f"SQLI {parameter}: {reason}")
                continue

            if result.findings:
                raise ValueError("SQLiDetector must return candidates, never confirmed Findings")
            if not result.candidates:
                self._record_sqli_coverage(
                    parameter=parameter,
                    outcome=result.coverage_outcome,
                    reason=result.reason,
                    family="SQLI_DETECTION",
                )
                self._outcomes.append(result.coverage_outcome)
                if result.reason:
                    self._reasons.append(f"SQLI {parameter}: {result.reason}")
                continue

            for candidate in result.candidates:
                if candidate.parameter != parameter or candidate.target != redact_url(self.context.target_url):
                    raise ValueError("SQLi candidate identity does not match the scanned input")
                if not is_sqli_finding_type(candidate.finding_type) or candidate.method.upper() != "GET":
                    raise ValueError("SQLiDetector returned an unsupported candidate identity")

                stored_candidate = self._store_candidate(candidate)
                candidate_id = candidate_fingerprint(stored_candidate)
                asset_id, anchors = self._register_asset_anchor(
                    self.context.target_url,
                    method="GET",
                    parameter=parameter,
                    parameter_location="QUERY",
                    pinned_ip=self._extract_pinned_ip_from_candidate(stored_candidate),
                    provenance="assess_sqli parameter",
                )
                self._attach_coverage_to_asset(
                    asset_id, method="GET", target=self.context.target_url,
                    finding_type="SQL_INJECTION", parameter=parameter,
                )
                hyp_node = None
                cand_node = None
                if anchors:
                    hyp_node = self.ledger.create_hypothesis(
                        title=f"SQL_INJECTION on {parameter}",
                        rationale=stored_candidate.reason,
                        vuln_class="SQL_INJECTION",
                        asset_ids=anchors,
                        parameter=parameter,
                        method="GET",
                        parent_node_id=self.session.root_goal_id,
                        confidence=stored_candidate.confidence,
                    )
                    det_ev_node_ids: List[str] = []
                    if stored_candidate.evidence:
                        first_ev = stored_candidate.evidence[0]
                        _det_art, det_ev_node = self.ledger.record_evidence(
                            kind="SQLI_CANDIDATE_SIGNAL",
                            summary=f"{first_ev.matched_signature}: {first_ev.response_body_snippet}",
                            source="SQLiDetector",
                            is_deterministic_proof=False,
                            asset_ids=anchors,
                            hypothesis_id=hyp_node.node_id,
                            candidate_fingerprint_value=candidate_id,
                            request_method=first_ev.request_method,
                            request_url=first_ev.request_url,
                            response_status=first_ev.response_status,
                            matched_signature=first_ev.matched_signature,
                            elapsed_ms=first_ev.elapsed_ms,
                        )
                        det_ev_node_ids.append(det_ev_node.node_id)
                    cand_node = self.ledger.record_candidate(
                        stored_candidate,
                        asset_ids=anchors,
                        hypothesis_id=hyp_node.node_id,
                        evidence_node_ids=det_ev_node_ids,
                    )
                prior_report = self._verification_reports.get(candidate_id)
                if prior_report is not None:
                    report = prior_report
                else:
                    self._record_sqli_coverage(
                        parameter=parameter,
                        outcome=TestOutcome.INCONCLUSIVE,
                        reason="SQLi detection produced an unverified candidate",
                        family="SQLI_DETECTION",
                    )
                    intent_node = None
                    claim_token = ""
                    if anchors and self.asset_inventory.get(anchors[0]).scope_status == AssetScopeStatus.AUTHORIZED:
                        intent_node = self.ledger.create_intent(
                            title=f"Verify SQLi candidate on {parameter}",
                            rationale="Execute repeated interleaved Boolean differential verification",
                            capability="sqli_verification.verify",
                            asset_ids=anchors,
                            parent_node_id=hyp_node.node_id if hyp_node else self.session.root_goal_id,
                            hypothesis_id=hyp_node.node_id if hyp_node else None,
                            budget_cost_estimate=9,
                        )
                        intent_node, claim_token = self.ledger.claim_intent(intent_node.node_id, "sqli-verifier")
                        self.ledger.start_intent(intent_node.node_id, "sqli-verifier", claim_token)
                    report = await verifier.verify(stored_candidate, original_value)
                    self._verification_reports[candidate_id] = report
                    if intent_node is not None:
                        if report.outcome == SQLiVerificationOutcome.ERROR:
                            self.ledger.fail_intent(
                                intent_node.node_id, "sqli-verifier", claim_token,
                                status=IntentStatus.FAILED, reason=report.reason,
                                budget_spent=report.request_count,
                            )
                        else:
                            self.ledger.complete_intent(
                                intent_node.node_id, "sqli-verifier", claim_token,
                                budget_spent=report.request_count, summary=report.reason,
                            )
                new_reports.append(report)
                self._reasons.append(f"SQLI {parameter}: {report.reason}")

                if report.outcome == SQLiVerificationOutcome.VERIFIED:
                    key = self._candidate_key(stored_candidate)
                    current = self._candidates.get(key)
                    if current is None or candidate_fingerprint(current) != report.candidate_fingerprint:
                        raise RuntimeError("verified candidate identity changed before promotion")
                    del self._candidates[key]
                    finding = self._finding_from_verified_candidate(stored_candidate, report)
                    finding.fingerprint = self.context.dedup_engine.generate_fingerprint(finding)
                    self._raw_findings.setdefault(finding.fingerprint, finding)
                    if anchors:
                        _art, proof_ev_node = self.ledger.record_evidence(
                            kind="SQLI_BOOLEAN_VERIFICATION",
                            summary=report.reason,
                            source="SQLiVerifier",
                            is_deterministic_proof=True,
                            asset_ids=anchors,
                            hypothesis_id=hyp_node.node_id if hyp_node else None,
                            candidate_fingerprint_value=candidate_id,
                            finding_fingerprint=finding.fingerprint,
                            request_method="GET",
                            request_url=stored_candidate.target,
                            metadata={
                                "strategy": report.strategy,
                                "context": report.context or "",
                                "request_count": report.request_count,
                                "completed_repetitions": report.completed_repetitions,
                            },
                        )
                        self.ledger.record_confirmed_finding(
                            finding,
                            asset_ids=anchors,
                            proof_evidence_node_id=proof_ev_node.node_id,
                            candidate_node_id=cand_node.node_id if cand_node else None,
                            hypothesis_id=hyp_node.node_id if hyp_node else None,
                        )
                    coverage_outcome = TestOutcome.PRESENT
                else:
                    if anchors and hyp_node is not None:
                        _art, ver_ev_node = self.ledger.record_evidence(
                            kind="SQLI_VERIFICATION_RESULT",
                            summary=report.reason,
                            source="SQLiVerifier",
                            is_deterministic_proof=False,
                            asset_ids=anchors,
                            hypothesis_id=hyp_node.node_id,
                            candidate_fingerprint_value=candidate_id,
                            request_method="GET",
                            request_url=stored_candidate.target,
                            metadata={
                                "outcome": report.outcome.value,
                                "request_count": report.request_count,
                            },
                        )
                        if report.outcome == SQLiVerificationOutcome.NOT_CONFIRMED:
                            self.ledger.transition_hypothesis(
                                hyp_node.node_id,
                                HypothesisStatus.REJECTED,
                                reason=report.reason,
                                evidence_node_id=ver_ev_node.node_id,
                            )
                        elif report.outcome in (SQLiVerificationOutcome.INCONCLUSIVE, SQLiVerificationOutcome.ERROR):
                            self.ledger.transition_hypothesis(
                                hyp_node.node_id,
                                HypothesisStatus.INCONCLUSIVE,
                                reason=report.reason,
                                evidence_node_id=ver_ev_node.node_id,
                            )
                        elif report.outcome == SQLiVerificationOutcome.NOT_TESTED:
                            self.ledger.transition_hypothesis(
                                hyp_node.node_id,
                                HypothesisStatus.BLOCKED,
                                reason=report.reason,
                            )
                    coverage_outcome = {
                        SQLiVerificationOutcome.NOT_CONFIRMED: TestOutcome.ABSENT,
                        SQLiVerificationOutcome.INCONCLUSIVE: TestOutcome.INCONCLUSIVE,
                        SQLiVerificationOutcome.NOT_TESTED: TestOutcome.SKIPPED,
                        SQLiVerificationOutcome.ERROR: TestOutcome.ERROR,
                    }[report.outcome]
                self._record_sqli_coverage(
                    parameter=parameter,
                    outcome=coverage_outcome,
                    reason=report.reason,
                    family="SQLI_VERIFICATION",
                )
                self._outcomes.append(coverage_outcome)
        return new_reports

    def _record_xss_coverage(
        self,
        *,
        parameter: str,
        outcome: TestOutcome,
        reason: str,
        family: str,
    ) -> None:
        self.context.coverage.record(
            input_id=parameter or "XSS",
            test_family=family,
            outcome=outcome,
            target=self.context.target_url,
            finding_type="XSS",
            parameter=parameter,
            method="GET",
            parameter_location="QUERY",
            evidence=[reason] if reason else [],
            reason=reason,
        )

    def _xss_input_report(
        self,
        parameter: str,
        outcome: XSSVerificationOutcome,
        reason: str,
    ) -> XSSVerificationReport:
        finding_fingerprint = self.context.dedup_engine.fingerprint_for(
            "GET", self.context.target_url, "XSS", parameter,
        )
        return XSSVerificationReport(
            candidate_fingerprint=None,
            finding_fingerprint=finding_fingerprint,
            target=redact_url(self.context.target_url),
            parameter=parameter,
            outcome=outcome,
            reason=reason,
            cleanup_completed=True,
        )

    async def assess_xss(
        self,
        detector: XSSDetector,
        parameters: Mapping[str, str],
    ) -> List[XSSVerificationReport]:
        """Safely screen query parameters and verify only matching XSS candidates.

        Values in ``parameters`` are intentionally not sent or retained. The
        detector substitutes an inert, unique marker and the verifier sends
        one controlled local-only proof payload for supported HTML body text.
        """
        if self._finalized:
            raise RuntimeError("assessment has already been finalized")
        if not isinstance(detector, XSSDetector):
            raise TypeError("detector must be an XSSDetector")
        if not isinstance(parameters, Mapping):
            raise TypeError("parameters must map query parameter names to original values")
        if detector.request_engine is not self.context.request_engine:
            raise ValueError("XSS detector must reuse the assessment RequestEngine")
        if detector.scope_engine is not self.context.scope_engine:
            raise ValueError("XSS detector must reuse the assessment ScopeEngine")
        if self.context.budget_manager is None or detector.budget_manager is not self.context.budget_manager:
            raise ValueError("XSS detector must reuse the assessment BudgetManager")
        if detector.scan_id != self.context.scan_id:
            raise ValueError("XSS detector scan_id must match the assessment")

        new_reports: List[XSSVerificationReport] = []

        for parameter, _original_value in parameters.items():
            parameter_label = sanitize_snippet(parameter, 64) if isinstance(parameter, str) else "[INVALID]"
            if not is_supported_xss_parameter_name(parameter):
                reason = "query parameter name is outside the supported grammar; no request was sent"
                report = self._xss_input_report(
                    parameter_label,
                    XSSVerificationOutcome.NOT_TESTED,
                    reason,
                )
                self._xss_verification_reports[
                    f"input:{report.finding_fingerprint}:{parameter_label}"
                ] = report
                new_reports.append(report)
                self._record_xss_coverage(
                    parameter=parameter_label,
                    outcome=TestOutcome.SKIPPED,
                    reason=reason,
                    family="XSS_REFLECTION",
                )
                self._outcomes.append(TestOutcome.SKIPPED)
                self._reasons.append(f"XSS {parameter_label}: {reason}")
                continue

            if not detector._is_authorized(self.context.target_url, "GET"):
                reason = "assessment target was rejected by scope before XSS requests were sent"
                report = self._xss_input_report(
                    str(parameter), XSSVerificationOutcome.BLOCKED, reason,
                )
                self._xss_verification_reports[
                    f"input:{report.finding_fingerprint}:{parameter}"
                ] = report
                new_reports.append(report)
                self._record_xss_coverage(
                    parameter=str(parameter), outcome=TestOutcome.BLOCKED,
                    reason=reason, family="XSS_REFLECTION",
                )
                self._outcomes.append(TestOutcome.BLOCKED)
                self._reasons.append(f"XSS {parameter}: {reason}")
                continue

            try:
                result = await detector.scan_parameter_safe(
                    self.context.target_url, parameter,
                )
            except Exception as exc:
                reason = f"XSS reflection screen failed: {type(exc).__name__}"
                report = self._xss_input_report(
                    str(parameter), XSSVerificationOutcome.ERROR, reason,
                )
                self._xss_verification_reports[
                    f"input:{report.finding_fingerprint}:{parameter}"
                ] = report
                new_reports.append(report)
                self._record_xss_coverage(
                    parameter=str(parameter), outcome=TestOutcome.ERROR,
                    reason=reason, family="XSS_REFLECTION",
                )
                self._outcomes.append(TestOutcome.ERROR)
                self._reasons.append(f"XSS {parameter}: {reason}")
                continue

            if result.findings:
                raise ValueError("XSSDetector must return candidates, never confirmed Findings")
            if not result.candidates:
                outcome = {
                    TestOutcome.SKIPPED: XSSVerificationOutcome.NOT_TESTED,
                    TestOutcome.BLOCKED: XSSVerificationOutcome.BLOCKED,
                    TestOutcome.ERROR: XSSVerificationOutcome.ERROR,
                    TestOutcome.PRESENT: XSSVerificationOutcome.INCONCLUSIVE,
                    TestOutcome.ABSENT: XSSVerificationOutcome.INCONCLUSIVE,
                    TestOutcome.INCONCLUSIVE: XSSVerificationOutcome.INCONCLUSIVE,
                }[result.coverage_outcome]
                report = self._xss_input_report(str(parameter), outcome, result.reason)
                self._xss_verification_reports[
                    f"input:{report.finding_fingerprint}:{parameter}"
                ] = report
                self._record_xss_coverage(
                    parameter=str(parameter),
                    outcome=(TestOutcome.INCONCLUSIVE
                             if result.coverage_outcome == TestOutcome.ABSENT
                             else result.coverage_outcome),
                    reason=result.reason, family="XSS_REFLECTION",
                )
                self._outcomes.append(
                    TestOutcome.INCONCLUSIVE
                    if result.coverage_outcome == TestOutcome.ABSENT
                    else result.coverage_outcome
                )
                self._reasons.append(f"XSS {parameter}: {result.reason}")
                new_reports.append(report)
                continue

            for candidate in result.candidates:
                if not isinstance(candidate, DetectionCandidate):
                    raise TypeError("XSSDetector candidates must be DetectionCandidate values")
                if (
                    not is_xss_finding_type(candidate.finding_type)
                    or candidate.target != redact_url(self.context.target_url)
                    or candidate.parameter != parameter
                    or candidate.method.upper() != "GET"
                    or candidate.technique != "reflected-inert-marker-v1"
                ):
                    raise ValueError("XSS candidate identity does not match the scanned query input")

                candidate_id = candidate_fingerprint(candidate)
                prior_report = self._xss_verification_reports.get(candidate_id)
                if prior_report is not None and prior_report.outcome == XSSVerificationOutcome.VERIFIED:
                    new_reports.append(prior_report)
                    continue

                stored_candidate = self._store_candidate(candidate)
                candidate_id = candidate_fingerprint(stored_candidate)
                asset_id, anchors = self._register_asset_anchor(
                    self.context.target_url,
                    method="GET",
                    parameter=parameter,
                    parameter_location="QUERY",
                    pinned_ip=self._extract_pinned_ip_from_candidate(stored_candidate),
                    provenance="assess_xss parameter",
                )
                self._attach_coverage_to_asset(
                    asset_id, method="GET", target=self.context.target_url,
                    finding_type="XSS", parameter=parameter,
                )
                hyp_node = None
                cand_node = None
                if anchors:
                    hyp_node = self.ledger.create_hypothesis(
                        title=f"XSS on {parameter}",
                        rationale=stored_candidate.reason,
                        vuln_class="XSS",
                        asset_ids=anchors,
                        parameter=parameter,
                        method="GET",
                        parent_node_id=self.session.root_goal_id,
                        confidence=stored_candidate.confidence,
                    )
                    det_ev_node_ids: List[str] = []
                    if stored_candidate.evidence:
                        first_ev = stored_candidate.evidence[0]
                        _det_art, det_ev_node = self.ledger.record_evidence(
                            kind="XSS_REFLECTION_SIGNAL",
                            summary=f"{first_ev.matched_signature}: {first_ev.response_body_snippet}",
                            source="XSSDetector",
                            is_deterministic_proof=False,
                            asset_ids=anchors,
                            hypothesis_id=hyp_node.node_id,
                            candidate_fingerprint_value=candidate_id,
                            request_method=first_ev.request_method,
                            request_url=first_ev.request_url,
                            response_status=first_ev.response_status,
                            matched_signature=first_ev.matched_signature,
                            elapsed_ms=first_ev.elapsed_ms,
                        )
                        det_ev_node_ids.append(det_ev_node.node_id)
                    cand_node = self.ledger.record_candidate(
                        stored_candidate,
                        asset_ids=anchors,
                        hypothesis_id=hyp_node.node_id,
                        evidence_node_ids=det_ev_node_ids,
                    )
                self._record_xss_coverage(
                    parameter=str(parameter), outcome=TestOutcome.INCONCLUSIVE,
                    reason="XSS detection produced an unverified inert-reflection candidate",
                    family="XSS_REFLECTION",
                )
                if prior_report is None:
                    intent_node = None
                    claim_token = ""
                    if anchors and self.asset_inventory.get(anchors[0]).scope_status == AssetScopeStatus.AUTHORIZED:
                        intent_node = self.ledger.create_intent(
                            title=f"Verify reflected XSS candidate on {parameter}",
                            rationale="Execute isolated Chromium proof token verification through RequestEngine",
                            capability="xss_verification.verify",
                            asset_ids=anchors,
                            parent_node_id=hyp_node.node_id if hyp_node else self.session.root_goal_id,
                            hypothesis_id=hyp_node.node_id if hyp_node else None,
                            budget_cost_estimate=1,
                        )
                        intent_node, claim_token = self.ledger.claim_intent(intent_node.node_id, "xss-verifier")
                        self.ledger.start_intent(intent_node.node_id, "xss-verifier", claim_token)
                    verifier = XSSVerifier(
                        detector.request_engine,
                        detector.scope_engine,
                        budget_manager=detector.budget_manager,
                        scan_id=detector.scan_id,
                        max_concurrent_requests=detector.max_concurrent_requests,
                    )
                    report = await verifier.verify(stored_candidate)
                    if intent_node is not None:
                        if report.outcome == XSSVerificationOutcome.ERROR:
                            self.ledger.fail_intent(
                                intent_node.node_id, "xss-verifier", claim_token,
                                status=IntentStatus.FAILED, reason=report.reason,
                                budget_spent=report.budget_reservation_count,
                            )
                        elif report.outcome == XSSVerificationOutcome.BLOCKED:
                            self.ledger.fail_intent(
                                intent_node.node_id, "xss-verifier", claim_token,
                                status=IntentStatus.BLOCKED, reason=report.reason,
                                budget_spent=report.budget_reservation_count,
                            )
                        else:
                            self.ledger.complete_intent(
                                intent_node.node_id, "xss-verifier", claim_token,
                                budget_spent=report.budget_reservation_count, summary=report.reason,
                            )
                else:
                    report = prior_report
                if prior_report is None:
                    self._xss_verification_reports[candidate_id] = report
                new_reports.append(report)
                self._reasons.append(f"XSS {parameter}: {report.reason}")

                if report.outcome == XSSVerificationOutcome.VERIFIED:
                    if (
                        report.candidate_fingerprint != candidate_id
                        or report.target != redact_url(self.context.target_url)
                        or report.parameter != parameter
                    ):
                        raise RuntimeError("verified XSS report does not match the stored candidate")
                    key = self._candidate_key(stored_candidate)
                    current = self._candidates.get(key)
                    if current is None or candidate_fingerprint(current) != report.candidate_fingerprint:
                        raise RuntimeError("verified XSS candidate identity changed before promotion")
                    del self._candidates[key]
                    finding = self._finding_from_verified_xss_candidate(stored_candidate, report)
                    finding.fingerprint = self.context.dedup_engine.generate_fingerprint(finding)
                    self._raw_findings.setdefault(finding.fingerprint, finding)
                    if anchors:
                        _art, proof_ev_node = self.ledger.record_evidence(
                            kind="XSS_BROWSER_VERIFICATION",
                            summary=report.reason,
                            source="XSSVerifier",
                            is_deterministic_proof=True,
                            asset_ids=anchors,
                            hypothesis_id=hyp_node.node_id if hyp_node else None,
                            candidate_fingerprint_value=candidate_id,
                            finding_fingerprint=finding.fingerprint,
                            request_method="GET",
                            request_url=stored_candidate.target,
                            metadata={
                                "proof_token_sha256": report.proof_token_sha256 or "",
                                "request_count": report.request_count,
                                "request_engine_exchange_count": report.request_engine_exchange_count,
                                "budget_reservation_count": report.budget_reservation_count,
                                "cleanup_completed": report.cleanup_completed,
                            },
                        )
                        self.ledger.record_confirmed_finding(
                            finding,
                            asset_ids=anchors,
                            proof_evidence_node_id=proof_ev_node.node_id,
                            candidate_node_id=cand_node.node_id if cand_node else None,
                            hypothesis_id=hyp_node.node_id if hyp_node else None,
                        )
                    coverage_outcome = TestOutcome.PRESENT
                else:
                    if anchors and hyp_node is not None:
                        _art, ver_ev_node = self.ledger.record_evidence(
                            kind="XSS_VERIFICATION_RESULT",
                            summary=report.reason,
                            source="XSSVerifier",
                            is_deterministic_proof=False,
                            asset_ids=anchors,
                            hypothesis_id=hyp_node.node_id,
                            candidate_fingerprint_value=candidate_id,
                            request_method="GET",
                            request_url=stored_candidate.target,
                            metadata={
                                "outcome": report.outcome.value,
                                "request_count": report.request_count,
                                "cleanup_completed": report.cleanup_completed,
                            },
                        )
                        if report.outcome == XSSVerificationOutcome.BLOCKED:
                            self.ledger.transition_hypothesis(
                                hyp_node.node_id,
                                HypothesisStatus.BLOCKED,
                                reason=report.reason,
                                evidence_node_id=ver_ev_node.node_id,
                            )
                        else:
                            # Phase 6 single-strategy non-verification is never REJECTED.
                            self.ledger.transition_hypothesis(
                                hyp_node.node_id,
                                HypothesisStatus.INCONCLUSIVE,
                                reason=report.reason,
                                evidence_node_id=ver_ev_node.node_id,
                            )
                    coverage_outcome = {
                        XSSVerificationOutcome.NOT_VERIFIED: TestOutcome.INCONCLUSIVE,
                        XSSVerificationOutcome.INCONCLUSIVE: TestOutcome.INCONCLUSIVE,
                        XSSVerificationOutcome.NOT_TESTED: TestOutcome.SKIPPED,
                        XSSVerificationOutcome.BLOCKED: TestOutcome.BLOCKED,
                        XSSVerificationOutcome.ERROR: TestOutcome.ERROR,
                    }[report.outcome]
                self._record_xss_coverage(
                    parameter=str(parameter), outcome=coverage_outcome,
                    reason=report.reason, family="XSS_VERIFICATION",
                )
                self._outcomes.append(coverage_outcome)
        return new_reports

    @staticmethod
    def _finding_from_verified_xss_candidate(
        candidate: DetectionCandidate,
        report: XSSVerificationReport,
    ) -> Finding:
        if (
            report.outcome != XSSVerificationOutcome.VERIFIED
            or report.candidate_fingerprint != candidate_fingerprint(candidate)
            or report.candidate_confidence != candidate.confidence
            or not report.proof_token_match
            or not report.payload_reflected_as_script
            or not report.request_telemetry_complete
            or not report.cleanup_completed
        ):
            raise ValueError("only a matching VERIFIED browser report may authorize XSS promotion")
        evidence = []
        for item in candidate.evidence[:6]:
            evidence.append(
                f"Detection: {sanitize_snippet(item.matched_signature, 120)}; "
                f"{item.request_method} {item.request_url}; HTTP {item.response_status}; "
                f"{sanitize_snippet(item.response_body_snippet, 240)}"
            )
        evidence.append(
            "Browser verification VERIFIED: controlled HTML body script executed and the exact "
            f"per-attempt token matched; token_sha256={report.proof_token_sha256}; "
            f"candidate={report.candidate_fingerprint}; requests={report.request_count}; "
            f"RequestEngine exchanges={report.request_engine_exchange_count}; "
            f"budget reservations={report.budget_reservation_count}."
        )
        return Finding(
            type="XSS",
            target=candidate.target,
            parameter=candidate.parameter,
            method=candidate.method.upper(),
            severity=Severity.HIGH,
            confidence=candidate.confidence,
            source="XSSVerifier",
            status=FindingStatus.OPEN,
            observation_status=ObservationStatus.PRESENT,
            evidence=evidence,
            remediation=("Apply context-appropriate output encoding and avoid inserting "
                         "untrusted input as executable HTML or JavaScript."),
            requires_human_review=True,
        )

    @staticmethod
    def _finding_from_verified_candidate(
        candidate: DetectionCandidate,
        report: SQLiVerificationReport,
    ) -> Finding:
        if report.outcome != SQLiVerificationOutcome.VERIFIED or report.candidate_fingerprint != candidate_fingerprint(candidate):
            raise ValueError("only the matching VERIFIED report may authorize SQLi promotion")
        evidence = []
        for item in candidate.evidence[:6]:
            evidence.append(
                f"Detection: {sanitize_snippet(item.matched_signature, 120)}; "
                f"{item.request_method} {item.request_url}; HTTP {item.response_status}; "
                f"{sanitize_snippet(item.response_body_snippet, 240)}"
            )
        evidence.append(
            "Boolean verification VERIFIED: three stable TRUE controls matched baseline; "
            "three stable FALSE controls differed after exact-input reflection neutralization. "
            f"Candidate={report.candidate_fingerprint}; requests={report.request_count}."
        )
        return Finding(
            type="SQL_INJECTION",
            target=candidate.target,
            parameter=candidate.parameter,
            method=candidate.method.upper(),
            severity=Severity.HIGH,
            confidence=candidate.confidence,
            source="SQLiVerifier",
            status=FindingStatus.OPEN,
            observation_status=ObservationStatus.PRESENT,
            evidence=evidence,
            remediation=("Use parameterized queries for all user-controlled values and avoid "
                         "constructing SQL statements through string concatenation."),
            requires_human_review=True,
        )

    def record_verification_report(
        self,
        report: VerificationReport,
        *,
        test_family: Optional[str] = None,
    ) -> Optional[Finding]:
        """Promote a generalized VerificationReport only on deterministic VERIFIED proof."""
        if self._finalized:
            raise RuntimeError("assessment has already been finalized")
        if not isinstance(report, VerificationReport):
            raise TypeError("report must be a VerificationReport")
        family = test_family or report.finding_type.upper()
        self._generic_verification_reports[report.finding_fingerprint] = report
        self._reasons.append(f"{report.finding_type}: {report.reason}")

        asset_id, anchors = self._register_asset_anchor(
            report.target,
            method=report.method,
            parameter=report.parameter if report.parameter not in ("", "headers", "endpoint", "Origin", "response_json") else "",
            provenance=f"{report.strategy} verification",
        )
        self._attach_coverage_to_asset(
            asset_id,
            method=report.method,
            target=report.target,
            finding_type=report.finding_type,
            parameter=report.parameter,
        )
        hyp_node = None
        if anchors:
            hyp_node = self.ledger.create_hypothesis(
                title=f"{report.finding_type} on {report.target}",
                rationale=report.reason,
                vuln_class=report.finding_type,
                asset_ids=anchors,
                parameter=report.parameter,
                method=report.method,
                parent_node_id=self.session.root_goal_id,
                confidence=0.9 if report.outcome == VerificationOutcome.VERIFIED else 0.5,
            )

        if (
            report.outcome == VerificationOutcome.VERIFIED
            and report.is_deterministic_proof
            and report.proof_sha256
        ):
            sev = Severity(report.severity.upper()) if report.severity.upper() in Severity.__members__ else Severity.MEDIUM
            finding = Finding(
                type=report.finding_type,
                target=report.target,
                parameter=report.parameter,
                method=report.method.upper(),
                severity=sev,
                confidence=0.95,
                source=report.strategy,
                status=FindingStatus.OPEN,
                observation_status=ObservationStatus.PRESENT,
                cwe_id=report.cwe_id,
                evidence=[report.reason, *report.evidence_summaries[:6]],
                remediation=report.remediation or "Remediate the verified vulnerability.",
                requires_human_review=True,
            )
            finding.fingerprint = self.context.dedup_engine.generate_fingerprint(finding)
            self._raw_findings.setdefault(finding.fingerprint, finding)
            if anchors and hyp_node is not None:
                _art, proof_ev_node = self.ledger.record_evidence(
                    kind=f"{report.finding_type}_VERIFICATION",
                    summary=report.reason,
                    source=report.strategy,
                    is_deterministic_proof=True,
                    asset_ids=anchors,
                    hypothesis_id=hyp_node.node_id,
                    candidate_fingerprint_value=report.candidate_fingerprint,
                    finding_fingerprint=finding.fingerprint,
                    request_method=report.method,
                    request_url=report.target,
                    metadata={"proof_sha256": report.proof_sha256, "request_count": report.request_count},
                )
                self.ledger.record_confirmed_finding(
                    finding,
                    asset_ids=anchors,
                    proof_evidence_node_id=proof_ev_node.node_id,
                    hypothesis_id=hyp_node.node_id,
                )
            coverage_outcome = TestOutcome.PRESENT
            promoted: Optional[Finding] = finding
        else:
            promoted = None
            if anchors and hyp_node is not None:
                _art, ev_node = self.ledger.record_evidence(
                    kind=f"{report.finding_type}_VERIFICATION_RESULT",
                    summary=report.reason,
                    source=report.strategy,
                    is_deterministic_proof=False,
                    asset_ids=anchors,
                    hypothesis_id=hyp_node.node_id,
                    candidate_fingerprint_value=report.candidate_fingerprint,
                    request_method=report.method,
                    request_url=report.target,
                    metadata={"outcome": report.outcome.value, "request_count": report.request_count},
                )
                if report.outcome == VerificationOutcome.REJECTED:
                    self.ledger.transition_hypothesis(
                        hyp_node.node_id, HypothesisStatus.REJECTED,
                        reason=report.reason, evidence_node_id=ev_node.node_id,
                    )
                elif report.outcome == VerificationOutcome.BLOCKED:
                    self.ledger.transition_hypothesis(
                        hyp_node.node_id, HypothesisStatus.BLOCKED,
                        reason=report.reason, evidence_node_id=ev_node.node_id,
                    )
                else:
                    self.ledger.transition_hypothesis(
                        hyp_node.node_id, HypothesisStatus.INCONCLUSIVE,
                        reason=report.reason, evidence_node_id=ev_node.node_id,
                    )
            coverage_outcome = {
                VerificationOutcome.REJECTED: TestOutcome.ABSENT,
                VerificationOutcome.BLOCKED: TestOutcome.BLOCKED,
                VerificationOutcome.ERROR: TestOutcome.ERROR,
                VerificationOutcome.INCONCLUSIVE: TestOutcome.INCONCLUSIVE,
                VerificationOutcome.VERIFIED: TestOutcome.INCONCLUSIVE,
            }[report.outcome]

        self.context.coverage.record(
            input_id=report.parameter or report.finding_type,
            test_family=family,
            outcome=coverage_outcome,
            target=report.target,
            finding_type=report.finding_type,
            parameter=report.parameter,
            method=report.method,
            parameter_location="QUERY",
            evidence=[report.reason] if report.reason else [],
            reason=report.reason,
        )
        self._outcomes.append(coverage_outcome)
        return promoted

    async def assess_cmdi(
        self,
        detector: CommandInjectionDetector,
        parameters: Mapping[str, str],
        *,
        target_url: Optional[str] = None,
        parameter_location: str = "QUERY",
        method: str = "GET",
    ) -> List[CommandInjectionVerificationReport]:
        """Run safe split-nonce CMDi screening, independent 2-round verification, and promotion."""
        if self._finalized:
            raise RuntimeError("assessment has already been finalized")
        if not isinstance(detector, CommandInjectionDetector):
            raise TypeError("detector must be a CommandInjectionDetector")
        if detector.request_engine is not self.context.request_engine:
            raise ValueError("CMDi detector must reuse the assessment RequestEngine")
        if detector.scope_engine is not self.context.scope_engine:
            raise ValueError("CMDi detector must reuse the assessment ScopeEngine")
        if self.context.budget_manager is None or detector.budget_manager is not self.context.budget_manager:
            raise ValueError("CMDi detector must reuse the assessment BudgetManager")
        if detector.scan_id != self.context.scan_id:
            raise ValueError("CMDi detector scan_id must match the assessment")

        dest = target_url or self.context.target_url
        verifier = CommandInjectionVerifier(
            detector.request_engine,
            detector.scope_engine,
            budget_manager=detector.budget_manager,
            scan_id=detector.scan_id,
            allow_lab_cmdi=detector.allow_lab_cmdi,
            max_concurrent_requests=detector.max_concurrent_requests,
        )
        reports: List[CommandInjectionVerificationReport] = []

        for parameter, original_value in parameters.items():
            scan_res, delim_kind = await detector.scan_parameter_safe(
                dest, parameter, original_value,
                parameter_location=parameter_location, method=method,
            )
            if scan_res.findings:
                raise ValueError("CommandInjectionDetector must return candidates, never confirmed Findings")
            if not scan_res.candidates:
                self.context.coverage.record(
                    input_id=str(parameter),
                    test_family="COMMAND_INJECTION",
                    outcome=scan_res.coverage_outcome,
                    target=redact_url(dest),
                    finding_type="COMMAND_INJECTION",
                    parameter=str(parameter),
                    method="GET" if parameter_location.upper() == "QUERY" else ("POST" if method.upper() == "GET" else method.upper()),
                    parameter_location=parameter_location.upper(),
                    evidence=[scan_res.reason] if scan_res.reason else [],
                    reason=scan_res.reason,
                )
                self._outcomes.append(scan_res.coverage_outcome)
                continue

            for cand in scan_res.candidates:
                stored = self._store_candidate(cand)
                cid = candidate_fingerprint(stored)
                ver_report = await verifier.verify(
                    stored, original_value,
                    parameter_location=parameter_location,
                    delimiter_kind=delim_kind or "semicolon",
                )
                reports.append(ver_report)
                if ver_report.outcome == CommandInjectionVerificationOutcome.CONFIRMED:
                    key = self._candidate_key(stored)
                    self._candidates.pop(key, None)
                    self.record_verification_report(
                        ver_report.to_verification_report(),
                        test_family="COMMAND_INJECTION",
                    )
                else:
                    self.record_verification_report(
                        ver_report.to_verification_report(),
                        test_family="COMMAND_INJECTION",
                    )
        return reports

    async def finalize(self, report_path: Optional[str] = None) -> AssessmentResult:
        if self._finalized:
            raise RuntimeError("assessment has already been finalized")
        self._finalized = True
        await self.pipeline.db_manager.connect()
        findings = await self.pipeline.process(
            project_id=self.context.project_id,
            scan_id=self.context.scan_id,
            scan_date=self.context.scan_date,
            tested_fingerprints=self.context.coverage.tested_fingerprints(),
            raw_findings=list(self._raw_findings.values()),
        )
        outcome = aggregate_coverage(self._outcomes)
        for finding in findings:
            self.ledger.sync_finding_ref(finding, observed_at=self.context.scan_date)
        if outcome == TestOutcome.BLOCKED:
            goal_status = GoalStatus.BLOCKED
        elif outcome in (TestOutcome.INCONCLUSIVE, TestOutcome.ERROR, TestOutcome.SKIPPED) or self._candidates:
            goal_status = GoalStatus.PARTIAL
        else:
            goal_status = GoalStatus.SATISFIED
        self.ledger.update_goal_status(
            self.session.root_goal_id,
            goal_status,
            observed_at=self.context.scan_date,
        )
        self.ledger.verify_integrity()
        if self.ledger_store is not None:
            await self.ledger_store.save_session(self.session)
        assessment = AssessmentResult(
            project_id=self.context.project_id,
            scan_id=self.context.scan_id,
            target=self.context.target_url,
            findings=findings,
            candidates=list(self._candidates.values()),
            coverage_records=self.context.coverage.records(),
            verification_reports=list(self._verification_reports.values()),
            xss_verification_reports=list(self._xss_verification_reports.values()),
            generic_verification_reports=list(self._generic_verification_reports.values()),
            coverage_outcome=outcome,
            reason="; ".join(dict.fromkeys(self._reasons)),
            assets=self.asset_inventory.all_assets(),
            exploration_ledger=self.ledger.summary(),
        )
        if report_path and self.reporter is not None:
            self.reporter.export_scan_result(assessment, report_path)
        return assessment
