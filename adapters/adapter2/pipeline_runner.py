"""Unified Adapter 2 Assessment Pipeline Runner (Phase 17).

Wires the full authorized assessment chain without creating a second engine:
Scope Authorization -> Asset Discovery -> Planner -> Tool Registry ->
Workers -> RequestEngine -> BudgetManager -> Candidate ->
Deterministic Verification -> Finding -> Reporting.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pydantic import Field

from adapters.shared.ai.router import ModelRouter

from .api_security import APISecurityAdapter
from .app_logic import AppLogicAdapter
from .approvals import ApprovalGate, ApprovalLevel
from .assets import TargetSurfaceDiscoveryAdapter
from .auth_session import SessionVault
from .budget import BudgetManager
from .cmd import CommandInjectionDetector
from .exposure_assessor import ExposureAssessor
from .fixture_verifiers import FixtureGatedVerifiers
from .models import TestOutcome
from .nuclei_adapter import NucleiRunner, build_nuclei_tool_spec
from .orchestrator import AssessmentOrchestrator, AssessmentResult
from .planner import AutonomousPlanner
from .source_hints import SourceHintBundle, ingest_source_hints
from .sqli import SQLiDetector
from .tool_registry import (
    ToolExecutionResult,
    ToolInputBase,
    ToolRegistry,
    ToolRiskLevel,
    ToolSpec,
)
from .verification import VerificationOutcome
from .workers import (
    API_LOGIC_WORKER,
    AUTH_AUTHZ_WORKER,
    AutonomousRunResult,
    INJECTION_WORKER,
    RECON_DISCOVERY_WORKER,
    VERIFICATION_WORKER,
    WorkerCoordinator,
)
from .xss import XSSDetector
from .xss_contexts import ExtendedXSSVerifier


class UrlInput(ToolInputBase):
    url: str = Field(min_length=1)


class ParamInput(ToolInputBase):
    url: str = Field(min_length=1)
    parameter: str = Field(min_length=1)
    original_value: str = "1"
    parameter_location: str = "QUERY"
    method: str = "GET"


class GraphQLAuthzInput(ToolInputBase):
    url: str = Field(min_length=1)
    query: str = Field(min_length=1)
    expected_private_marker: str = ""


class StoredXSSInput(ToolInputBase):
    write_url: str = Field(min_length=1)
    read_url: str = Field(min_length=1)
    parameter: str = Field(min_length=1)


class ProfileUpdateInput(ToolInputBase):
    update_url: str = Field(min_length=1)
    read_url: str = Field(min_length=1)
    disposable_field: str = "role"


@dataclass(frozen=True)
class PipelineExecutionSummary:
    assessment: AssessmentResult
    autonomous_run: AutonomousRunResult
    tool_count: int
    requests_used: int


def build_default_tool_registry(
    orch: AssessmentOrchestrator,
    *,
    approval_gate: Optional[ApprovalGate] = None,
    enable_lab_fixtures: bool = False,
    session_vault: Optional[SessionVault] = None,
) -> ToolRegistry:
    """Register all supported Adapter 2 capabilities into one governed ToolRegistry."""
    gate = approval_gate or ApprovalGate()
    reg = ToolRegistry(approval_gate=gate)
    ctx = orch.context
    engine = ctx.request_engine
    scope = ctx.scope_engine
    budget = ctx.budget_manager
    scan_id = ctx.scan_id
    target_lock = asyncio.Lock()

    discovery = TargetSurfaceDiscoveryAdapter(engine, scope, budget_manager=budget, scan_id=scan_id)
    exposure = ExposureAssessor(engine, scope, budget_manager=budget, scan_id=scan_id)
    api = APISecurityAdapter(engine, scope, budget_manager=budget, scan_id=scan_id, approval_gate=gate)
    logic = AppLogicAdapter(engine, scope, budget_manager=budget, scan_id=scan_id, approval_gate=gate)
    sqli = SQLiDetector(engine, scope, enable_time_based=False, enable_union_based=False, budget_manager=budget, scan_id=scan_id)
    xss = XSSDetector(engine, scope, budget_manager=budget, scan_id=scan_id)
    ext_xss = ExtendedXSSVerifier(engine, scope, budget_manager=budget, scan_id=scan_id, approval_gate=gate)
    fixtures = FixtureGatedVerifiers(engine, scope, budget_manager=budget, scan_id=scan_id, allow_lab_fixtures=enable_lab_fixtures)
    cmdi = CommandInjectionDetector(engine, scope, budget_manager=budget, scan_id=scan_id, allow_lab_cmdi=enable_lab_fixtures)

    def _outcome_for(rep) -> TestOutcome:
        if rep.outcome == VerificationOutcome.VERIFIED:
            return TestOutcome.PRESENT
        if rep.outcome == VerificationOutcome.REJECTED:
            return TestOutcome.ABSENT
        if rep.outcome == VerificationOutcome.BLOCKED:
            return TestOutcome.BLOCKED
        return TestOutcome.INCONCLUSIVE

    async def _h_discover(_c, inp: UrlInput):
        res = await orch.discover_surface(discovery, seed_urls=[inp.url])
        return ToolExecutionResult("surface.discover", "OK", res.coverage_outcome, res.requests_sent, res.reason)

    async def _h_exposure(_c, inp: UrlInput):
        reps = await exposure.assess_paths(inp.url)
        spent = sum(r.request_count for r in reps)
        for rep in reps:
            orch.record_verification_report(rep, test_family="EXPOSURE")
        return ToolExecutionResult("exposure.assess", "OK", TestOutcome.PRESENT if any(r.outcome == VerificationOutcome.VERIFIED for r in reps) else TestOutcome.ABSENT, spent, f"checked {len(reps)} exposure path(s)")

    async def _h_headers(_c, inp: UrlInput):
        rep = await logic.verify_security_misconfiguration(inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("headers.assess", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_cors(_c, inp: UrlInput):
        rep = await logic.verify_cors(inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("cors.assess", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_csrf(_c, inp: UrlInput):
        rep = await logic.verify_csrf(inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("csrf.assess", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_redirect(_c, inp: ParamInput):
        rep = await logic.verify_open_redirect(inp.url, inp.parameter)
        orch.record_verification_report(rep)
        return ToolExecutionResult("open_redirect.assess", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_gql_intro(_c, inp: UrlInput):
        rep = await api.verify_graphql_introspection(inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("graphql.introspection", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_rate_limit(_c, inp: UrlInput):
        rep = await api.verify_missing_rate_limit(inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("rate_limit.assess", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_ws_origin(_c, inp: UrlInput):
        rep = await logic.verify_websocket_origin(inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("websocket.origin", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_excessive(_c, inp: UrlInput):
        rep = await api.verify_excessive_data_exposure(inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("api.excessive_exposure", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_mass_assign(_c, inp: ProfileUpdateInput):
        rep = await api.verify_mass_assignment(update_url=inp.update_url, read_url=inp.read_url, disposable_field=inp.disposable_field)
        orch.record_verification_report(rep)
        return ToolExecutionResult("api.mass_assignment", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_upload(_c, inp: UrlInput):
        rep = await logic.verify_file_upload_disposable(upload_url=inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("upload.canary", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_race(_c, inp: UrlInput):
        rep = await logic.verify_race_condition_disposable(url=inp.url)
        orch.record_verification_report(rep)
        return ToolExecutionResult("logic.race", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_sqli(_c, inp: ParamInput):
        async with target_lock:
            orig = orch.context.target_url
            orch.context.target_url = inp.url
            try:
                reps = await orch.assess_sqli(sqli, {inp.parameter: inp.original_value})
            finally:
                orch.context.target_url = orig
        spent = sum(r.request_count for r in reps)
        return ToolExecutionResult("sqli.assess", "OK", TestOutcome.PRESENT if any(r.outcome.value == "VERIFIED" for r in reps) else TestOutcome.INCONCLUSIVE, spent, f"sqli checked {inp.parameter}")

    async def _h_xss(_c, inp: ParamInput):
        async with target_lock:
            orig = orch.context.target_url
            orch.context.target_url = inp.url
            try:
                reps = await orch.assess_xss(xss, {inp.parameter: "benign"})
            finally:
                orch.context.target_url = orig
        spent = sum(r.budget_reservation_count for r in reps)
        return ToolExecutionResult("xss.assess", "OK", TestOutcome.PRESENT if any(r.outcome.value == "VERIFIED" for r in reps) else TestOutcome.INCONCLUSIVE, spent, f"xss checked {inp.parameter}")

    async def _h_xss_stored(_c, inp: StoredXSSInput):
        rep = await ext_xss.verify_stored(write_url=inp.write_url, read_url=inp.read_url, parameter=inp.parameter, candidate_fp=f"stored:{inp.write_url}:{inp.parameter}")
        orch.record_verification_report(rep)
        return ToolExecutionResult("xss.stored", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_ssrf(_c, inp: ParamInput):
        rep = await fixtures.verify_ssrf_lab_fixture(inp.url, inp.parameter)
        orch.record_verification_report(rep)
        return ToolExecutionResult("lab.ssrf", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_lfi(_c, inp: ParamInput):
        rep = await fixtures.verify_lfi_lab_fixture(inp.url, inp.parameter, sentinel_filename="sentinel_test.txt", sentinel_token=inp.original_value)
        orch.record_verification_report(rep)
        return ToolExecutionResult("lab.lfi", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_traversal(_c, inp: ParamInput):
        rep = await fixtures.verify_path_traversal_lab_fixture(inp.url, inp.parameter, sentinel_token=inp.original_value)
        orch.record_verification_report(rep)
        return ToolExecutionResult("lab.path_traversal", "OK", _outcome_for(rep), rep.request_count, rep.reason)

    async def _h_cmdi(_c, inp: ParamInput):
        reps = await orch.assess_cmdi(
            cmdi,
            {inp.parameter: inp.original_value},
            target_url=inp.url,
            parameter_location=inp.parameter_location,
            method=inp.method,
        )
        spent = sum(r.request_count for r in reps)
        outcome = TestOutcome.PRESENT if any(r.outcome.value == "CONFIRMED" for r in reps) else TestOutcome.INCONCLUSIVE
        return ToolExecutionResult("cmdi.assess", "OK", outcome, spent, f"cmdi checked {inp.parameter}")

    async def _h_authz(_c, inp: UrlInput):
        if session_vault is None:
            return ToolExecutionResult("authz.matrix", "SKIPPED", TestOutcome.SKIPPED, 0, "no SessionVault configured")
        return ToolExecutionResult("authz.matrix", "OK", TestOutcome.INCONCLUSIVE, 0, "authz matrix requires AuthzEndpointSpec list")

    # Register all 24 governed capabilities.
    reg.register(ToolSpec("surface.discover", "Bounded GET discovery", ToolRiskLevel.PASSIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "GET")], (RECON_DISCOVERY_WORKER,), 1, ("OBSERVATION",), _h_discover))
    reg.register(ToolSpec("exposure.assess", "Exposed artifact & synthetic canary check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "GET")], (RECON_DISCOVERY_WORKER,), 2, ("VERIFICATION",), _h_exposure))
    reg.register(ToolSpec("headers.assess", "Defensive response header check", ToolRiskLevel.PASSIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "GET")], (API_LOGIC_WORKER,), 1, ("VERIFICATION",), _h_headers))
    reg.register(ToolSpec("cors.assess", "Credentialed CORS reflection check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "GET")], (API_LOGIC_WORKER,), 2, ("VERIFICATION",), _h_cors))
    reg.register(ToolSpec("csrf.assess", "Cross-origin POST CSRF check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "POST")], (API_LOGIC_WORKER,), 1, ("VERIFICATION",), _h_csrf))
    reg.register(ToolSpec("open_redirect.assess", "Synthetic canary open redirect check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (API_LOGIC_WORKER,), 3, ("VERIFICATION",), _h_redirect))
    reg.register(ToolSpec("graphql.introspection", "GraphQL benign introspection check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "POST")], (API_LOGIC_WORKER,), 2, ("VERIFICATION",), _h_gql_intro))
    reg.register(ToolSpec("rate_limit.assess", "Bounded rate-limit header/429 check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "GET")], (API_LOGIC_WORKER,), 5, ("VERIFICATION",), _h_rate_limit))
    reg.register(ToolSpec("websocket.origin", "WebSocket Upgrade Origin handshake check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "GET")], (API_LOGIC_WORKER,), 1, ("VERIFICATION",), _h_ws_origin))
    reg.register(ToolSpec("api.excessive_exposure", "API sensitive key/canary exposure check", ToolRiskLevel.PASSIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "GET")], (API_LOGIC_WORKER,), 1, ("VERIFICATION",), _h_excessive))
    reg.register(ToolSpec("api.mass_assignment", "Disposable mass assignment check", ToolRiskLevel.STATE_CHANGING, ApprovalLevel.OPERATOR_REQUIRED, ProfileUpdateInput, lambda i: [(i.update_url, "POST"), (i.read_url, "GET")], (API_LOGIC_WORKER,), 2, ("VERIFICATION",), _h_mass_assign))
    reg.register(ToolSpec("upload.canary", "Disposable inert HTML upload canary", ToolRiskLevel.STATE_CHANGING, ApprovalLevel.OPERATOR_REQUIRED, UrlInput, lambda i: [(i.url, "POST")], (API_LOGIC_WORKER,), 1, ("VERIFICATION",), _h_upload))
    reg.register(ToolSpec("logic.race", "Bounded 4-req disposable race check", ToolRiskLevel.STATE_CHANGING, ApprovalLevel.OPERATOR_REQUIRED, UrlInput, lambda i: [(i.url, "POST")], (API_LOGIC_WORKER,), 4, ("VERIFICATION",), _h_race))
    reg.register(ToolSpec("sqli.assess", "Safe Boolean SQLi screen & verify", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (INJECTION_WORKER,), 3, ("VERIFICATION",), _h_sqli))
    reg.register(ToolSpec("xss.assess", "Safe reflected XSS screen & Chromium proof", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (INJECTION_WORKER,), 2, ("VERIFICATION",), _h_xss))
    reg.register(ToolSpec("xss.dom", "Isolated Chromium DOM XSS check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (VERIFICATION_WORKER,), 1, ("VERIFICATION",), lambda c, i: ext_xss_wrap(ext_xss, orch, "DOM_XSS", "xss.dom", i)))
    reg.register(ToolSpec("xss.attribute", "Isolated Chromium attribute XSS check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (VERIFICATION_WORKER,), 1, ("VERIFICATION",), lambda c, i: ext_xss_wrap(ext_xss, orch, "XSS_REFLECTED_ATTRIBUTE", "xss.attribute", i)))
    reg.register(ToolSpec("xss.js_string", "Isolated Chromium JS-string XSS check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (VERIFICATION_WORKER,), 1, ("VERIFICATION",), lambda c, i: ext_xss_wrap(ext_xss, orch, "XSS_REFLECTED_JS_STRING", "xss.js_string", i)))
    reg.register(ToolSpec("xss.stored", "Disposable stored XSS Chromium proof", ToolRiskLevel.STATE_CHANGING, ApprovalLevel.OPERATOR_REQUIRED, StoredXSSInput, lambda i: [(i.write_url, "POST"), (i.read_url, "GET")], (VERIFICATION_WORKER,), 2, ("VERIFICATION",), _h_xss_stored))
    reg.register(ToolSpec("authz.matrix", "Multi-role authorization matrix check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, UrlInput, lambda i: [(i.url, "GET")], (AUTH_AUTHZ_WORKER,), 2, ("VERIFICATION",), _h_authz))
    reg.register(ToolSpec("lab.ssrf", "Loopback-only owned callback SSRF check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (INJECTION_WORKER,), 1, ("VERIFICATION",), _h_ssrf))
    reg.register(ToolSpec("lab.lfi", "Loopback-only disposable sentinel LFI check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (INJECTION_WORKER,), 2, ("VERIFICATION",), _h_lfi))
    reg.register(ToolSpec("lab.path_traversal", "Loopback-only relative sentinel traversal", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET")], (INJECTION_WORKER,), 2, ("VERIFICATION",), _h_traversal))
    reg.register(ToolSpec("cmdi.assess", "Loopback-only split-nonce printf CMDi check", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, ParamInput, lambda i: [(i.url, "GET" if i.parameter_location.upper() == "QUERY" else "POST")], (INJECTION_WORKER,), 3, ("VERIFICATION",), _h_cmdi))
    # External Nuclei observations: operator-approved only, bounded scanner
    # container on the lab network; results are hypotheses, never findings.
    reg.register(build_nuclei_tool_spec(NucleiRunner(scope)))
    return reg


async def ext_xss_wrap(ext_xss: ExtendedXSSVerifier, orch: AssessmentOrchestrator, kind: str, tid: str, inp: ParamInput) -> ToolExecutionResult:
    rep = await ext_xss.verify_reflected_or_dom(
        context_kind=kind, target_url=inp.url, parameter=inp.parameter, candidate_fp=f"{tid}:{inp.url}:{inp.parameter}"
    )
    orch.record_verification_report(rep)
    outcome = TestOutcome.PRESENT if rep.outcome == VerificationOutcome.VERIFIED else (TestOutcome.ABSENT if rep.outcome == VerificationOutcome.REJECTED else TestOutcome.INCONCLUSIVE)
    return ToolExecutionResult(tid, "OK", outcome, rep.request_count, rep.reason)


class Adapter2PipelineRunner:
    """Runs the complete governed Adapter 2 pipeline via Planner + ToolRegistry + Workers."""

    def __init__(
        self,
        orchestrator: AssessmentOrchestrator,
        *,
        approval_gate: Optional[ApprovalGate] = None,
        enable_lab_fixtures: bool = False,
        model_router: Optional[ModelRouter] = None,
        max_concurrency: int = 3,
        seed_parameter_values: Optional[Dict[str, str]] = None,
        source_hint_bundle: Optional[SourceHintBundle] = None,
        check_exposures: bool = True,
    ) -> None:
        self.orchestrator = orchestrator
        self.approval_gate = approval_gate or ApprovalGate()
        self.enable_lab_fixtures = bool(enable_lab_fixtures)
        self.model_router = model_router
        self.max_concurrency = max(1, int(max_concurrency))
        self.seed_parameter_values = dict(seed_parameter_values or {})
        self.source_hint_bundle = source_hint_bundle
        self.check_exposures = bool(check_exposures)

    async def run(
        self,
        *,
        max_cycles: int = 4,
        report_json_path: Optional[str] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> PipelineExecutionSummary:
        if self.source_hint_bundle is not None:
            ingest_source_hints(
                self.source_hint_bundle,
                base_url=self.orchestrator.context.target_url,
                inventory=self.orchestrator.asset_inventory,
                ledger=self.orchestrator.ledger,
                parent_goal_id=self.orchestrator.session.root_goal_id,
            )

        reg = build_default_tool_registry(
            self.orchestrator,
            approval_gate=self.approval_gate,
            enable_lab_fixtures=self.enable_lab_fixtures,
        )
        planner = AutonomousPlanner(
            inventory=self.orchestrator.asset_inventory,
            ledger=self.orchestrator.ledger,
            tool_registry=reg,
            budget_manager=self.orchestrator.context.budget_manager,
            scan_id=self.orchestrator.context.scan_id,
            target_url=self.orchestrator.context.target_url,
            root_goal_id=self.orchestrator.session.root_goal_id,
            model_router=self.model_router,
            max_intents_per_cycle=24,
            seed_parameter_values=self.seed_parameter_values,
            enable_lab_fixtures=self.enable_lab_fixtures,
            check_exposures=self.check_exposures,
        )
        coord = WorkerCoordinator(
            ledger=self.orchestrator.ledger,
            tool_registry=reg,
            scope_engine=self.orchestrator.context.scope_engine,
            budget_manager=self.orchestrator.context.budget_manager,
            scan_id=self.orchestrator.context.scan_id,
            max_concurrency=self.max_concurrency,
        )
        auto_res = await coord.run_autonomous(planner, max_cycles=max_cycles, cancel_event=cancel_event)
        assessment = await self.orchestrator.finalize(report_json_path)
        used = self.orchestrator.context.budget_manager.used(
            self.orchestrator.context.scan_id,
            self.orchestrator.context.target_url,
        )
        return PipelineExecutionSummary(
            assessment=assessment,
            autonomous_run=auto_res,
            tool_count=len(reg.list_tools()),
            requests_used=used,
        )
