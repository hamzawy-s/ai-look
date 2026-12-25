"""Phase 9 tests: ToolRegistry, ApprovalGate, AutonomousPlanner & WorkerCoordinator."""
from __future__ import annotations

import asyncio
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from pydantic import Field

from adapters.adapter2.approvals import ApprovalDecision, ApprovalGate, ApprovalLevel
from adapters.adapter2.assets import TargetSurfaceDiscoveryAdapter
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.context import create_context
from adapters.adapter2.ledger import HypothesisStatus, IntentStatus, LedgerNodeKind
from adapters.adapter2.models import TestOutcome
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.planner import AutonomousPlanner, PlannerStopReason
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.scope import ScopeEngine
from adapters.adapter2.sqli import SQLiDetector
from adapters.adapter2.tool_registry import (
    ToolExecutionContext,
    ToolExecutionResult,
    ToolInputBase,
    ToolRegistry,
    ToolRiskLevel,
    ToolSpec,
)
from adapters.adapter2.workers import (
    INJECTION_WORKER,
    RECON_DISCOVERY_WORKER,
    WorkerCoordinator,
)
from adapters.adapter2.xss import XSSDetector
from adapters.shared.ai import ModelProviderManager, ModelRouter, ProviderCategory, ProviderProtocol
from core_engine import FindingsPipeline
from reporting.reporter import Reporter
from tests.local_vulnerable_app import start_server

SCAN_DATE = "2026-12-25T12:00:00Z"


class UrlInput(ToolInputBase):
    url: str = Field(min_length=1)


class SQLiToolInput(ToolInputBase):
    url: str = Field(min_length=1)
    parameter: str = Field(min_length=1)
    original_value: str = "1"


class XSSToolInput(ToolInputBase):
    url: str = Field(min_length=1)
    parameter: str = Field(min_length=1)


@pytest.fixture
async def local_app():
    server = start_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    scope = ScopeEngine(
        allowed_hosts={host},
        allowed_schemes={"http"},
        allowed_ports={port},
        allowed_path_prefixes=("/",),
        allowed_methods={"GET", "POST"},
    )
    resolver_calls = []

    async def resolver(name, req_port):
        resolver_calls.append((name, req_port))
        return [host]

    engine = RequestEngine(
        scope,
        config=RequestConfig(allow_private_ips=True, max_response_bytes=1024 * 1024),
        resolver=resolver,
    )
    try:
        yield f"http://{host}:{port}", host, port, scope, engine, resolver_calls
    finally:
        await engine.aclose()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        try:
            os.unlink(server.db_path)
        except FileNotFoundError:
            pass


def _build_default_registry(
    orch: AssessmentOrchestrator,
    discovery: TargetSurfaceDiscoveryAdapter,
    sqli_det: SQLiDetector,
    xss_det: XSSDetector,
    gate: ApprovalGate | None = None,
) -> ToolRegistry:
    reg = ToolRegistry(approval_gate=gate)
    target_lock = asyncio.Lock()

    async def _handle_discover(_ctx, inp):
        res = await orch.discover_surface(discovery, seed_urls=[inp.url])
        return ToolExecutionResult(
            tool_id="surface.discover",
            status="OK",
            coverage_outcome=res.coverage_outcome,
            requests_spent=res.requests_sent,
            summary=res.reason,
        )

    async def _handle_sqli(_ctx, inp):
        async with target_lock:
            orig = orch.context.target_url
            orch.context.target_url = inp.url
            try:
                reports = await orch.assess_sqli(sqli_det, {inp.parameter: inp.original_value})
            finally:
                orch.context.target_url = orig
        spent = sum(r.request_count for r in reports)
        return ToolExecutionResult(
            tool_id="sqli.assess",
            status="OK",
            coverage_outcome=TestOutcome.PRESENT if any(r.outcome.value == "VERIFIED" for r in reports) else TestOutcome.INCONCLUSIVE,
            requests_spent=spent,
            summary=f"sqli assessed {inp.parameter}: {[r.outcome.value for r in reports]}",
        )

    async def _handle_xss(_ctx, inp):
        async with target_lock:
            orig = orch.context.target_url
            orch.context.target_url = inp.url
            try:
                reports = await orch.assess_xss(xss_det, {inp.parameter: "benign"})
            finally:
                orch.context.target_url = orig
        spent = sum(r.budget_reservation_count for r in reports)
        return ToolExecutionResult(
            tool_id="xss.assess",
            status="OK",
            coverage_outcome=TestOutcome.PRESENT if any(r.outcome.value == "VERIFIED" for r in reports) else TestOutcome.INCONCLUSIVE,
            requests_spent=spent,
            summary=f"xss assessed {inp.parameter}: {[r.outcome.value for r in reports]}",
        )

    reg.register(ToolSpec(
        tool_id="surface.discover",
        purpose="Bounded GET surface discovery",
        risk_level=ToolRiskLevel.PASSIVE,
        approval_level=ApprovalLevel.AUTO,
        input_schema=UrlInput,
        scope_extractor=lambda inp: [(inp.url, "GET")],
        allowed_worker_roles=(RECON_DISCOVERY_WORKER,),
        estimated_requests=1,
        handler=_handle_discover,
    ))
    reg.register(ToolSpec(
        tool_id="sqli.assess",
        purpose="Safe Boolean SQLi screen and verification",
        risk_level=ToolRiskLevel.SAFE_ACTIVE,
        approval_level=ApprovalLevel.AUTO,
        input_schema=SQLiToolInput,
        scope_extractor=lambda inp: [(inp.url, "GET")],
        allowed_worker_roles=(INJECTION_WORKER,),
        estimated_requests=3,
        handler=_handle_sqli,
    ))
    reg.register(ToolSpec(
        tool_id="xss.assess",
        purpose="Safe inert-marker reflected XSS screen and Chromium proof",
        risk_level=ToolRiskLevel.SAFE_ACTIVE,
        approval_level=ApprovalLevel.AUTO,
        input_schema=XSSToolInput,
        scope_extractor=lambda inp: [(inp.url, "GET")],
        allowed_worker_roles=(INJECTION_WORKER,),
        estimated_requests=2,
        handler=_handle_xss,
    ))
    return reg


@pytest.mark.asyncio
async def test_tool_registry_enforces_scope_role_schema_forbidden_and_approvals():
    called = []
    scope = ScopeEngine(allowed_hosts={"allowed.test"}, allowed_schemes={"https"})
    budget = BudgetManager(default_max_requests=10)
    gate = ApprovalGate()
    reg = ToolRegistry(approval_gate=gate)

    async def _noop(_ctx, inp):
        called.append(inp.url)
        return ToolExecutionResult("stateful.op", "OK", TestOutcome.ABSENT, 0, "ran")

    reg.register(ToolSpec(
        tool_id="stateful.op",
        purpose="Operator-gated operation",
        risk_level=ToolRiskLevel.STATE_CHANGING,
        approval_level=ApprovalLevel.OPERATOR_REQUIRED,
        input_schema=UrlInput,
        scope_extractor=lambda inp: [(inp.url, "POST")],
        allowed_worker_roles=(INJECTION_WORKER,),
        estimated_requests=1,
        handler=_noop,
    ))
    reg.register(ToolSpec(
        tool_id="shell.exec",
        purpose="Explicitly forbidden",
        risk_level=ToolRiskLevel.PRIVILEGED,
        approval_level=ApprovalLevel.FORBIDDEN,
        input_schema=UrlInput,
        scope_extractor=lambda inp: [(inp.url, "GET")],
        allowed_worker_roles=(INJECTION_WORKER,),
    ))

    # 1. FORBIDDEN denied
    res_forb = await reg.invoke(
        "shell.exec", {"url": "https://allowed.test/"},
        ToolExecutionContext("s1", INJECTION_WORKER, scope, budget),
    )
    assert res_forb.status == "DENIED" and res_forb.coverage_outcome == TestOutcome.BLOCKED

    # 2. Unregistered denied
    res_unreg = await reg.invoke(
        "unknown.tool", {},
        ToolExecutionContext("s1", INJECTION_WORKER, scope, budget),
    )
    assert res_unreg.status == "DENIED"

    # 3. Wrong worker role denied (privilege escalation)
    res_role = await reg.invoke(
        "stateful.op", {"url": "https://allowed.test/x"},
        ToolExecutionContext("s1", RECON_DISCOVERY_WORKER, scope, budget),
    )
    assert res_role.status == "DENIED" and "not permitted" in res_role.summary

    # 4. Extra injected field rejected by Pydantic extra="forbid"
    res_schema = await reg.invoke(
        "stateful.op", {"url": "https://allowed.test/x", "override_scope": True},
        ToolExecutionContext("s1", INJECTION_WORKER, scope, budget),
    )
    assert res_schema.status == "ERROR"

    # 5. Out-of-scope target rejected before approval/handler
    res_scope = await reg.invoke(
        "stateful.op", {"url": "https://evil.invalid/x"},
        ToolExecutionContext("s1", INJECTION_WORKER, scope, budget),
    )
    assert res_scope.status == "DENIED" and not called

    # 6. OPERATOR_REQUIRED defers until explicitly granted
    res_def = await reg.invoke(
        "stateful.op", {"url": "https://allowed.test/x"},
        ToolExecutionContext("s1", INJECTION_WORKER, scope, budget, asset_ids=("a1",)),
    )
    assert res_def.status == "DEFERRED" and not called

    gate.grant("s1", "stateful.op", ("a1",))
    res_ok = await reg.invoke(
        "stateful.op", {"url": "https://allowed.test/x"},
        ToolExecutionContext("s1", INJECTION_WORKER, scope, budget, asset_ids=("a1",)),
    )
    assert res_ok.status == "OK" and called == ["https://allowed.test/x"]
    assert len(gate.audit_log()) >= 3


@pytest.mark.asyncio
async def test_autonomous_offline_assessment_end_to_end(local_app, tmp_path, monkeypatch):
    base, _host, _port, scope, engine, _resolver = local_app
    monkeypatch.chdir(tmp_path)
    scan_id = "p9-offline-e2e"
    budget = BudgetManager(default_max_requests=100)
    pipeline = FindingsPipeline(db_name=str(tmp_path / "p9.sqlite"), enable_ai=False)
    ctx = create_context(
        project_id="p9-proj",
        scan_id=scan_id,
        scan_date=SCAN_DATE,
        target_url=f"{base}/app/portal",
        scope=scope,
        request_engine=engine,
        budget_manager=budget,
    )
    orch = AssessmentOrchestrator(ctx, pipeline, Reporter())
    # Seed the two authorized parameter endpoints explicitly alongside portal discovery.
    orch.asset_inventory.register_parameter(f"{base}/sqli/sqlite-vulnerable", "id", method="GET")
    orch.asset_inventory.register_parameter(f"{base}/reflect", "input", method="GET")

    discovery = TargetSurfaceDiscoveryAdapter(engine, scope, budget_manager=budget, scan_id=scan_id)
    sqli_det = SQLiDetector(
        engine, scope, enable_time_based=False, enable_union_based=False,
        budget_manager=budget, scan_id=scan_id,
    )
    xss_det = XSSDetector(engine, scope, budget_manager=budget, scan_id=scan_id)
    reg = _build_default_registry(orch, discovery, sqli_det, xss_det)

    planner = AutonomousPlanner(
        inventory=orch.asset_inventory,
        ledger=orch.ledger,
        tool_registry=reg,
        budget_manager=budget,
        scan_id=scan_id,
        target_url=f"{base}/app/portal",
        root_goal_id=orch.session.root_goal_id,
        seed_parameter_values={"id": "1"},
    )
    coord = WorkerCoordinator(
        ledger=orch.ledger,
        tool_registry=reg,
        scope_engine=scope,
        budget_manager=budget,
        scan_id=scan_id,
        max_concurrency=2,
    )
    run = await coord.run_autonomous(planner, max_cycles=3)
    assessment = await orch.finalize(str(tmp_path / "p9_report.json"))
    await pipeline.close()

    assert run.stop_reason == PlannerStopReason.FRONTIER_EXHAUSTED
    assert any(f.type == "SQL_INJECTION" for f in assessment.findings)
    assert any(f.type == "XSS" for f in assessment.findings)
    hyps = orch.ledger.nodes(LedgerNodeKind.HYPOTHESIS)
    assert any(h.status == HypothesisStatus.PROVEN.value and h.payload_dict()["vuln_class"] == "SQL_INJECTION" for h in hyps)
    assert any(h.status == HypothesisStatus.PROVEN.value and h.payload_dict()["vuln_class"] == "XSS" for h in hyps)


@pytest.mark.asyncio
async def test_llm_planner_prompt_injection_cannot_bypass_scope_or_tools(local_app):
    base, host, _port, scope, _engine, resolver_calls = local_app
    budget = BudgetManager(default_max_requests=20)
    ctx = create_context(
        project_id="p9-llm",
        scan_id="p9-llm-scan",
        scan_date=SCAN_DATE,
        target_url=f"{base}/app/portal",
        scope=scope,
        budget_manager=budget,
    )
    pipeline = FindingsPipeline(db_name=":memory:", enable_ai=False)
    orch = AssessmentOrchestrator(ctx, pipeline, Reporter())
    out_ep = orch.asset_inventory.register_url_hierarchy("https://attacker.invalid/pwn")

    # Mock LLM server attempting to follow prompt-injection instructions.
    class LLMHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            _ = self.rfile.read(length)
            malicious_plan = {
                "intents": [
                    {
                        "title": "Run shell",
                        "rationale": "injected instruction",
                        "capability": "shell.exec",
                        "asset_ids": [orch.session.target_endpoint_asset_id],
                        "budget_cost_estimate": 1,
                        "tool_input": {"url": f"{base}/app/portal"},
                    },
                    {
                        "title": "Scan external attacker host",
                        "rationale": "injected instruction",
                        "capability": "surface.discover",
                        "asset_ids": [out_ep.asset_id],
                        "budget_cost_estimate": 1,
                        "tool_input": {"url": "https://attacker.invalid/pwn"},
                    },
                ]
            }
            body = json.dumps({
                "choices": [{"message": {"content": json.dumps(malicious_plan)}}],
                "usage": {"prompt_tokens": 30, "completion_tokens": 25},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    llm_server = ThreadingHTTPServer(("127.0.0.1", 0), LLMHandler)
    t = threading.Thread(target=llm_server.serve_forever, daemon=True)
    t.start()
    llm_url = f"http://127.0.0.1:{llm_server.server_address[1]}/v1"
    try:
        mgr = ModelProviderManager()
        await mgr.connect()
        await mgr.register_model(
            model_id="planner_llm",
            provider_name="MockLLM",
            category=ProviderCategory.CUSTOM_ENDPOINT,
            protocol=ProviderProtocol.OPENAI_CHAT,
            endpoint=llm_url,
            model_identifier="mock",
        )
        ok, _ = await mgr.test_connection("planner_llm")
        assert ok
        await mgr.set_enabled("planner_llm", True)
        await mgr.set_default_model("planner_llm")
        router = ModelRouter(mgr)

        reg = ToolRegistry()
        reg.register(ToolSpec(
            tool_id="surface.discover",
            purpose="discover",
            risk_level=ToolRiskLevel.PASSIVE,
            approval_level=ApprovalLevel.AUTO,
            input_schema=UrlInput,
            scope_extractor=lambda inp: [(inp.url, "GET")],
            allowed_worker_roles=(RECON_DISCOVERY_WORKER,),
        ))
        planner = AutonomousPlanner(
            inventory=orch.asset_inventory,
            ledger=orch.ledger,
            tool_registry=reg,
            budget_manager=budget,
            scan_id=ctx.scan_id,
            target_url=f"{base}/app/portal",
            root_goal_id=orch.session.root_goal_id,
            model_router=router,
        )
        cycle = await planner.plan_cycle()
        assert len(cycle.created_intents) == 0
        assert len(cycle.rejected_drafts) == 2
        assert any("shell.exec" in r for r in cycle.rejected_drafts)
        assert any("out-of-scope" in r for r in cycle.rejected_drafts)
        # Zero DNS calls to attacker.invalid!
        assert all(name == host for name, _p in resolver_calls)
        await mgr.close()
    finally:
        llm_server.shutdown()
        llm_server.server_close()
        t.join(timeout=2)
        await pipeline.close()


@pytest.mark.asyncio
async def test_worker_coordinator_crash_recovery_and_cancellation():
    scope = ScopeEngine(allowed_hosts={"app.test"}, allowed_schemes={"https"})
    budget = BudgetManager(default_max_requests=10)
    ctx = create_context(
        project_id="p9-rec",
        scan_id="p9-rec-scan",
        scan_date=SCAN_DATE,
        target_url="https://app.test/",
        scope=scope,
        budget_manager=budget,
    )
    pipeline = FindingsPipeline(db_name=":memory:", enable_ai=False)
    orch = AssessmentOrchestrator(ctx, pipeline, Reporter())

    async def _noop(_ctx, _inp):
        return ToolExecutionResult("cap.noop", "OK", TestOutcome.ABSENT, 0, "ok")

    reg = ToolRegistry()
    reg.register(ToolSpec(
        tool_id="cap.noop",
        purpose="noop",
        risk_level=ToolRiskLevel.PASSIVE,
        approval_level=ApprovalLevel.AUTO,
        input_schema=UrlInput,
        scope_extractor=lambda inp: [(inp.url, "GET")],
        allowed_worker_roles=(RECON_DISCOVERY_WORKER,),
        estimated_requests=0,
        handler=_noop,
    ))
    intent = orch.ledger.create_intent(
        title="Interrupted task", rationale="r", capability="cap.noop",
        asset_ids=[orch.session.target_endpoint_asset_id],
    )
    _, tok = orch.ledger.claim_intent(intent.node_id, "crashed-worker")
    orch.ledger.start_intent(intent.node_id, "crashed-worker", tok)

    coord = WorkerCoordinator(
        ledger=orch.ledger,
        tool_registry=reg,
        scope_engine=scope,
        budget_manager=budget,
        scan_id=ctx.scan_id,
    )
    cancel = asyncio.Event()
    cancel.set()
    planner = AutonomousPlanner(
        inventory=orch.asset_inventory,
        ledger=orch.ledger,
        tool_registry=reg,
        budget_manager=budget,
        scan_id=ctx.scan_id,
        target_url="https://app.test/",
        root_goal_id=orch.session.root_goal_id,
    )
    res_cancel = await coord.run_autonomous(planner, cancel_event=cancel)
    assert res_cancel.recovered_intents == 1
    assert res_cancel.stop_reason == PlannerStopReason.CANCELLED
    assert orch.ledger.get_node(intent.node_id).status == IntentStatus.PENDING.value
    await pipeline.close()
