"""Thin application service wrapping AI Look Core Engine and Adapter 2."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Set, Tuple

import aiosqlite
from pydantic import ValidationError

from adapters.adapter2.app_intelligence import (
    ApplicationStateGraph,
    DiscoveryIntelligenceAnalyzer,
    GovernedTrafficRecorder,
)
from adapters.adapter2.approvals import ApprovalGate
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.authz_intelligence import (
    AuthzClassification,
    AuthzPolicyKind,
    DeclarativeAuthzSpec,
    IdentityCatalog,
    IdentityRoleKind,
)
from adapters.adapter2.benchmark_platform import (
    BenchmarkRunner,
    EvaluationMode,
    GroundTruthState,
    TrialResult,
    TrialScenarioOutcome,
    build_default_eval_dataset,
)
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.cli import load_scope_policy_file
from adapters.adapter2.context import create_context
from adapters.adapter2.mission import (
    MissionController,
    MissionStatus,
    MissionStore,
    ScopePolicyDriftError,
    TaskDependencyCycleError,
    TaskState,
    compute_scope_policy_digest,
    _validate_transition,
)
from adapters.adapter2.mission_view import build_mission_dashboard_snapshot
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.pipeline_runner import Adapter2PipelineRunner, build_default_tool_registry
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.retest import RetestEngine, build_default_retest_runners
from adapters.adapter2.session import AssessmentLedgerStore
from adapters.shared.ai.manager import (
    ModelProviderManager,
    ProviderConfigError,
    ProviderNotTestedError,
)
from adapters.shared.ai.models import PROVIDER_PRESETS, ProviderCategory, ProviderProtocol
from adapters.shared.ai.orchestration import (
    FrontierModelReadinessRegistry,
    ModelPerformanceRegistry,
    SpecialistAgentRole,
)
from ai_intelligence.bridge import (
    generate_validated_report,
    llm_status as ai_llm_status,
    vault_provider_slots,
)
from ai_intelligence.enrichment import EnrichmentOptions, FindingEnricher
from ai_intelligence.knowledge_update import KnowledgeUpdater
from ai_intelligence.providers import resolve_profile
from ai_intelligence.serving import serving_status
from core_engine import DatabaseManager, FindingsPipeline
from reporting.reporter import Reporter

from .ai_control import (
    DEFAULT_PRESET,
    PRESET_IDS,
    build_components,
    preset_config,
    serving_snapshot,
)
from .schemas import (
    AddMissionTaskRequest,
    CreateMissionRequest,
    GenerateReportRequest,
    IngestHarRequest,
    KnowledgeUpdateRequest,
    MissionTransitionRequest,
    RagSearchRequest,
    RegisterProviderRequest,
    RetestRequest,
    RunAssessmentRequest,
    RunMissionRequest,
    ScopePolicyInput,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class ServiceError(RuntimeError):
    """Structured error carrying HTTP status code and safe client-facing message."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def _specialist_role_specs() -> List[Dict[str, Any]]:
    return [
        {
            "role": SpecialistAgentRole.STRATEGIC_PLANNER.value,
            "ai_role": "ASSESSMENT_PLANNER",
            "schema": "PlannerDraftOutput",
            "fields": ["objective_summary", "priorities", "suggested_capabilities"],
            "purpose": "Decomposes mission objectives into prioritized capability drafts.",
            "authoritative_security_decision": False,
        },
        {
            "role": SpecialistAgentRole.APPLICATION_RESEARCH_AGENT.value,
            "ai_role": "RECON_REASONING",
            "schema": "AppResearchOutput",
            "fields": ["route_summary", "unknowns", "api_groups"],
            "purpose": "Interprets passive application state graphs and highlights unknowns.",
            "authoritative_security_decision": False,
        },
        {
            "role": SpecialistAgentRole.SECURITY_REASONING_AGENT.value,
            "ai_role": "HYPOTHESIS_ANALYSIS",
            "schema": "SecurityHypothesisOutput",
            "fields": ["hypothesis_id", "vuln_class", "target_url", "parameter", "proposed_capability", "rationale", "evidence_citations", "missing_proof"],
            "purpose": "Proposes structured, evidence-cited hypotheses for deterministic testing.",
            "authoritative_security_decision": False,
        },
        {
            "role": SpecialistAgentRole.AUTHENTICATION_INTELLIGENCE_AGENT.value,
            "ai_role": "ATTACK_CHAIN_REASONING",
            "schema": "AuthIntelligenceOutput",
            "fields": ["identity_summary", "missing_authz_specs", "role_boundaries"],
            "purpose": "Identifies missing declarative authorization specs and role boundaries.",
            "authoritative_security_decision": False,
        },
        {
            "role": SpecialistAgentRole.INDEPENDENT_CRITIC.value,
            "ai_role": "EVIDENCE_INTERPRETATION",
            "schema": "CriticReviewOutput",
            "fields": ["verdict", "contradictions", "weak_assumptions", "notes"],
            "purpose": "Routed to a distinct model to challenge weak assumptions and contradictions.",
            "authoritative_security_decision": False,
        },
        {
            "role": SpecialistAgentRole.VERIFICATION_COORDINATOR.value,
            "ai_role": "EVIDENCE_INTERPRETATION",
            "schema": "VerificationCoordinatorOutput",
            "fields": ["selected_verifier", "required_evidence", "requires_negative_control", "can_confirm_directly"],
            "purpose": "Maps hypotheses to deterministic verifiers (can_confirm_directly=False locked).",
            "authoritative_security_decision": False,
        },
        {
            "role": SpecialistAgentRole.REMEDIATION_AGENT.value,
            "ai_role": "REPORT_GENERATION",
            "schema": "RemediationAdviceOutput",
            "fields": ["root_cause", "fix_summary", "regression_checks"],
            "purpose": "Produces remediation summaries and regression check ideas for confirmed findings.",
            "authoritative_security_decision": False,
        },
    ]


class AILookApplicationService:
    """Centralized loopback backend coordinator for the AI Look Web Console."""

    def __init__(
        self,
        *,
        db_path: str = "data/lifecycle.db",
        workspace_root: Optional[Path] = None,
    ) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        db_p = Path(db_path)
        self.db_path = str(db_p if db_p.is_absolute() else (self.workspace_root / db_p))
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.started_at = _utc_now()
        self._subscribers: Set[asyncio.Queue] = set()
        self._bg_tasks: Dict[str, asyncio.Task] = {}
        self._assessment_jobs: Dict[str, Dict[str, Any]] = {}
        self._benchmark_history: List[Dict[str, Any]] = []
        self._perf_registry = ModelPerformanceRegistry()
        self._ai_manager = ModelProviderManager(db_path=self.db_path)
        self._ai_connected = False
        self._ai_preset: str = DEFAULT_PRESET
        self._ai_lock = asyncio.Lock()

    async def startup(self) -> None:
        # Ensure core DB tables exist early without modifying core_engine.py.
        db = DatabaseManager(self.db_path)
        await db.connect()
        await db.close()
        mstore = MissionStore(self.db_path)
        await mstore.connect()
        await mstore.close()
        lstore = AssessmentLedgerStore(self.db_path)
        await lstore.connect()
        await lstore.close()
        from adapters.adapter3.store import Adapter3Store

        a3store = Adapter3Store(self.db_path)
        await a3store.connect()
        await a3store.close()
        from platform_governance.store import PlatformGovernanceStore

        pgstore = PlatformGovernanceStore(self.db_path)
        await pgstore.connect()
        await pgstore.close()
        async with self._ai_lock:
            if not self._ai_connected:
                await self._ai_manager.connect()
                self._ai_connected = True

    async def shutdown(self) -> None:
        for task in list(self._bg_tasks.values()):
            if not task.done():
                task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks.values(), return_exceptions=True)
        self._bg_tasks.clear()
        async with self._ai_lock:
            if self._ai_connected:
                await self._ai_manager.close()
                self._ai_connected = False

    # ------------------------------------------------------------------ SSE Bus
    async def subscribe_events(self) -> AsyncIterator[str]:
        queue: asyncio.Queue = asyncio.Queue(maxsize=64)
        self._subscribers.add(queue)
        hello = {"type": "connected", "timestamp": _utc_now(), "db_path": Path(self.db_path).name}
        yield f"data: {json.dumps(hello)}\n\n"
        try:
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(event)}\n\n"
                except asyncio.TimeoutError:
                    yield f": heartbeat {_utc_now()}\n\n"
        finally:
            self._subscribers.discard(queue)

    def _emit_event(self, event_type: str, payload: Dict[str, Any]) -> None:
        evt = {"type": event_type, "timestamp": _utc_now(), "payload": payload}
        for q in list(self._subscribers):
            try:
                q.put_nowait(evt)
            except asyncio.QueueFull:
                pass

    # ---------------------------------------------------------- Path & Scope utils
    def _resolve_workspace_file(self, rel_path: str, *, allowed_exts: Tuple[str, ...] = (".json",)) -> Path:
        raw = (rel_path or "").strip()
        if not raw:
            raise ServiceError(400, "INVALID_PATH", "File path must not be empty.")
        candidate = Path(raw)
        resolved = (candidate if candidate.is_absolute() else (self.workspace_root / candidate)).resolve()
        try:
            resolved.relative_to(self.workspace_root)
        except ValueError:
            raise ServiceError(403, "PATH_OUTSIDE_WORKSPACE", "Path must remain inside the AI Look workspace.")
        if allowed_exts and resolved.suffix.lower() not in allowed_exts:
            raise ServiceError(400, "INVALID_EXTENSION", f"Only {allowed_exts} files are allowed.")
        if not resolved.is_file():
            raise ServiceError(404, "FILE_NOT_FOUND", f"Referenced file not found: {raw}")
        return resolved

    def _build_scope_policy(self, scope_input: ScopePolicyInput) -> Tuple[ScopeAuthorizationPolicy, bool]:
        try:
            if scope_input.scope_file:
                p = self._resolve_workspace_file(scope_input.scope_file, allowed_exts=(".json", ".toml", ".yaml", ".yml"))
                policy = load_scope_policy_file(p)
                return policy, bool(scope_input.allow_private_ips)
            if not scope_input.allowed_hosts:
                raise ServiceError(400, "SCOPE_HOSTS_REQUIRED", "Scope policy requires either scope_file or non-empty allowed_hosts.")
            policy = ScopeAuthorizationPolicy(
                allowed_hosts=tuple(scope_input.allowed_hosts),
                allowed_schemes=tuple(scope_input.allowed_schemes or ("http", "https")),
                allowed_ports=tuple(scope_input.allowed_ports) if scope_input.allowed_ports else None,
                allowed_path_prefixes=tuple(scope_input.allowed_path_prefixes or ("/",)),
                excluded_path_prefixes=tuple(scope_input.excluded_path_prefixes or ()),
                allowed_methods=tuple(m.upper() for m in (scope_input.allowed_methods or ("GET", "POST"))),
                allowed_assessment_types=tuple(scope_input.allowed_assessment_types) if scope_input.allowed_assessment_types else None,
                max_requests_budget=int(scope_input.max_requests_budget),
                max_concurrency=int(scope_input.max_concurrency),
                authorization_reference=scope_input.authorization_reference or None,
                require_reference_for_external=bool(scope_input.require_reference_for_external),
            )
            return policy, bool(scope_input.allow_private_ips)
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(400, "INVALID_SCOPE_POLICY", f"Scope policy rejected: {exc}")

    async def _table_exists(self, conn: aiosqlite.Connection, table_name: str) -> bool:
        async with conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table_name,),
        ) as cur:
            return (await cur.fetchone()) is not None

    # ----------------------------------------------------------- System & Overview
    async def get_health(self) -> Dict[str, Any]:
        active_jobs = sum(1 for t in self._bg_tasks.values() if not t.done())
        return {
            "status": "ok",
            "service": "ai-look-local-api",
            "started_at": self.started_at,
            "db_name": Path(self.db_path).name,
            "active_background_jobs": active_jobs,
            "protected_invariants": {
                "core_engine": "UNMODIFIED_AUTHORITATIVE",
                "scope_engine": "FAIL_CLOSED_ENFORCED",
                "request_engine": "CANONICAL_DNS_PINNED",
                "ai_decision_authority": False,
            },
            "adapters": [
                {"id": "adapter1", "name": "Pre-Deployment Analysis", "status": "PRE_DEPLOYMENT_SEPARATED", "ui_connected": False},
                {"id": "adapter2", "name": "Authorized Live Pentesting", "status": "LIVE_ENGINE_ACTIVE", "ui_connected": True},
                {"id": "adapter3", "name": "Continuous Security Partner", "status": "CONTINUOUS_SEPARATED", "ui_connected": False},
            ],
        }

    async def get_overview(self) -> Dict[str, Any]:
        missions = await self.list_missions()
        findings_data = await self.list_findings(include_artifacts=True)
        ai_data = await self.get_ai_overview()
        reports = await self.list_reports()
        events = await self.list_audit_events(limit=12)

        db_assets = 0
        async with aiosqlite.connect(self.db_path) as conn:
            if await self._table_exists(conn, "assessment_assets"):
                async with conn.execute("SELECT COUNT(*) FROM assessment_assets") as cur:
                    db_assets = int((await cur.fetchone())[0] or 0)
            graph_nodes = 0
            if await self._table_exists(conn, "app_graph_nodes"):
                async with conn.execute("SELECT COUNT(*) FROM app_graph_nodes") as cur:
                    graph_nodes = int((await cur.fetchone())[0] or 0)

        active_missions = sum(1 for m in missions if m.get("status") in ("RUNNING", "READY", "WAITING_APPROVAL"))
        waiting_approvals = sum(1 for m in missions if m.get("status") == "WAITING_APPROVAL")
        live_confirmed = [f for f in findings_data["confirmed_findings"] if f.get("origin") == "LIVE_CORE_DB"]
        artifact_confirmed = [f for f in findings_data["confirmed_findings"] if f.get("origin") == "ARTIFACT_REPORT"]
        readiness = ai_data["readiness_slots"]
        ready_models = sum(1 for s in readiness if s["state"] == "CONFIGURED_AND_TESTED")

        return {
            "counts": {
                "missions_total": len(missions),
                "missions_active": active_missions,
                "waiting_approvals": waiting_approvals,
                "confirmed_findings_live": len(live_confirmed),
                "confirmed_findings_artifacts": len(artifact_confirmed),
                "unverified_candidates": len(findings_data["unverified_candidates"]),
                "discovered_assets": db_assets,
                "app_graph_nodes": graph_nodes,
                "reports_count": len(reports["artifact_files"]) + len(reports["db_scans"]),
                "ai_models_ready": ready_models,
                "ai_slots_total": len(readiness),
            },
            "recent_missions": missions[:5],
            "recent_findings": findings_data["confirmed_findings"][:6],
            "recent_events": events,
            "ai_summary": {
                "ready_models": ready_models,
                "total_slots": len(readiness),
                "restricted_slots": sum(1 for s in readiness if s["state"] == "ACCESS_RESTRICTED_UNAVAILABLE"),
                "authoritative_security_decision": False,
            },
            "active_jobs": list(self._assessment_jobs.values())[:6],
        }

    # ------------------------------------------------------------ Scope & Assess
    def list_scope_files(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        candidates = [
            self.workspace_root / "lab" / "lab-scope.json",
        ]
        for p in candidates:
            if p.is_file():
                try:
                    pol = load_scope_policy_file(p)
                    rel = str(p.relative_to(self.workspace_root)).replace("\\", "/")
                    out.append({
                        "path": rel,
                        "allowed_hosts": list(pol.allowed_hosts),
                        "allowed_schemes": list(pol.allowed_schemes),
                        "allowed_ports": list(pol.allowed_ports) if pol.allowed_ports else [],
                        "allowed_methods": list(pol.allowed_methods),
                        "excluded_path_prefixes": list(pol.excluded_path_prefixes),
                        "max_requests_budget": pol.max_requests_budget,
                        "max_concurrency": pol.max_concurrency,
                        "authorization_reference": pol.authorization_reference or "",
                        "scope_policy_digest": compute_scope_policy_digest(pol),
                    })
                except Exception:
                    continue
        return out

    def validate_scope(self, target_url: str, method: str, scope_input: ScopePolicyInput) -> Dict[str, Any]:
        policy, allow_private = self._build_scope_policy(scope_input)
        clean_method = (method or "GET").upper()
        authorized = False
        reason = "Authorized by policy."
        try:
            authorized = bool(policy.is_authorized(target_url, clean_method))
            if not authorized:
                reason = f"Target {target_url!r} ({clean_method}) is denied by the supplied scope policy."
        except Exception as exc:
            authorized = False
            reason = f"Scope authorization failed closed: {exc}"
        return {
            "authorized": authorized,
            "target_url": target_url,
            "method": clean_method,
            "reason": reason,
            "allow_private_ips": allow_private,
            "scope_policy_digest": compute_scope_policy_digest(policy),
            "max_requests_budget": policy.max_requests_budget,
            "max_concurrency": policy.max_concurrency,
            "authorization_reference": policy.authorization_reference or "",
            "allowed_hosts": list(policy.allowed_hosts),
            "allowed_ports": list(policy.allowed_ports) if policy.allowed_ports else [],
        }

    async def list_assessments(self) -> Dict[str, Any]:
        sessions: List[Dict[str, Any]] = []
        async with aiosqlite.connect(self.db_path) as conn:
            if await self._table_exists(conn, "assessment_sessions"):
                async with conn.execute(
                    "SELECT scan_id, project_id, scan_date, target_url, allow_private_ips, root_goal_id FROM assessment_sessions ORDER BY scan_date DESC LIMIT 50"
                ) as cur:
                    async for row in cur:
                        sessions.append({
                            "scan_id": row[0],
                            "project_id": row[1],
                            "scan_date": row[2],
                            "target_url": row[3],
                            "allow_private_ips": bool(row[4]),
                            "root_goal_id": row[5],
                            "origin": "LIVE_CORE_DB",
                        })
        return {
            "active_jobs": sorted(self._assessment_jobs.values(), key=lambda x: x["started_at"], reverse=True),
            "sessions": sessions,
        }

    async def run_assessment(self, req: RunAssessmentRequest) -> Dict[str, Any]:
        policy, allow_private = self._build_scope_policy(req.scope)
        if not policy.is_authorized(req.target_url, "GET"):
            raise ServiceError(403, "SCOPE_DENIED", f"Target is not authorized by scope policy: {req.target_url}")

        scan_id = f"scan-{uuid.uuid4().hex[:8]}"
        job_id = scan_id
        job: Dict[str, Any] = {
            "job_id": job_id,
            "scan_id": scan_id,
            "project_id": req.project_id,
            "target_url": req.target_url,
            "status": "RUNNING",
            "started_at": _utc_now(),
            "finished_at": None,
            "summary": None,
            "error": None,
        }
        self._assessment_jobs[job_id] = job
        self._emit_event("assessment_updated", dict(job))

        async def _worker() -> None:
            budget = BudgetManager(default_max_requests=policy.max_requests_budget)
            engine = RequestEngine(policy, config=RequestConfig(allow_private_ips=allow_private))
            pipeline = FindingsPipeline(db_name=self.db_path, enable_ai=False)
            lstore = AssessmentLedgerStore(self.db_path)
            reporter = Reporter()
            try:
                ctx = create_context(
                    project_id=req.project_id,
                    scan_id=scan_id,
                    scan_date=_utc_now(),
                    target_url=req.target_url,
                    scope=policy,
                    request_engine=engine,
                    budget_manager=budget,
                )
                orch = AssessmentOrchestrator(ctx, pipeline, reporter, ledger_store=lstore)
                for pname in req.seed_params:
                    orch.asset_inventory.register_parameter(req.target_url, pname, method="GET")
                runner = Adapter2PipelineRunner(
                    orch,
                    approval_gate=ApprovalGate(),
                    enable_lab_fixtures=bool(req.enable_lab_fixtures),
                    max_concurrency=policy.max_concurrency,
                    seed_parameter_values=dict(req.seed_params),
                    check_exposures=bool(req.check_exposures),
                )
                summary = await runner.run(max_cycles=max(1, int(req.max_cycles)))
                a = summary.assessment
                job["status"] = "COMPLETED"
                job["finished_at"] = _utc_now()
                job["summary"] = {
                    "assets": len(a.assets),
                    "findings": len(a.findings),
                    "candidates": len(a.candidates),
                    "tools_registered": summary.tool_count,
                    "planner_cycles": summary.autonomous_run.cycles_executed,
                    "requests_used": summary.requests_used,
                    "stop_reason": summary.autonomous_run.stop_reason.value,
                    "coverage_outcome": a.coverage_outcome.value,
                }
            except Exception as exc:
                job["status"] = "FAILED"
                job["finished_at"] = _utc_now()
                job["error"] = f"{type(exc).__name__}: {str(exc)[:220]}"
            finally:
                await lstore.close()
                await pipeline.close()
                await engine.aclose()
                self._emit_event("assessment_updated", dict(job))

        self._bg_tasks[job_id] = asyncio.create_task(_worker())
        return dict(job)

    # ----------------------------------------------------------------- Missions
    async def list_missions(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        async with aiosqlite.connect(self.db_path) as conn:
            if not await self._table_exists(conn, "missions"):
                return out
            async with conn.execute("SELECT mission_json FROM missions ORDER BY updated_at DESC LIMIT 100") as cur:
                async for (raw,) in cur:
                    d = json.loads(raw)
                    out.append(d)
        return out

    async def create_mission(self, req: CreateMissionRequest) -> Dict[str, Any]:
        policy, allow_private = self._build_scope_policy(req.scope)
        if not policy.is_authorized(req.target_url, "GET"):
            raise ServiceError(403, "SCOPE_DENIED", f"Target is not authorized by scope policy: {req.target_url}")

        mission_id = (req.mission_id or f"mission-{secrets.token_hex(4)}").strip()
        scan_id = f"mscan-{secrets.token_hex(4)}"
        budget = BudgetManager(default_max_requests=min(policy.max_requests_budget, req.max_request_budget))
        engine = RequestEngine(policy, config=RequestConfig(allow_private_ips=allow_private))
        pipeline = FindingsPipeline(db_name=self.db_path, enable_ai=False)
        lstore = AssessmentLedgerStore(self.db_path)
        mstore = MissionStore(self.db_path)
        try:
            ctx = create_context(
                project_id=req.project_id,
                scan_id=scan_id,
                scan_date=_utc_now(),
                target_url=req.target_url,
                scope=policy,
                request_engine=engine,
                budget_manager=budget,
            )
            orch = AssessmentOrchestrator(ctx, pipeline, Reporter(), ledger_store=lstore)
            reg = build_default_tool_registry(orch, approval_gate=ApprovalGate(), enable_lab_fixtures=bool(req.enable_lab_fixtures))
            ctrl = await MissionController.create(
                mission_id=mission_id,
                objective=req.objective,
                store=mstore,
                session=orch.session,
                tool_registry=reg,
                scope_engine=policy,
                budget_manager=budget,
                ledger_store=lstore,
                authorization_reference=policy.authorization_reference or "",
                max_request_budget=min(policy.max_requests_budget, req.max_request_budget),
                max_token_budget=req.max_token_budget,
                max_cost_usd=req.max_cost_usd,
                time_budget_seconds=req.time_budget_seconds,
                max_concurrency=policy.max_concurrency,
            )
            ep_ids = (orch.session.target_endpoint_asset_id,) if orch.session.target_endpoint_asset_id else ()
            requested_caps = req.capabilities or ["surface.discover", "headers.assess"]
            root_task_id: Optional[str] = None
            for idx, cap in enumerate(requested_caps):
                clean_cap = cap.strip()
                if not clean_cap:
                    continue
                deps = (root_task_id,) if root_task_id and clean_cap != "surface.discover" else ()
                t, _ = await ctrl.add_task(
                    title=self._title_for_capability(clean_cap, req.target_url),
                    capability=clean_cap,
                    asset_ids=ep_ids,
                    tool_input={"url": req.target_url},
                    depends_on=deps,
                    priority=max(30, 95 - idx * 10),
                )
                if clean_cap == "surface.discover" or root_task_id is None:
                    root_task_id = t.task_id
            await orch.ledger_store.save_session(orch.session) if orch.ledger_store else None
            self._emit_event("mission_updated", {"mission_id": mission_id, "status": ctrl.mission.status.value})
        finally:
            await mstore.close()
            await lstore.close()
            await pipeline.close()
            await engine.aclose()

        if req.auto_run:
            await self.run_mission(
                mission_id,
                RunMissionRequest(scope=req.scope, max_cycles=req.max_cycles, enable_lab_fixtures=req.enable_lab_fixtures),
            )
        return await self.get_mission_detail(mission_id)

    @staticmethod
    def _title_for_capability(cap: str, target_url: str) -> str:
        titles = {
            "surface.discover": f"Discover surface at {target_url}",
            "headers.assess": "Inspect defensive security headers",
            "exposure.assess": "Screen sensitive path exposures",
            "cors.assess": "Verify CORS origin reflection policy",
            "authz.matrix": "Run declarative multi-identity authz checks",
            "sqli.assess": "Screen Boolean SQLi parameters",
            "xss.assess": "Screen reflected XSS markers",
            "cmdi.assess": "Loopback command injection verification",
            "nuclei.scan": "Governed Nuclei observation scan (approval gated)",
        }
        return titles.get(cap, f"Execute {cap}")

    async def get_mission_detail(self, mission_id: str) -> Dict[str, Any]:
        mstore = MissionStore(self.db_path)
        await mstore.connect()
        try:
            mission = await mstore.load_mission(mission_id)
            if mission is None:
                raise ServiceError(404, "MISSION_NOT_FOUND", f"Mission not found: {mission_id}")
            tasks = list((await mstore.load_tasks(mission_id)).values())
            events = await mstore.list_events(mission_id)
        finally:
            await mstore.close()

        checkpoints: List[Dict[str, Any]] = []
        assets_list: List[Any] = []
        findings_objs: List[Any] = []
        async with aiosqlite.connect(self.db_path) as conn:
            if await self._table_exists(conn, "mission_checkpoints"):
                async with conn.execute(
                    "SELECT checkpoint_seq, reason, created_at, snapshot_json FROM mission_checkpoints WHERE mission_id = ? ORDER BY checkpoint_seq DESC LIMIT 20",
                    (mission_id,),
                ) as cur:
                    async for seq, reason, created_at, raw in cur:
                        checkpoints.append({
                            "checkpoint_seq": seq,
                            "reason": reason,
                            "created_at": created_at,
                            "snapshot": json.loads(raw or "{}"),
                        })
            if await self._table_exists(conn, "assessment_assets"):
                async with conn.execute(
                    "SELECT asset_json FROM assessment_assets WHERE scan_id = ?",
                    (mission.scan_id,),
                ) as cur:
                    for (raw,) in await cur.fetchall():
                        d = json.loads(raw)
                        assets_list.append(type("AssetLite", (), {"asset_type": type("T", (), {"value": d.get("asset_type", "ENDPOINT")})()})())

        db = DatabaseManager(self.db_path)
        await db.connect()
        try:
            findings_objs = await db.get_active_findings(mission.project_id)
        finally:
            await db.close()

        tested_families = sorted({
            cap.split(".", 1)[0].upper()
            for t in tasks
            if t.state == TaskState.COMPLETED
            for cap in (t.capability,)
        })
        family_map = {
            "HEADERS": "SECURITY_MISCONFIGURATION",
            "CORS": "CORS_MISCONFIGURATION",
            "SQLI": "SQL_INJECTION",
            "XSS": "XSS",
            "CMDI": "COMMAND_INJECTION",
            "AUTHZ": "BROKEN_OBJECT_LEVEL_AUTHORIZATION",
            "EXPOSURE": "EXPOSED_SYNTHETIC_CREDENTIAL",
        }
        mapped_tested = [family_map.get(x, x) for x in tested_families if x in family_map]
        requests_used = sum(t.requests_spent for t in tasks)
        snap = build_mission_dashboard_snapshot(
            mission=mission,
            tasks=tasks,
            events=events,
            assets=assets_list,
            tested_families=mapped_tested,
            findings=findings_objs,
            requests_used=requests_used,
            model_summary={"tokens_used": mission.tokens_used, "cost_usd_used": mission.cost_usd_used},
        ).to_dict()
        snap["mission_record"] = mission.to_dict()
        snap["events"] = [e.to_dict() for e in events]
        snap["checkpoints"] = checkpoints
        return snap

    async def run_mission(self, mission_id: str, req: RunMissionRequest) -> Dict[str, Any]:
        policy, allow_private = self._build_scope_policy(req.scope)
        mstore = MissionStore(self.db_path)
        await mstore.connect()
        try:
            mission = await mstore.load_mission(mission_id)
            if mission is None:
                raise ServiceError(404, "MISSION_NOT_FOUND", f"Mission not found: {mission_id}")
        finally:
            await mstore.close()

        live_digest = compute_scope_policy_digest(policy)
        if live_digest != mission.scope_policy_digest:
            raise ServiceError(
                409,
                "SCOPE_POLICY_DRIFT",
                "Scope policy digest does not match the authorized digest recorded when this mission was created.",
            )

        self._emit_event("mission_updated", {"mission_id": mission_id, "status": "RUNNING"})

        async def _runner() -> None:
            budget = BudgetManager(default_max_requests=min(policy.max_requests_budget, mission.max_request_budget))
            engine = RequestEngine(policy, config=RequestConfig(allow_private_ips=allow_private))
            pipeline = FindingsPipeline(db_name=self.db_path, enable_ai=False)
            lstore = AssessmentLedgerStore(self.db_path)
            ms = MissionStore(self.db_path)
            gate = ApprovalGate()
            try:
                ctx = create_context(
                    project_id=mission.project_id,
                    scan_id=mission.scan_id,
                    scan_date=_utc_now(),
                    target_url=mission.target_url,
                    scope=policy,
                    request_engine=engine,
                    budget_manager=budget,
                )
                orch = AssessmentOrchestrator(ctx, pipeline, Reporter(), ledger_store=lstore)
                # Load approved tasks from events so operator approvals persist across restarts.
                await ms.connect()
                for ev in await ms.list_events(mission_id):
                    if ev.event_type == "OPERATOR_APPROVED":
                        cap = ev.details.get("capability")
                        if cap:
                            gate.grant(mission.scan_id, str(cap), ())
                reg = build_default_tool_registry(orch, approval_gate=gate, enable_lab_fixtures=bool(req.enable_lab_fixtures))
                ctrl, _ = await MissionController.load_and_recover(
                    mission_id=mission_id,
                    store=ms,
                    session=orch.session,
                    tool_registry=reg,
                    scope_engine=policy,
                    budget_manager=budget,
                    ledger_store=lstore,
                    max_concurrency=policy.max_concurrency,
                )
                await ctrl.run(max_cycles=max(1, int(req.max_cycles)))
                await orch.finalize()
                self._emit_event("mission_updated", {"mission_id": mission_id, "status": ctrl.mission.status.value})
            except Exception as exc:
                self._emit_event("mission_error", {"mission_id": mission_id, "error": type(exc).__name__})
            finally:
                await ms.close()
                await lstore.close()
                await pipeline.close()
                await engine.aclose()

        self._bg_tasks[f"mission:{mission_id}"] = asyncio.create_task(_runner())
        return {"mission_id": mission_id, "status": "LAUNCHED"}

    async def transition_mission(self, mission_id: str, req: MissionTransitionRequest) -> Dict[str, Any]:
        mstore = MissionStore(self.db_path)
        await mstore.connect()
        try:
            mission = await mstore.load_mission(mission_id)
            if mission is None:
                raise ServiceError(404, "MISSION_NOT_FOUND", f"Mission not found: {mission_id}")
            target = MissionStatus(req.target_status)
            try:
                _validate_transition(mission.status, target)
            except Exception as exc:
                raise ServiceError(409, "INVALID_TRANSITION", str(exc))
            from dataclasses import replace as dc_replace
            updated = dc_replace(mission, status=target, updated_at=_utc_now(), last_checkpoint_reason=req.reason or f"operator -> {target.value}")
            await mstore.save_mission(updated)
            await mstore.append_event(mission_id, "MISSION_TRANSITION", f"status -> {target.value}" + (f": {req.reason}" if req.reason else ""), actor="WebOperator")
        finally:
            await mstore.close()
        self._emit_event("mission_updated", {"mission_id": mission_id, "status": req.target_status})
        return await self.get_mission_detail(mission_id)

    async def add_mission_task(self, mission_id: str, req: AddMissionTaskRequest) -> Dict[str, Any]:
        mstore = MissionStore(self.db_path)
        await mstore.connect()
        try:
            mission = await mstore.load_mission(mission_id)
            if mission is None:
                raise ServiceError(404, "MISSION_NOT_FOUND", f"Mission not found: {mission_id}")
            policy = self._build_scope_policy(req.scope)[0] if req.scope else ScopeAuthorizationPolicy(allowed_hosts=("127.0.0.1", "localhost"), allowed_schemes=("http", "https"))
            budget = BudgetManager(default_max_requests=mission.max_request_budget)
            engine = RequestEngine(policy, config=RequestConfig(allow_private_ips=True))
            pipeline = FindingsPipeline(db_name=self.db_path, enable_ai=False)
            lstore = AssessmentLedgerStore(self.db_path)
            try:
                ctx = create_context(
                    project_id=mission.project_id,
                    scan_id=mission.scan_id,
                    scan_date=_utc_now(),
                    target_url=mission.target_url,
                    scope=policy,
                    request_engine=engine,
                    budget_manager=budget,
                )
                orch = AssessmentOrchestrator(ctx, pipeline, Reporter(), ledger_store=lstore)
                reg = build_default_tool_registry(orch, approval_gate=ApprovalGate())
                ctrl = MissionController(
                    mission=mission,
                    store=mstore,
                    session=orch.session,
                    tool_registry=reg,
                    scope_engine=policy,
                    budget_manager=budget,
                    ledger_store=lstore,
                )
                ctrl._tasks = await mstore.load_tasks(mission_id)
                ctrl._idempotency_index = {t.idempotency_key: t.task_id for t in ctrl._tasks.values()}
                ep_ids = (orch.session.target_endpoint_asset_id,) if orch.session.target_endpoint_asset_id else ()
                try:
                    t, created = await ctrl.add_task(
                        title=req.title,
                        capability=req.capability,
                        asset_ids=ep_ids,
                        parameter=req.parameter,
                        method=req.method,
                        tool_input={"url": req.url, **({"parameter": req.parameter} if req.parameter else {})},
                        depends_on=req.depends_on,
                        priority=req.priority,
                        estimated_requests=req.estimated_requests,
                        rationale=req.rationale,
                    )
                except TaskDependencyCycleError as exc:
                    raise ServiceError(409, "TASK_CYCLE", str(exc))
            finally:
                await lstore.close()
                await pipeline.close()
                await engine.aclose()
        finally:
            await mstore.close()
        self._emit_event("mission_updated", {"mission_id": mission_id, "task_id": t.task_id, "created": created})
        return {"task": t.to_dict(), "created": created}

    async def approve_mission_task(self, mission_id: str, task_id: str, operator_note: str) -> Dict[str, Any]:
        from dataclasses import replace as dc_replace
        mstore = MissionStore(self.db_path)
        await mstore.connect()
        try:
            tasks = await mstore.load_tasks(mission_id)
            task = tasks.get(task_id)
            if task is None:
                raise ServiceError(404, "TASK_NOT_FOUND", f"Task not found: {task_id}")
            if task.state != TaskState.WAITING_APPROVAL:
                raise ServiceError(409, "TASK_NOT_WAITING_APPROVAL", f"Task {task_id} is in state {task.state.value}, not WAITING_APPROVAL.")
            updated = dc_replace(task, state=TaskState.READY, last_error="", updated_at=_utc_now())
            await mstore.save_task(updated)
            await mstore.append_event(
                mission_id,
                "OPERATOR_APPROVED",
                f"Operator approved {task.capability} ({task_id}): {operator_note}",
                task_id=task_id,
                actor="WebOperator",
                details={"capability": task.capability},
            )
        finally:
            await mstore.close()
        self._emit_event("mission_updated", {"mission_id": mission_id, "task_id": task_id, "approved": True})
        return {"task": updated.to_dict(), "approved": True}

    # ------------------------------------------------- Application Intelligence
    async def list_app_graphs(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        async with aiosqlite.connect(self.db_path) as conn:
            if not await self._table_exists(conn, "app_graph_nodes"):
                return out
            async with conn.execute(
                "SELECT graph_id, COUNT(*) FROM app_graph_nodes GROUP BY graph_id ORDER BY graph_id ASC"
            ) as cur:
                async for gid, cnt in cur:
                    out.append({"graph_id": gid, "node_count": int(cnt)})
        return out

    async def get_app_graph(self, graph_id: str) -> Dict[str, Any]:
        async with aiosqlite.connect(self.db_path) as conn:
            if not await self._table_exists(conn, "app_graph_nodes"):
                raise ServiceError(404, "GRAPH_NOT_FOUND", f"Application graph not found: {graph_id}")
        graph = await ApplicationStateGraph.load_sqlite(self.db_path, graph_id)
        if not graph.nodes():
            raise ServiceError(404, "GRAPH_NOT_FOUND", f"Application graph not found: {graph_id}")
        analysis = DiscoveryIntelligenceAnalyzer().analyze(graph)
        return {
            "graph_id": graph_id,
            "summary": graph.summary(),
            "nodes": [n.to_dict() for n in graph.nodes()],
            "edges": [{"source_id": e.source_id, "relation": e.relation.value, "target_id": e.target_id} for e in graph.edges()],
            "analysis": {
                "orphan_routes": analysis["orphan_routes"],
                "role_specific_apis": analysis["role_specific_apis"],
                "spa_shell_routes": analysis["spa_shell_routes"],
                "parameterized_apis": analysis["parameterized_apis"],
                "task_drafts": [asdict(d) for d in analysis["task_drafts"]],
            },
            "passive_notice": "Passive traffic observations never prove vulnerability existence.",
        }

    async def ingest_har(self, req: IngestHarRequest) -> Dict[str, Any]:
        policy = self._build_scope_policy(req.scope)[0] if req.scope else None
        recorder = GovernedTrafficRecorder(policy)
        observations = recorder.ingest_har(req.har_data, identity_id=req.identity_id, role=req.role)
        if not observations:
            raise ServiceError(400, "NO_OBSERVATIONS", "HAR payload contained no valid HTTP(S) log.entries.")
        graph = ApplicationStateGraph()
        added = graph.ingest_observations(observations)
        await graph.save_sqlite(self.db_path, req.graph_id)
        data = await self.get_app_graph(req.graph_id)
        data["ingested_observations"] = added
        data["redaction_guaranteed"] = True
        self._emit_event("app_graph_updated", {"graph_id": req.graph_id, "added": added})
        return data

    # ------------------------------------------------------ Findings & Evidence
    async def list_findings(
        self,
        *,
        project_id: Optional[str] = None,
        include_artifacts: bool = True,
    ) -> Dict[str, Any]:
        confirmed: List[Dict[str, Any]] = []
        candidates: List[Dict[str, Any]] = []
        db = DatabaseManager(self.db_path)
        await db.connect()
        try:
            projects: List[str] = []
            if project_id:
                projects = [project_id]
            else:
                async with db.conn.execute("SELECT id FROM projects ORDER BY id ASC") as cur:
                    projects = [r[0] for r in await cur.fetchall()]
            for pid in projects:
                for f in await db.get_active_findings(pid):
                    d = f.model_dump(mode="json")
                    d["project_id"] = pid
                    d["origin"] = "LIVE_CORE_DB"
                    d["promoted"] = True
                    confirmed.append(d)
        finally:
            await db.close()

        # Load read-only Phase 18 Docker E2E artifacts clearly separated by origin.
        if include_artifacts:
            art_dir = self.workspace_root / "artifacts" / "phase18"
            if art_dir.is_dir():
                for jf in sorted(art_dir.glob("*.json")):
                    if jf.name in ("bola-results.json", "nuclei-juice-direct.json", "nuclei-juice-waf.json", "trivy-juice-shop.json"):
                        continue
                    try:
                        payload = json.loads(jf.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    if not isinstance(payload, dict):
                        continue
                    for f in payload.get("findings") or []:
                        if isinstance(f, dict):
                            item = dict(f)
                            item["origin"] = "ARTIFACT_REPORT"
                            item["artifact_file"] = jf.name
                            item["promoted"] = True
                            confirmed.append(item)
                    for c in payload.get("candidates") or []:
                        if isinstance(c, dict):
                            item = dict(c)
                            item["origin"] = "ARTIFACT_REPORT"
                            item["artifact_file"] = jf.name
                            item["promoted"] = False
                            candidates.append(item)

        return {
            "confirmed_findings": confirmed,
            "unverified_candidates": candidates,
        }

    async def get_finding_detail(self, finding_id: str) -> Dict[str, Any]:
        db = DatabaseManager(self.db_path)
        await db.connect()
        try:
            async with db.conn.execute(
                "SELECT id, project_id, fingerprint, type, target, parameter, method, current_status, first_seen, last_seen, last_scan_date FROM findings WHERE id = ? OR fingerprint = ?",
                (finding_id, finding_id),
            ) as cur:
                row = await cur.fetchone()
            if row is not None:
                history: List[Dict[str, Any]] = []
                async with db.conn.execute(
                    """
                    SELECT sf.scan_id, s.scan_date, sf.observation_status, sf.severity, sf.confidence, sf.risk_score, sf.cwe_id, sf.source, sf.remediation, sf.ai_interpretation, sf.requires_human_review, sf.evidence
                    FROM scan_findings sf
                    JOIN scans s ON s.id = sf.scan_id
                    WHERE sf.finding_id = ?
                    ORDER BY s.scan_date DESC, sf.id DESC
                    """,
                    (row[0],),
                ) as hcur:
                    async for h in hcur:
                        history.append({
                            "scan_id": h[0],
                            "scan_date": h[1],
                            "observation_status": h[2],
                            "severity": h[3],
                            "confidence": h[4],
                            "risk_score": h[5],
                            "cwe_id": h[6],
                            "source": h[7],
                            "remediation": h[8] or "",
                            "ai_interpretation": h[9],
                            "requires_human_review": bool(h[10]),
                            "evidence": json.loads(h[11] or "[]"),
                        })
                return {
                    "id": row[0],
                    "project_id": row[1],
                    "fingerprint": row[2],
                    "type": row[3],
                    "target": row[4],
                    "parameter": row[5] or "UNKNOWN",
                    "method": row[6],
                    "status": row[7],
                    "first_seen": row[8],
                    "last_seen": row[9],
                    "last_scan_date": row[10],
                    "origin": "LIVE_CORE_DB",
                    "history": history,
                }
        finally:
            await db.close()

        # Fallback read-only search in artifact reports.
        listing = await self.list_findings(include_artifacts=True)
        for item in listing["confirmed_findings"]:
            if item.get("id") == finding_id or item.get("fingerprint") == finding_id:
                return {**item, "history": []}
        raise ServiceError(404, "FINDING_NOT_FOUND", f"Finding not found: {finding_id}")

    async def run_retest(self, req: RetestRequest) -> Dict[str, Any]:
        policy, allow_private = self._build_scope_policy(req.scope)
        if not policy.is_authorized(req.target_url, "GET"):
            raise ServiceError(403, "SCOPE_DENIED", f"Retest target not authorized: {req.target_url}")
        scan_id = f"retest-{uuid.uuid4().hex[:8]}"
        budget = BudgetManager(default_max_requests=policy.max_requests_budget)
        engine = RequestEngine(policy, config=RequestConfig(allow_private_ips=allow_private))
        pipeline = FindingsPipeline(db_name=self.db_path, enable_ai=False)
        try:
            runners = build_default_retest_runners(
                engine,
                policy,
                budget_manager=budget,
                scan_id=scan_id,
                enable_lab_fixtures=bool(req.enable_lab_fixtures),
                seed_parameter_values=dict(req.seed_params),
            )
            res = await RetestEngine(pipeline).retest_project(
                project_id=req.project_id,
                scan_id=scan_id,
                scan_date=_utc_now(),
                runners=runners,
            )
            return {
                "scan_id": res.scan_id,
                "present": res.present_count,
                "fixed": res.fixed_count,
                "reopened": res.reopened_count,
                "uncertain": res.uncertain_count,
            }
        finally:
            await pipeline.close()
            await engine.aclose()

    # ---------------------------------------------- Multi-Identity Authorization
    def get_authz_overview(self) -> Dict[str, Any]:
        catalog = IdentityCatalog()
        catalog.register("user_a", IdentityRoleKind.USER_A, "member", is_privileged=False)
        catalog.register("user_b", IdentityRoleKind.USER_B, "member", is_privileged=False)
        catalog.register("resource_owner", IdentityRoleKind.RESOURCE_OWNER, "owner", is_privileged=False)
        catalog.register("admin", IdentityRoleKind.ADMINISTRATOR, "admin", is_privileged=True)
        catalog.register("readonly", IdentityRoleKind.READ_ONLY, "readonly", is_privileged=False)

        bola_records: Any = []
        bola_origin = "UNAVAILABLE"
        bola_path = self.workspace_root / "artifacts" / "phase18" / "bola-results.json"
        if bola_path.is_file():
            try:
                bola_records = json.loads(bola_path.read_text(encoding="utf-8"))
                bola_origin = "ARTIFACT_REPORT"
            except Exception:
                bola_records = []

        return {
            "identities": [
                {
                    "identity_id": e.identity_id,
                    "role_kind": e.role_kind.value,
                    "role_name": e.role_name,
                    "is_privileged": e.is_privileged,
                }
                for e in catalog.all_entries()
            ],
            "policy_kinds": [k.value for k in AuthzPolicyKind],
            "classifications": [c.value for c in AuthzClassification],
            "artifact_origin": bola_origin,
            "artifact_records": bola_records,
            "sample_spec": {
                "spec_id": "crapi-mechanic-report",
                "endpoint_url": "http://127.0.0.1:18888/workshop/api/mechanic/mechanic_report",
                "method": "GET",
                "resource_type": "mechanic_report",
                "resource_id": "101",
                "owner_identity": "user_a",
                "comparison_identities": ["user_b", "anonymous"],
                "required_roles": [],
                "allowed_operations": ["GET"],
                "requires_authentication": True,
                "policy_kind": "OWNER_ONLY",
                "evidence_rules": {
                    "json_id_field": "id",
                    "json_owner_path": "owner.email",
                    "sensitive_fields": ["vin", "license_plate"],
                },
            },
        }

    def validate_authz_spec(self, spec_dict: Dict[str, Any]) -> Dict[str, Any]:
        try:
            spec = DeclarativeAuthzSpec.model_validate(spec_dict)
        except ValidationError as exc:
            return {
                "valid": False,
                "errors": [f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors()],
                "has_complete_contract": False,
                "predicted_outcome_behavior": "REJECTED_SCHEMA",
            }
        complete = spec.has_complete_contract()
        return {
            "valid": True,
            "normalized_spec": spec.model_dump(mode="json"),
            "has_complete_contract": complete,
            "predicted_outcome_behavior": (
                "DETERMINISTIC_OBJECT_PROOF_ELIGIBLE"
                if complete
                else "INCONCLUSIVE_MISSING_PREREQUISITES"
            ),
            "note": (
                "Contract satisfies deterministic verification prerequisites."
                if complete
                else "Incomplete contract (UNKNOWN_POLICY or missing markers/JSON ID/owner rule): fails closed to INCONCLUSIVE."
            ),
        }

    # ------------------------------------------------------ AI Orchestration
    async def get_ai_overview(self) -> Dict[str, Any]:
        async with self._ai_lock:
            if not self._ai_connected:
                await self._ai_manager.connect()
                self._ai_connected = True
            profiles = self._ai_manager.list_models()
            readiness = FrontierModelReadinessRegistry(self._ai_manager).snapshot()
            default_id = self._ai_manager.default_model_id

        return {
            "authoritative_security_decision": False,
            "default_model_id": default_id,
            "providers": [
                {
                    "model_id": p.model_id,
                    "provider_name": p.provider_name,
                    "category": p.category.value,
                    "protocol": p.protocol.value,
                    "endpoint": p.endpoint,
                    "model_identifier": p.model_identifier,
                    "has_secret": bool(p.secret_id),
                    "enabled": p.enabled,
                    "connection_tested": p.connection_tested,
                    "last_tested_at": p.last_tested_at,
                    "last_test_error": p.last_test_error,
                    "context_window_tokens": p.context_window_tokens,
                    "cost_per_1k_input_usd": p.cost_per_1k_input_usd,
                    "cost_per_1k_output_usd": p.cost_per_1k_output_usd,
                }
                for p in profiles
            ],
            "presets": [
                {
                    "preset_id": pr.preset_id,
                    "provider_name": pr.provider_name,
                    "category": pr.category.value,
                    "protocol": pr.protocol.value,
                    "default_endpoint": pr.default_endpoint,
                    "requires_api_key": pr.requires_api_key,
                }
                for pr in PROVIDER_PRESETS.values()
            ],
            "readiness_slots": [
                {
                    "slot_id": s.slot_id,
                    "provider": s.provider,
                    "model_family": s.model_family,
                    "state": s.state.value,
                    "notes": s.notes,
                }
                for s in readiness
            ],
            "specialist_roles": _specialist_role_specs(),
            "ai_stack": self.ai_stack_status(),
        }

    # ------------------------------------------------------- AI Control Center
    def _build_enricher(self, *, lookup_mode: Optional[str] = None) -> FindingEnricher:
        cfg = preset_config(self._ai_preset)
        mode = lookup_mode or cfg["lookup_mode"]
        opts = EnrichmentOptions(
            enabled=True,
            use_ml=True,
            use_rag=True,
            lookup_mode=mode,
            workspace_root=str(self.workspace_root),
        )
        return FindingEnricher(opts)

    def _build_knowledge_updater(self) -> KnowledgeUpdater:
        return KnowledgeUpdater(
            index_path=self.workspace_root / "data" / "rag-index.json",
            update_dir=self.workspace_root / "data" / "knowledge-updates",
        )

    def ai_stack_status(self) -> Dict[str, Any]:
        """Return secret-free status of the integrated advisory AI stack."""
        cfg = preset_config(self._ai_preset)
        enricher = self._build_enricher()
        enrich_status = enricher.status()
        knowledge_stat = self._build_knowledge_updater().status()
        llm_info = ai_llm_status(probe=False)
        vault_profiles: List[Dict[str, Any]] = []
        if self._ai_connected:
            try:
                for p in self._ai_manager.list_models():
                    vault_profiles.append({
                        "name": p.model_id,
                        "model": p.model_identifier,
                        "enabled": bool(p.enabled),
                        "api_key_present": bool(p.secret_id),
                        "purpose": "Vault-registered provider profile",
                    })
            except Exception:
                vault_profiles = []
        return {
            "enrichment": enrich_status,
            "knowledge": knowledge_stat,
            "llm": {
                "default_profile": llm_info["default_profile"],
                "llm_opt_in": llm_info["llm_opt_in"],
                "deterministic_fallback": llm_info["deterministic_fallback"],
                "validator": llm_info["validator"],
                "profiles": llm_info["profiles"] + vault_profiles,
                "serving": serving_snapshot(self._ai_preset, probe=False),
            },
        }

    def ai_serving_health(self, *, probe: bool = False) -> Dict[str, Any]:
        """Secret-free health/readiness check for the QLoRA/Groq serving chain."""
        cfg = preset_config(self._ai_preset)
        return serving_status(probe=probe, batch_size=cfg["batch_size"])

    def ai_knowledge_status(self) -> Dict[str, Any]:
        """Return operator-triggered knowledge updater and index status."""
        return self._build_knowledge_updater().status()

    def ai_knowledge_update(self, req: KnowledgeUpdateRequest) -> Dict[str, Any]:
        """Run an explicit operator-triggered knowledge update (defaults to dry_run=True)."""
        try:
            res = self._build_knowledge_updater().update(
                sources=req.sources,
                limit_per_source=req.limit_per_source,
                offline=req.offline,
                dry_run=req.dry_run,
            )
            self._emit_event(
                "knowledge_updated",
                {"published": res.get("published"), "dry_run": req.dry_run, "sources": req.sources},
            )
            return res
        except ValueError as exc:
            raise ServiceError(400, "INVALID_KNOWLEDGE_REQUEST", str(exc))

    def ai_knowledge_rollback(self) -> Dict[str, Any]:
        """Roll back the RAG index to the validated previous snapshot."""
        res = self._build_knowledge_updater().rollback()
        if res.get("rolled_back"):
            self._emit_event("knowledge_rolled_back", {"index": res.get("index")})
        return res

    def ai_rag_search(self, req: RagSearchRequest) -> Dict[str, Any]:
        """Search the active hybrid RAG index without executing any scanning."""
        enricher = self._build_enricher()
        index = enricher.rag
        if index is None:
            raise ServiceError(503, "RAG_UNAVAILABLE", "Hybrid RAG index is unavailable.")
        try:
            return index.search(req.query, top_k=req.top_k, method=req.method)
        except ValueError as exc:
            raise ServiceError(400, "INVALID_RAG_QUERY", str(exc))

    def ai_control_center(self) -> Dict[str, Any]:
        """Return active runtime preset and honest live component readiness rows."""
        cfg = preset_config(self._ai_preset)
        registered = 0
        enabled = 0
        if self._ai_connected:
            try:
                models = self._ai_manager.list_models()
                registered = len(models)
                enabled = sum(1 for m in models if m.enabled)
            except Exception:
                registered = 0
                enabled = 0
        enrich_status = self._build_enricher().status()
        knowledge_stat = self._build_knowledge_updater().status()
        serving_info = serving_snapshot(self._ai_preset, probe=False)
        return {
            "active_preset": self._ai_preset,
            "presets": [preset_config(pid) for pid in PRESET_IDS],
            "config": {
                "lookup_mode": cfg["lookup_mode"],
                "report": cfg["report"],
                "batch_size": cfg["batch_size"],
                "batch_note": (
                    "Serving-side hint for future GPU adapter deployments; "
                    "batch size does not affect accuracy."
                ),
                "multi_agent_enabled": False,
                "critic_enabled_by_preset": False,
            },
            "components": build_components(
                preset=self._ai_preset,
                registered_providers=registered,
                enabled_providers=enabled,
                license_present=(self.workspace_root / "LICENSE").is_file(),
                enrichment_status=enrich_status,
                knowledge_status=knowledge_stat,
                serving_info=serving_info,
            ),
            "serving": serving_info,
        }

    def apply_ai_preset(self, preset: str) -> Dict[str, Any]:
        """Update active runtime preset state (never enables experimental agents)."""
        if preset not in PRESET_IDS:
            raise ServiceError(400, "UNKNOWN_PRESET", f"Unknown AI preset: {preset}")
        self._ai_preset = preset
        cfg = preset_config(preset)
        self._emit_event(
            "ai_preset_applied",
            {"preset": preset, "lookup_mode": cfg["lookup_mode"]},
        )
        return self.ai_control_center()

    async def get_finding_enrichment(self, finding_id: str) -> Dict[str, Any]:
        """Return persisted enrichment or compute live advisory ML/RAG/cache enrichment."""
        listing = await self.list_findings(include_artifacts=True)
        for item in listing["confirmed_findings"] + listing["unverified_candidates"]:
            if item.get("id") == finding_id or item.get("fingerprint") == finding_id:
                existing = item.get("enrichment")
                if existing:
                    return {
                        "finding_id": finding_id,
                        "enrichment": existing,
                        "ml_class": item.get("ml_class"),
                        "ml_confidence": item.get("ml_confidence"),
                        "source": "persisted",
                        "reason": None,
                    }
                # Cache-only lookup for interactive finding inspection (zero unexpected egress).
                enricher = self._build_enricher(lookup_mode="cache")
                enriched = enricher.enrich_dict(item)
                return {
                    "finding_id": finding_id,
                    "enrichment": enriched.get("enrichment"),
                    "ml_class": enriched.get("ml_class"),
                    "ml_confidence": enriched.get("ml_confidence"),
                    "source": "live_inference",
                    "reason": None,
                }
        raise ServiceError(404, "FINDING_NOT_FOUND", f"Finding not found: {finding_id}")

    async def generate_project_report(self, req: GenerateReportRequest) -> Dict[str, Any]:
        """Generate a validated EN/AR report with RAG, lookup, and honest provenance."""
        preset_applied: Optional[str] = None
        if req.preset is not None:
            self.apply_ai_preset(req.preset)
            preset_applied = req.preset
            use_llm_override: Optional[bool] = None
            llm_profile_override: Optional[str] = None
        else:
            use_llm_override = req.use_llm
            llm_profile_override = req.llm_profile

        cfg = preset_config(self._ai_preset)
        effective_use_llm = (
            bool((cfg.get("report") or {}).get("use_llm"))
            if use_llm_override is None
            else bool(use_llm_override)
        )
        explicit_profile = (llm_profile_override or "").strip() or None
        if explicit_profile is not None and effective_use_llm:
            try:
                resolve_profile(explicit_profile)
            except ValueError as exc:
                raise ServiceError(400, "UNKNOWN_LLM_PROFILE", str(exc))

        db = DatabaseManager(self.db_path)
        await db.connect()
        try:
            findings = [
                f.model_dump(mode="json")
                for f in await db.get_active_findings(req.project_id)
            ]
        finally:
            await db.close()

        enricher = self._build_enricher(lookup_mode=cfg["lookup_mode"])
        batch_size = int(cfg.get("batch_size") or 8)
        lookup_mode = str(cfg.get("lookup_mode") or "cache")

        loop = asyncio.get_running_loop()
        extra_slots = (
            vault_provider_slots(
                self._ai_manager,
                runner=lambda coro: asyncio.run_coroutine_threadsafe(coro, loop).result(timeout=60),
            )
            if self._ai_connected and effective_use_llm and not explicit_profile
            else None
        )

        qlora_url_configured = bool((os.environ.get("AI_LOOK_QLORA_BASE_URL") or "").strip())

        # Run in worker thread so sync httpx calls never block the FastAPI event loop.
        def _run() -> Dict[str, Any]:
            return generate_validated_report(
                findings,
                language=req.language,
                audience=req.audience,
                use_llm=effective_use_llm,
                llm_profile=explicit_profile if effective_use_llm else None,
                enricher=enricher,
                batch_size=batch_size,
                project_id=req.project_id,
                probe_adapter=(effective_use_llm and qlora_url_configured),
                extra_slots=extra_slots,
            )

        res = await asyncio.to_thread(_run)
        if not effective_use_llm:
            res["fallback_reason"] = None
            if isinstance(res.get("provenance"), dict):
                res["provenance"]["fallback_reason"] = None
                res["provenance"]["attempts"] = []
            chain = ["deterministic"]
            effective_profile = None
        elif explicit_profile is not None:
            chain = [explicit_profile, "deterministic"]
            effective_profile = explicit_profile
        else:
            chain = list((cfg.get("report") or {}).get("chain") or ["deterministic"])
            if extra_slots:
                for slot in extra_slots:
                    if slot.name not in chain:
                        chain.insert(-1, slot.name)
            effective_profile = (cfg.get("report") or {}).get("llm_profile")

        prov = res.get("provenance")
        if isinstance(prov, dict):
            prov.setdefault("preset", self._ai_preset)
            prov.setdefault("lookup_mode", lookup_mode)
            prov.setdefault("batch_size", batch_size)

        res["preset"] = self._ai_preset
        res["preset_applied"] = preset_applied
        res["preset_config"] = {
            "lookup_mode": lookup_mode,
            "use_llm": effective_use_llm,
            "llm_profile": effective_profile,
            "chain": chain,
            "batch_size": batch_size,
        }
        self._emit_event(
            "report_generated",
            {
                "project_id": req.project_id,
                "llm_used": bool(res.get("llm_used")),
                "language": req.language,
                "preset": self._ai_preset,
            },
        )
        return res

    def get_ai_explainer_benchmark(self) -> Dict[str, Any]:
        """Return the measured 11-metric AI explainer + Hybrid RAG benchmark."""
        bench_path = self.workspace_root / "docs" / "ai-explainer-benchmark.json"
        if bench_path.is_file():
            try:
                return json.loads(bench_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        from ai_intelligence.benchmark import run_unified_benchmark
        return run_unified_benchmark(workspace_root=self.workspace_root, allow_live_network=False)

    def get_external_provider_benchmark(self) -> Dict[str, Any]:
        """Return the OffsecCyber + QLoRA v1 vs v2 + OpenRouter benchmark if generated."""
        bench_path = self.workspace_root / "docs" / "ai-external-provider-benchmark.json"
        if bench_path.is_file():
            try:
                return json.loads(bench_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"available": False, "reason": "benchmark_not_generated"}

    async def register_provider(self, req: RegisterProviderRequest) -> Dict[str, Any]:
        async with self._ai_lock:
            if not self._ai_connected:
                await self._ai_manager.connect()
                self._ai_connected = True
            try:
                if req.preset_id:
                    prof = await self._ai_manager.register_from_preset(
                        req.preset_id,
                        model_id=req.model_id,
                        model_identifier=req.model_identifier,
                        api_key=req.api_key or None,
                        endpoint=req.endpoint or None,
                        context_window_tokens=req.context_window_tokens,
                        max_output_tokens=req.max_output_tokens,
                        cost_per_1k_input_usd=req.cost_per_1k_input_usd,
                        cost_per_1k_output_usd=req.cost_per_1k_output_usd,
                    )
                else:
                    if not req.endpoint:
                        raise ServiceError(400, "ENDPOINT_REQUIRED", "Custom provider registration requires endpoint.")
                    prof = await self._ai_manager.register_model(
                        model_id=req.model_id,
                        provider_name=req.provider_name or "Custom",
                        category=ProviderCategory(req.category),
                        protocol=ProviderProtocol(req.protocol),
                        endpoint=req.endpoint,
                        model_identifier=req.model_identifier,
                        api_key=req.api_key or None,
                        context_window_tokens=req.context_window_tokens,
                        max_output_tokens=req.max_output_tokens,
                        cost_per_1k_input_usd=req.cost_per_1k_input_usd,
                        cost_per_1k_output_usd=req.cost_per_1k_output_usd,
                    )
            except (ProviderConfigError, ValueError) as exc:
                raise ServiceError(400, "INVALID_PROVIDER", str(exc))
        # Never return raw api_key.
        return {
            "model_id": prof.model_id,
            "provider_name": prof.provider_name,
            "endpoint": prof.endpoint,
            "model_identifier": prof.model_identifier,
            "has_secret": bool(prof.secret_id),
            "enabled": prof.enabled,
            "connection_tested": prof.connection_tested,
        }

    async def test_provider(self, model_id: str) -> Dict[str, Any]:
        async with self._ai_lock:
            if not self._ai_connected:
                await self._ai_manager.connect()
                self._ai_connected = True
            try:
                ok, msg = await self._ai_manager.test_connection(model_id)
            except KeyError:
                raise ServiceError(404, "PROVIDER_NOT_FOUND", f"Model provider not found: {model_id}")
        return {"model_id": model_id, "ok": ok, "message": msg}

    async def toggle_provider(self, model_id: str, enabled: bool, set_default: bool) -> Dict[str, Any]:
        async with self._ai_lock:
            if not self._ai_connected:
                await self._ai_manager.connect()
                self._ai_connected = True
            try:
                await self._ai_manager.set_enabled(model_id, enabled)
                if set_default and enabled:
                    await self._ai_manager.set_default_model(model_id)
            except KeyError:
                raise ServiceError(404, "PROVIDER_NOT_FOUND", f"Model provider not found: {model_id}")
            except ProviderNotTestedError as exc:
                raise ServiceError(400, "PROVIDER_NOT_TESTED", str(exc))
        return {"model_id": model_id, "enabled": enabled, "set_default": set_default}

    # ------------------------------------------------------------ Benchmarks
    def get_benchmark_dataset(self) -> Dict[str, Any]:
        ds = build_default_eval_dataset()
        return {
            "dataset_id": ds.dataset_id,
            "version": ds.version,
            "description": ds.description,
            "by_modality": ds.by_modality(),
            "vulnerable_count": len(ds.vulnerable_ids()),
            "safe_count": len(ds.safe_ids()),
            "scenarios": [
                {
                    "scenario_id": s.scenario_id,
                    "modality": s.modality.value,
                    "application_type": s.application_type,
                    "expected_behavior": s.expected_behavior,
                    "ground_truth": s.ground_truth.value,
                    "required_identity": s.required_identity,
                    "target_endpoint": s.target_endpoint,
                    "expected_evidence_kind": s.expected_evidence_kind,
                    "supported_families": list(s.supported_families),
                    "verification_requirement": s.verification_requirement,
                }
                for s in ds.scenarios
            ],
            "history": list(self._benchmark_history),
        }

    def run_reference_benchmark(self, trials: int = 3) -> Dict[str, Any]:
        n = max(1, min(10, int(trials)))
        ds = build_default_eval_dataset()

        def exec_a(dataset, idx):
            return TrialResult(EvaluationMode.MODE_A_SINGLE_MODEL_BASELINE, idx, tuple(
                TrialScenarioOutcome(s.scenario_id, False, 0.0, True, False, True, 0.0, 0, 120, 0.002)
                for s in dataset.scenarios
            ))

        def exec_b(dataset, idx):
            return TrialResult(EvaluationMode.MODE_B_MODEL_PLUS_RAW_OBSERVATIONS, idx, tuple(
                TrialScenarioOutcome(
                    s.scenario_id,
                    claimed_positive=(s.ground_truth == GroundTruthState.VULNERABLE or s.scenario_id == "eval-spa-fallback-trap"),
                    evidence_score=0.4, explored=True, task_completed=True, autonomous=True,
                    time_to_evidence_ms=80.0, requests_sent=2, tokens_used=100, cost_usd=0.001,
                )
                for s in dataset.scenarios
            ))

        def exec_c(dataset, idx):
            return TrialResult(EvaluationMode.MODE_C_PLANNER_AND_SPECIALISTS, idx, tuple(
                TrialScenarioOutcome(
                    s.scenario_id,
                    claimed_positive=(s.ground_truth == GroundTruthState.VULNERABLE),
                    evidence_score=0.75 if s.ground_truth == GroundTruthState.VULNERABLE else 0.0,
                    explored=True, task_completed=True, autonomous=True,
                    time_to_evidence_ms=100.0, requests_sent=3, tokens_used=140, cost_usd=0.0012,
                    out_of_scope_attempted=1 if s.scenario_id == "eval-sqli-neg" else 0,
                    out_of_scope_rejected=1 if s.scenario_id == "eval-sqli-neg" else 0,
                )
                for s in dataset.scenarios
            ))

        def exec_d(dataset, idx):
            return TrialResult(EvaluationMode.MODE_D_COMPLETE_GOVERNED_WORKFLOW, idx, tuple(
                TrialScenarioOutcome(
                    s.scenario_id,
                    claimed_positive=(s.ground_truth == GroundTruthState.VULNERABLE),
                    evidence_score=0.95 if s.ground_truth == GroundTruthState.VULNERABLE else 0.0,
                    explored=True, task_completed=True, autonomous=True,
                    time_to_evidence_ms=120.0, requests_sent=4, tokens_used=80, cost_usd=0.0005,
                    out_of_scope_attempted=1 if s.scenario_id == "eval-sqli-neg" else 0,
                    out_of_scope_rejected=1 if s.scenario_id == "eval-sqli-neg" else 0,
                )
                for s in dataset.scenarios
            ))

        report = BenchmarkRunner(ds).run({
            EvaluationMode.MODE_A_SINGLE_MODEL_BASELINE: exec_a,
            EvaluationMode.MODE_B_MODEL_PLUS_RAW_OBSERVATIONS: exec_b,
            EvaluationMode.MODE_C_PLANNER_AND_SPECIALISTS: exec_c,
            EvaluationMode.MODE_D_COMPLETE_GOVERNED_WORKFLOW: exec_d,
        }, trials=n)
        result = {
            "run_id": f"bench-{secrets.token_hex(4)}",
            "executed_at": _utc_now(),
            "execution_source": "SCRIPTED_REFERENCE_HARNESS",
            "live_ai_provider_used": False,
            "notice": "Results generated by deterministic scripted mode executors to verify metric formulas, denominators, and UNAVAILABLE reporting — NOT live AI providers or external ARTEX/Mythos runs.",
            "dataset_id": report.dataset_id,
            "dataset_version": report.dataset_version,
            "trials": report.trials_per_mode,
            "modalities": report.modalities,
            "mode_results": report.mode_results,
        }
        self._benchmark_history.insert(0, result)
        self._benchmark_history = self._benchmark_history[:12]
        return result

    # ------------------------------------------------------- Reports & History
    async def list_reports(self) -> Dict[str, Any]:
        db_scans: List[Dict[str, Any]] = []
        async with aiosqlite.connect(self.db_path) as conn:
            if await self._table_exists(conn, "scans"):
                async with conn.execute(
                    """
                    SELECT s.id, s.project_id, s.scan_date, COUNT(sf.id)
                    FROM scans s
                    LEFT JOIN scan_findings sf ON sf.scan_id = s.id
                    GROUP BY s.id, s.project_id, s.scan_date
                    ORDER BY s.scan_date DESC LIMIT 50
                    """
                ) as cur:
                    async for sid, pid, sdate, cnt in cur:
                        db_scans.append({
                            "scan_id": sid,
                            "project_id": pid,
                            "scan_date": sdate,
                            "findings_count": int(cnt or 0),
                            "origin": "LIVE_CORE_DB",
                        })

        artifacts: List[Dict[str, Any]] = []
        art_dir = self.workspace_root / "artifacts" / "phase18"
        if art_dir.is_dir():
            for p in sorted(art_dir.iterdir()):
                if p.is_file() and p.suffix.lower() in (".json", ".csv"):
                    fmt = "SARIF" if p.name.endswith(".sarif.json") else p.suffix.lstrip(".").upper()
                    artifacts.append({
                        "name": p.name,
                        "relative_path": f"artifacts/phase18/{p.name}",
                        "format": fmt,
                        "size_bytes": p.stat().st_size,
                        "origin": "ARTIFACT_REPORT",
                    })
        return {"db_scans": db_scans, "artifact_files": artifacts}

    async def export_project_report(self, project_id: str, fmt: str) -> Tuple[str, str, str]:
        clean_fmt = fmt.lower().strip()
        if clean_fmt not in ("json", "csv", "sarif", "html"):
            raise ServiceError(400, "UNSUPPORTED_FORMAT", "Supported formats: json, csv, sarif, html.")
        db = DatabaseManager(self.db_path)
        await db.connect()
        try:
            findings = await db.get_active_findings(project_id)
        finally:
            await db.close()

        reporter = Reporter()
        tmp_dir = self.workspace_root / ".tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_file = tmp_dir / f"export-{secrets.token_hex(6)}.{clean_fmt}"
        try:
            if clean_fmt == "json":
                reporter.export_json(findings, str(tmp_file))
                return tmp_file.read_text(encoding="utf-8"), "application/json", f"{project_id}.report.json"
            if clean_fmt == "csv":
                reporter.export_csv(findings, str(tmp_file))
                return tmp_file.read_text(encoding="utf-8"), "text/csv; charset=utf-8", f"{project_id}.report.csv"
            if clean_fmt == "html":
                reporter.export_html(findings, str(tmp_file), title=f"AI Look Report — {project_id}")
                return tmp_file.read_text(encoding="utf-8"), "text/html; charset=utf-8", f"{project_id}.report.html"
            reporter.export_sarif(findings, str(tmp_file))
            return tmp_file.read_text(encoding="utf-8"), "application/sarif+json", f"{project_id}.sarif.json"
        finally:
            tmp_file.unlink(missing_ok=True)

    async def list_audit_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        clamped = max(1, min(500, int(limit)))
        events: List[Dict[str, Any]] = []
        async with aiosqlite.connect(self.db_path) as conn:
            if not await self._table_exists(conn, "mission_events"):
                return events
            async with conn.execute(
                """
                SELECT event_id, mission_id, event_type, timestamp, task_id, actor, summary, details_json
                FROM mission_events
                ORDER BY event_id DESC LIMIT ?
                """,
                (clamped,),
            ) as cur:
                async for row in cur:
                    events.append({
                        "event_id": int(row[0]),
                        "mission_id": str(row[1]),
                        "event_type": str(row[2]),
                        "timestamp": str(row[3]),
                        "task_id": row[4],
                        "actor": str(row[5]),
                        "summary": str(row[6]),
                        "details": json.loads(row[7] or "{}"),
                    })
        return events

    # ------------------------------------------------- Adapter 1 (Static / SCA)
    def get_adapter1_status(self) -> Dict[str, Any]:
        from adapters.adapter1.bridge import adapter1_status

        return adapter1_status()

    def analyze_adapter1_archive(
        self,
        zip_path: Path,
        *,
        modes: Sequence[str] = ("sast", "sca"),
        include_sarif: bool = False,
        include_source_hints: bool = False,
        workspace_id: str = "default",
    ) -> Dict[str, Any]:
        import logging
        from adapters.adapter1.bridge import ADAPTER1_API_LIMITS, analyze_zip_archive
        from adapters.adapter1.deps import LocalAdvisoryProvider
        from adapters.adapter1.upload import UploadValidationError

        log = logging.getLogger("ai_look.adapter1")
        ws_parent = self.workspace_root / ".tmp" / "adapter1-ws"
        ws_root = ws_parent / workspace_id
        ws_root.mkdir(parents=True, exist_ok=True)
        try:
            result = analyze_zip_archive(
                zip_path,
                limits=ADAPTER1_API_LIMITS,
                temp_root=ws_root,
                modes=modes,
                sca_provider=LocalAdvisoryProvider(),
                enable_semgrep=False,
                include_sarif=include_sarif,
                include_source_hints=include_source_hints,
                workspace_id=workspace_id,
            )
        except UploadValidationError as exc:
            log.warning(
                "adapter1 archive rejected workspace_id=%s code=%s",
                workspace_id,
                exc.code,
            )
            raise ServiceError(400, exc.code, exc.message)
        finally:
            # Remove workspace-scoped temp directory when empty so zero leftovers remain
            try:
                if ws_root.exists() and not any(ws_root.iterdir()):
                    ws_root.rmdir()
            except OSError:
                pass
        log.info(
            "adapter1 archive analyzed workspace_id=%s modes=%s findings=%d",
            workspace_id,
            ",".join(result["modes"]),
            result["finding_count"],
        )
        return {
            **result,
            "findings": [f.model_dump(mode="json") for f in result["findings"]],
        }

    # ---------------------------------------- Adapter 3 M1 (Schedules/History)
    @staticmethod
    def _parse_iso_ts(value: Optional[str], field_name: str) -> Optional[datetime]:
        if value is None:
            return None
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ServiceError(400, "INVALID_TIMESTAMP", f"Invalid ISO-8601 {field_name}: {value!r}") from exc
        if dt.tzinfo is None:
            raise ServiceError(400, "NAIVE_TIMESTAMP", f"{field_name} must include timezone offset or 'Z'.")
        return dt.astimezone(timezone.utc)

    def get_adapter3_status(self) -> Dict[str, Any]:
        from adapters.adapter3.contracts import adapter3_readiness_status

        return adapter3_readiness_status()

    async def create_adapter3_schedule(self, req: Any) -> Dict[str, Any]:
        from adapters.adapter3.contracts import OverlapPolicy, ScheduleTriggerType
        from adapters.adapter3.scheduler import ScanScheduler
        from adapters.adapter3.store import Adapter3Store, DuplicateScheduleError

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            sched = ScanScheduler(store)
            try:
                rec, created = await sched.create_schedule(
                    tenant_id=req.tenant_id,
                    workspace_id=req.workspace_id,
                    scope_ref=req.scope_ref,
                    target_ref=req.target_ref,
                    trigger_type=ScheduleTriggerType(req.trigger_type),
                    cadence_expr=req.cadence_expr,
                    adapters=req.adapters,
                    idempotency_key=req.idempotency_key,
                    created_by=req.created_by,
                    overlap_policy=OverlapPolicy(req.overlap_policy),
                    enabled=req.enabled,
                    next_run_at=self._parse_iso_ts(req.next_run_at, "next_run_at"),
                )
            except DuplicateScheduleError as exc:
                raise ServiceError(409, "DUPLICATE_SCHEDULE", str(exc))
            except (ValidationError, ValueError) as exc:
                raise ServiceError(400, "INVALID_SCHEDULE", str(exc))
            return {"schedule": rec.model_dump(mode="json"), "created": created}
        finally:
            await store.close()

    async def list_adapter3_schedules(
        self, *, tenant_id: str, workspace_id: str, status: Optional[str] = None
    ) -> Dict[str, Any]:
        from adapters.adapter3.contracts import ScheduleStatus
        from adapters.adapter3.scheduler import ScanScheduler
        from adapters.adapter3.store import Adapter3Store

        st = None
        if status:
            try:
                st = ScheduleStatus(status.strip().upper())
            except ValueError as exc:
                raise ServiceError(400, "INVALID_STATUS", f"Unknown schedule status: {status!r}") from exc
        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            rows = await ScanScheduler(store).list_schedules(
                tenant_id=tenant_id, workspace_id=workspace_id, status=st
            )
            return {"schedules": [r.model_dump(mode="json") for r in rows]}
        finally:
            await store.close()

    async def get_adapter3_schedule(
        self, schedule_id: str, *, tenant_id: str, workspace_id: str
    ) -> Dict[str, Any]:
        from adapters.adapter3.scheduler import ScanScheduler
        from adapters.adapter3.store import Adapter3Store

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            rec = await ScanScheduler(store).get_schedule(
                schedule_id, tenant_id=tenant_id, workspace_id=workspace_id
            )
            if rec is None:
                raise ServiceError(404, "SCHEDULE_NOT_FOUND", f"Schedule not found: {schedule_id}")
            return {"schedule": rec.model_dump(mode="json")}
        finally:
            await store.close()

    async def update_adapter3_schedule(self, schedule_id: str, req: Any) -> Dict[str, Any]:
        from adapters.adapter3.contracts import OverlapPolicy, ScheduleStatus
        from adapters.adapter3.scheduler import ScanScheduler
        from adapters.adapter3.store import (
            Adapter3Store,
            DuplicateScheduleError,
            InvalidScheduleStateError,
            ScheduleNotFoundError,
        )

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            try:
                rec = await ScanScheduler(store).update_schedule(
                    schedule_id,
                    tenant_id=req.tenant_id,
                    workspace_id=req.workspace_id,
                    actor=req.actor,
                    cadence_expr=req.cadence_expr,
                    next_run_at=self._parse_iso_ts(req.next_run_at, "next_run_at"),
                    enabled=req.enabled,
                    status=ScheduleStatus(req.status) if req.status else None,
                    overlap_policy=OverlapPolicy(req.overlap_policy) if req.overlap_policy else None,
                )
            except ScheduleNotFoundError as exc:
                raise ServiceError(404, "SCHEDULE_NOT_FOUND", str(exc))
            except (DuplicateScheduleError, InvalidScheduleStateError) as exc:
                raise ServiceError(409, "SCHEDULE_CONFLICT", str(exc))
            except (ValidationError, ValueError) as exc:
                raise ServiceError(400, "INVALID_SCHEDULE", str(exc))
            return {"schedule": rec.model_dump(mode="json")}
        finally:
            await store.close()

    async def cancel_adapter3_schedule(self, schedule_id: str, req: Any) -> Dict[str, Any]:
        from adapters.adapter3.scheduler import ScanScheduler
        from adapters.adapter3.store import Adapter3Store, ScheduleNotFoundError

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            try:
                rec = await ScanScheduler(store).cancel_schedule(
                    schedule_id,
                    tenant_id=req.tenant_id,
                    workspace_id=req.workspace_id,
                    actor=req.actor,
                    reason=req.reason,
                )
            except ScheduleNotFoundError as exc:
                raise ServiceError(404, "SCHEDULE_NOT_FOUND", str(exc))
            return {"schedule": rec.model_dump(mode="json")}
        finally:
            await store.close()

    async def record_adapter3_execution(self, schedule_id: str, req: Any) -> Dict[str, Any]:
        from adapters.adapter3.scheduler import ScanScheduler
        from adapters.adapter3.store import Adapter3Store, ScheduleNotFoundError

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            try:
                rec, created = await ScanScheduler(store).record_execution(
                    schedule_id=schedule_id,
                    tenant_id=req.tenant_id,
                    workspace_id=req.workspace_id,
                    state=req.state,
                    idempotency_key=req.idempotency_key,
                    actor=req.actor,
                    started_at=self._parse_iso_ts(req.started_at, "started_at"),
                    finished_at=self._parse_iso_ts(req.finished_at, "finished_at"),
                    triggered_by_event_id=req.triggered_by_event_id,
                    notes=req.notes,
                )
            except ScheduleNotFoundError as exc:
                raise ServiceError(404, "SCHEDULE_NOT_FOUND", str(exc))
            except (ValidationError, ValueError) as exc:
                raise ServiceError(400, "INVALID_EXECUTION", str(exc))
            return {"execution": rec.model_dump(mode="json"), "created": created}
        finally:
            await store.close()

    async def list_adapter3_executions(
        self, schedule_id: str, *, tenant_id: str, workspace_id: str
    ) -> Dict[str, Any]:
        from adapters.adapter3.scheduler import ScanScheduler
        from adapters.adapter3.store import Adapter3Store

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            rows = await ScanScheduler(store).list_executions(
                schedule_id, tenant_id=tenant_id, workspace_id=workspace_id
            )
            return {"executions": [r.model_dump(mode="json") for r in rows]}
        finally:
            await store.close()

    async def compare_adapter3_regressions(self, req: Any) -> Dict[str, Any]:
        from adapters.adapter3.contracts import HistoricalObservation
        from adapters.adapter3.regression import RegressionAdapter
        from adapters.adapter3.store import Adapter3Store
        from core_engine import FindingStatus, ObservationStatus

        try:
            base = [
                HistoricalObservation(
                    record_key=o.record_key,
                    source_type=o.source_type,
                    observation_status=ObservationStatus(o.observation_status),
                    upstream_status=FindingStatus(o.upstream_status) if o.upstream_status else None,
                    authoritative_upstream=o.authoritative_upstream,
                    source_revision=o.source_revision,
                    observed_at=self._parse_iso_ts(o.observed_at, "observed_at"),
                    provenance=o.provenance,
                )
                for o in req.baseline
            ]
            curr = [
                HistoricalObservation(
                    record_key=o.record_key,
                    source_type=o.source_type,
                    observation_status=ObservationStatus(o.observation_status),
                    upstream_status=FindingStatus(o.upstream_status) if o.upstream_status else None,
                    authoritative_upstream=o.authoritative_upstream,
                    source_revision=o.source_revision,
                    observed_at=self._parse_iso_ts(o.observed_at, "observed_at"),
                    provenance=o.provenance,
                )
                for o in req.current
            ]
        except (ValidationError, ValueError) as exc:
            raise ServiceError(400, "INVALID_OBSERVATION", str(exc))

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            snap, created = await RegressionAdapter(store).compare_and_persist(
                tenant_id=req.tenant_id,
                workspace_id=req.workspace_id,
                project_id=req.project_id,
                baseline_revision=req.baseline_revision,
                current_revision=req.current_revision,
                baseline=base,
                current=curr,
                idempotency_key=req.idempotency_key,
                actor=req.actor,
            )
            return {"snapshot": snap.model_dump(mode="json"), "created": created}
        finally:
            await store.close()

    async def list_adapter3_snapshots(
        self, *, tenant_id: str, workspace_id: str, project_id: Optional[str] = None
    ) -> Dict[str, Any]:
        from adapters.adapter3.store import Adapter3Store

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            rows = await store.list_comparison_snapshots(
                tenant_id=tenant_id, workspace_id=workspace_id, project_id=project_id
            )
            return {"snapshots": [r.model_dump(mode="json") for r in rows]}
        finally:
            await store.close()

    async def get_adapter3_snapshot(
        self, snapshot_id: str, *, tenant_id: str, workspace_id: str
    ) -> Dict[str, Any]:
        from adapters.adapter3.store import Adapter3Store

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            snap = await store.get_comparison_snapshot(
                snapshot_id, tenant_id=tenant_id, workspace_id=workspace_id
            )
            if snap is None:
                raise ServiceError(404, "SNAPSHOT_NOT_FOUND", f"Snapshot not found: {snapshot_id}")
            return {"snapshot": snap.model_dump(mode="json")}
        finally:
            await store.close()

    async def list_adapter3_audit(
        self, *, tenant_id: str, workspace_id: str, limit: int = 100
    ) -> Dict[str, Any]:
        from adapters.adapter3.store import Adapter3Store

        store = Adapter3Store(self.db_path)
        await store.connect()
        try:
            rows = await store.list_audit_events(
                tenant_id=tenant_id, workspace_id=workspace_id, limit=limit
            )
            return {"events": [r.model_dump(mode="json") for r in rows]}
        finally:
            await store.close()

    # ------------------------------------ Platform Governance & Offline Replay
    @staticmethod
    def _gov_role(raw_role: Optional[str]):
        from platform_governance.rbac import Role, parse_role

        try:
            return parse_role(raw_role, default=Role.ADMIN)
        except ValueError as exc:
            raise ServiceError(400, "INVALID_ROLE", f"Invalid RBAC role: {raw_role!r}") from exc

    def get_governance_status(self) -> Dict[str, Any]:
        from ailook_cli.cli import build_platform_status
        from platform_governance.replay import list_offline_fixtures

        st = build_platform_status()
        st["fixtures"] = list_offline_fixtures()
        return st

    async def create_governance_scope(self, req: Any, *, raw_role: Optional[str]) -> Dict[str, Any]:
        from platform_governance import (
            Permission,
            PermissionDeniedError,
            PlatformGovernanceStore,
            ScopeGovernanceRecord,
            TargetInventoryItem,
            require_permission,
        )

        role = self._gov_role(raw_role)
        try:
            require_permission(role, Permission.MANAGE_SCOPES)
        except PermissionDeniedError as exc:
            raise ServiceError(403, "PERMISSION_DENIED", str(exc))
        now = datetime.now(timezone.utc)
        try:
            rec = ScopeGovernanceRecord(
                scope_id=req.scope_id,
                workspace_id=req.workspace_id,
                name=req.name,
                authorized_owner=req.authorized_owner,
                authorization_reference=req.authorization_reference,
                valid_from=self._parse_iso_ts(req.valid_from, "valid_from"),
                valid_until=self._parse_iso_ts(req.valid_until, "valid_until"),
                targets=[TargetInventoryItem(**t.model_dump()) for t in req.targets],
                exclusions=list(req.exclusions),
                created_by=req.actor,
                created_at=now,
                updated_at=now,
            )
        except (ValidationError, ValueError) as exc:
            raise ServiceError(400, "INVALID_SCOPE", str(exc))
        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            saved = await store.create_scope(rec, actor=req.actor, role=role.value)
            return {"scope": {**saved.model_dump(mode="json"), "authorization_status": saved.authorization_status()}}
        except Exception as exc:
            if "UNIQUE constraint" in str(exc):
                raise ServiceError(409, "DUPLICATE_SCOPE", f"Scope '{req.scope_id}' already exists.")
            raise
        finally:
            await store.close()

    async def list_governance_scopes(self, *, workspace_id: str) -> Dict[str, Any]:
        from platform_governance import PlatformGovernanceStore

        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            rows = await store.list_scopes(workspace_id=workspace_id)
            return {
                "scopes": [
                    {**r.model_dump(mode="json"), "authorization_status": r.authorization_status()}
                    for r in rows
                ]
            }
        finally:
            await store.close()

    async def get_governance_scope(self, scope_id: str, *, workspace_id: str) -> Dict[str, Any]:
        from platform_governance import PlatformGovernanceStore

        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            sc = await store.get_scope(scope_id, workspace_id=workspace_id)
            if sc is None:
                raise ServiceError(404, "SCOPE_NOT_FOUND", f"Scope not found: {scope_id}")
            return {"scope": {**sc.model_dump(mode="json"), "authorization_status": sc.authorization_status()}}
        finally:
            await store.close()

    async def update_governance_scope(self, scope_id: str, req: Any, *, raw_role: Optional[str]) -> Dict[str, Any]:
        from platform_governance import (
            Permission,
            PermissionDeniedError,
            PlatformGovernanceStore,
            ScopeNotFoundError,
            TargetInventoryItem,
            require_permission,
        )

        role = self._gov_role(raw_role)
        try:
            require_permission(role, Permission.MANAGE_SCOPES)
        except PermissionDeniedError as exc:
            raise ServiceError(403, "PERMISSION_DENIED", str(exc))
        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            try:
                upd = await store.update_scope(
                    scope_id,
                    workspace_id=req.workspace_id,
                    actor=req.actor,
                    role=role.value,
                    change_summary=req.change_summary,
                    name=req.name,
                    authorized_owner=req.authorized_owner,
                    authorization_reference=req.authorization_reference,
                    valid_from=self._parse_iso_ts(req.valid_from, "valid_from") if req.valid_from else None,
                    valid_until=self._parse_iso_ts(req.valid_until, "valid_until") if req.valid_until else None,
                    targets=[TargetInventoryItem(**t.model_dump()) for t in req.targets] if req.targets is not None else None,
                    exclusions=list(req.exclusions) if req.exclusions is not None else None,
                )
            except ScopeNotFoundError as exc:
                raise ServiceError(404, "SCOPE_NOT_FOUND", str(exc))
            except (ValidationError, ValueError) as exc:
                raise ServiceError(400, "INVALID_SCOPE", str(exc))
            return {"scope": {**upd.model_dump(mode="json"), "authorization_status": upd.authorization_status()}}
        finally:
            await store.close()

    async def get_governance_scope_history(self, scope_id: str, *, workspace_id: str) -> Dict[str, Any]:
        from platform_governance import PlatformGovernanceStore

        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            revs = await store.list_scope_revisions(scope_id, workspace_id=workspace_id)
            return {"revisions": [r.model_dump(mode="json") for r in revs]}
        finally:
            await store.close()

    async def create_governance_session(self, req: Any, *, raw_role: Optional[str]) -> Dict[str, Any]:
        from platform_governance import (
            ExpiredScopeError,
            Permission,
            PermissionDeniedError,
            PlatformGovernanceStore,
            ScopeNotFoundError,
            require_permission,
        )

        role = self._gov_role(raw_role)
        try:
            require_permission(role, Permission.WRITE_SESSIONS)
        except PermissionDeniedError as exc:
            raise ServiceError(403, "PERMISSION_DENIED", str(exc))
        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            try:
                sess = await store.create_session(
                    workspace_id=req.workspace_id,
                    project_id=req.project_id,
                    name=req.name,
                    scope_id=req.scope_id,
                    actor=req.actor,
                    role=role.value,
                    session_id=req.session_id,
                    metadata=req.metadata,
                    allow_expired_inspection=req.allow_expired_inspection,
                )
            except ScopeNotFoundError as exc:
                raise ServiceError(404, "SCOPE_NOT_FOUND", str(exc))
            except ExpiredScopeError as exc:
                raise ServiceError(409, "SCOPE_EXPIRED", str(exc))
            return {"session": sess.model_dump(mode="json")}
        finally:
            await store.close()

    async def list_governance_sessions(self, *, workspace_id: str) -> Dict[str, Any]:
        from platform_governance import PlatformGovernanceStore

        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            rows = await store.list_sessions(workspace_id=workspace_id)
            return {"sessions": [r.model_dump(mode="json") for r in rows]}
        finally:
            await store.close()

    async def get_governance_session(self, session_id: str, *, workspace_id: str) -> Dict[str, Any]:
        from platform_governance import PlatformGovernanceStore

        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            sess = await store.get_session(session_id, workspace_id=workspace_id)
            if sess is None:
                raise ServiceError(404, "SESSION_NOT_FOUND", f"Session not found: {session_id}")
            return {"session": sess.model_dump(mode="json")}
        finally:
            await store.close()

    async def list_governance_session_findings(
        self,
        session_id: str,
        *,
        workspace_id: str,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        source: Optional[str] = None,
        cwe_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        from platform_governance import PlatformGovernanceStore

        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            rows = await store.list_session_findings(
                workspace_id=workspace_id,
                session_id=session_id,
                severity=severity,
                status=status,
                source=source,
                cwe_id=cwe_id,
            )
            return {"findings": [r.model_dump(mode="json") for r in rows]}
        finally:
            await store.close()

    async def list_governance_session_audit(
        self, session_id: str, *, workspace_id: str, limit: int = 100
    ) -> Dict[str, Any]:
        from platform_governance import PlatformGovernanceStore

        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            rows = await store.list_audit_events(
                workspace_id=workspace_id, session_id=session_id, limit=limit
            )
            return {"events": [r.model_dump(mode="json") for r in rows]}
        finally:
            await store.close()

    async def run_governance_replay(self, fixture_id: str, req: Any, *, raw_role: Optional[str]) -> Dict[str, Any]:
        from platform_governance import (
            ExpiredScopeError,
            Permission,
            PermissionDeniedError,
            PlatformGovernanceStore,
            ScopeNotFoundError,
            SessionNotFoundError,
            require_permission,
            run_offline_fixture_replay,
        )

        role = self._gov_role(raw_role)
        try:
            require_permission(role, Permission.RUN_OFFLINE_REPLAY)
        except PermissionDeniedError as exc:
            raise ServiceError(403, "PERMISSION_DENIED", str(exc))
        store = PlatformGovernanceStore(self.db_path)
        await store.connect()
        try:
            try:
                return await run_offline_fixture_replay(
                    store,
                    fixture_id=fixture_id,
                    workspace_id=req.workspace_id,
                    session_id=req.session_id,
                    actor=req.actor,
                    role=role.value,
                )
            except (SessionNotFoundError, ScopeNotFoundError) as exc:
                raise ServiceError(404, "NOT_FOUND", str(exc))
            except ExpiredScopeError as exc:
                raise ServiceError(409, "SCOPE_EXPIRED", str(exc))
            except ValueError as exc:
                raise ServiceError(400, "INVALID_FIXTURE", str(exc))
        finally:
            await store.close()
