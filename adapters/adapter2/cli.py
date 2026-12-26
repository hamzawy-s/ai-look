"""Scope-required CLI entrypoint for authorized Adapter 2 assessments (Phase 17).

Executes the full governed Adapter 2 pipeline:
Scope Authorization -> Asset Discovery -> Planner -> Tool Registry ->
Workers -> RequestEngine -> BudgetManager -> Candidate ->
Deterministic Verification -> Finding -> Retest -> Reporting.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from adapters.shared.ai.manager import load_ai_config
from core_engine import FindingsPipeline
from reporting.reporter import Reporter

from .approvals import ApprovalGate
from .auth_session import IdentityProfile, SessionVault
from .authorization_policy import ScopeAuthorizationPolicy
from .budget import BudgetManager
from .context import create_context
from .orchestrator import AssessmentOrchestrator
from .pipeline_runner import Adapter2PipelineRunner
from .request import RequestConfig, RequestEngine
from .retest import RetestEngine, build_default_retest_runners
from .session import AssessmentLedgerStore
from .source_hints import SourceHintBundle


def load_scope_policy_file(path: str | Path) -> ScopeAuthorizationPolicy:
    """Load an explicit ScopeAuthorizationPolicy from JSON, TOML, or simple YAML."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"scope file not found: {file_path}")
    data: Dict[str, Any] = load_ai_config(file_path)
    return ScopeAuthorizationPolicy(
        allowed_hosts=data.get("allowed_hosts") or (),
        wildcard_subdomains=data.get("wildcard_subdomains") or (),
        allowed_schemes=data.get("allowed_schemes") or ("https",),
        allowed_ports=data.get("allowed_ports"),
        allowed_path_prefixes=data.get("allowed_path_prefixes") or ("/",),
        allowed_methods=data.get("allowed_methods") or ("GET", "POST"),
        allowed_ips=data.get("allowed_ips"),
        excluded_path_prefixes=data.get("excluded_path_prefixes") or (),
        expires_at=data.get("expires_at"),
        allowed_assessment_types=data.get("allowed_assessment_types"),
        approved_identities=data.get("approved_identities"),
        max_requests_budget=int(data.get("max_requests_budget", 100)),
        max_concurrency=int(data.get("max_concurrency", 3)),
        authorization_reference=data.get("authorization_reference"),
        require_reference_for_external=bool(data.get("require_reference_for_external", True)),
    )


class _SessionEngineWrapper:
    """Thin governed wrapper: delegates every request to the canonical
    RequestEngine (scope/DNS/TLS/budget enforcement unchanged) after merging
    SessionVault headers that are released only for ACTIVE identities whose
    allowed origin matches the request URL and whose scope authorizes it.
    Per-request headers set by an adapter always win (case-insensitive).
    Raw session values are registered for redaction by SessionVault and are
    never logged here."""

    def __init__(self, inner: Any, vault: SessionVault, identity_id: str) -> None:
        self._inner = inner
        self._vault = vault
        self._identity_id = identity_id

    async def send_request(self, method: str = "GET", url: str = "", **kwargs: Any) -> Any:
        session_headers: Dict[str, str] = {}
        try:
            got = await self._vault.headers_for_request(self._identity_id, url, method)
            if got:
                session_headers = got
        except Exception:
            session_headers = {}
        if session_headers:
            merged: Dict[str, str] = dict(kwargs.get("headers") or {})
            existing = {str(k).lower() for k in merged}
            for key, value in session_headers.items():
                if str(key).lower() not in existing:
                    merged[key] = value
            kwargs["headers"] = merged
        return await self._inner.send_request(method=method, url=url, **kwargs)

    async def aclose(self) -> None:
        await self._inner.aclose()


async def _wrap_engine_with_session(
    engine: Any,
    policy: ScopeAuthorizationPolicy,
    target: str,
    session_file: str,
    identity_override: Optional[str] = None,
) -> Any:
    """Load a local session file (JSON: identity_id/role/headers) into a
    SessionVault restricted to the target origin, and wrap the engine."""
    path = Path(session_file)
    if not path.is_file():
        raise FileNotFoundError(f"session file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("session file must contain a JSON object")
    identity_id = str(identity_override or data.get("identity_id") or "").strip()
    headers = data.get("headers")
    if not identity_id or not isinstance(headers, dict) or not headers:
        raise ValueError("session file requires identity_id and a non-empty headers object")
    vault = SessionVault(policy, approved_identities=policy.approved_identities)
    profile = IdentityProfile(
        identity_id=identity_id,
        role=str(data.get("role") or "user"),
    )
    await vault.register_session(profile, {str(k): str(v) for k, v in headers.items()}, allowed_origins=(target,))
    return _SessionEngineWrapper(engine, vault, identity_id)


def _parse_seed_params(items: Sequence[str]) -> Dict[str, str]:
    params: Dict[str, str] = {}
    for item in items:
        if "=" in item:
            k, v = item.split("=", 1)
            if k.strip():
                params[k.strip()] = v.strip()
    return params


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


async def _run_assess(args: argparse.Namespace) -> int:
    try:
        policy = load_scope_policy_file(args.scope_file)
    except Exception as exc:
        print(f"[DENY] Invalid or missing scope file: {exc}", file=sys.stderr)
        return 2

    if not policy.is_authorized(args.target, "GET"):
        print(f"[DENY] Target is not authorized by scope policy: {args.target}", file=sys.stderr)
        return 2

    scan_id = args.scan_id or f"scan-{uuid.uuid4().hex[:8]}"
    scan_date = _utc_now()
    budget = BudgetManager(default_max_requests=policy.max_requests_budget)
    engine = RequestEngine(
        policy,
        config=RequestConfig(allow_private_ips=bool(args.allow_private_ips)),
    )
    if getattr(args, "session_file", None):
        try:
            engine = await _wrap_engine_with_session(engine, policy, args.target, args.session_file, args.session_identity)
        except Exception as exc:
            print(f"[DENY] Invalid session file: {exc}", file=sys.stderr)
            await engine.aclose()
            return 2
    pipeline = FindingsPipeline(db_name=args.db_path, enable_ai=False)
    store = AssessmentLedgerStore(args.db_path)
    reporter = Reporter()
    gate = ApprovalGate()
    for tool_id in args.approve_tool or []:
        gate.grant(scan_id, tool_id, ())

    hint_bundle: Optional[SourceHintBundle] = None
    if args.source_hints:
        hint_bundle = SourceHintBundle.from_sarif_file(args.source_hints)

    try:
        ctx = create_context(
            project_id=args.project_id,
            scan_id=scan_id,
            scan_date=scan_date,
            target_url=args.target,
            scope=policy,
            request_engine=engine,
            budget_manager=budget,
        )
        orch = AssessmentOrchestrator(ctx, pipeline, reporter, ledger_store=store)
        seed_params = _parse_seed_params(args.seed_param or [])
        for pname in seed_params:
            orch.asset_inventory.register_parameter(args.target, pname, method="GET")

        runner = Adapter2PipelineRunner(
            orch,
            approval_gate=gate,
            enable_lab_fixtures=bool(args.enable_lab_fixtures),
            max_concurrency=policy.max_concurrency,
            seed_parameter_values=seed_params,
            source_hint_bundle=hint_bundle,
            check_exposures=bool(args.check_exposures),
        )
        summary = await runner.run(
            max_cycles=max(1, int(args.max_cycles)),
            report_json_path=args.output_json,
        )
        assessment = summary.assessment
        if args.output_csv:
            reporter.export_csv(assessment.findings, args.output_csv)
        if args.output_sarif:
            reporter.export_sarif(
                assessment.findings,
                args.output_sarif,
                candidates_count=len(assessment.candidates),
                coverage_count=len(assessment.coverage_records),
            )
        print(json.dumps({
            "scan_id": scan_id,
            "project_id": args.project_id,
            "assets": len(assessment.assets),
            "findings": len(assessment.findings),
            "candidates": len(assessment.candidates),
            "tools_registered": summary.tool_count,
            "planner_cycles": summary.autonomous_run.cycles_executed,
            "worker_traces": len(summary.autonomous_run.traces),
            "stop_reason": summary.autonomous_run.stop_reason.value,
            "requests_used": summary.requests_used,
            "coverage_outcome": assessment.coverage_outcome.value,
        }))
        return 0
    finally:
        await store.close()
        await pipeline.close()
        await engine.aclose()


async def _run_retest(args: argparse.Namespace) -> int:
    try:
        policy = load_scope_policy_file(args.scope_file)
    except Exception as exc:
        print(f"[DENY] Invalid or missing scope file: {exc}", file=sys.stderr)
        return 2
    if not policy.is_authorized(args.target, "GET"):
        print(f"[DENY] Target is not authorized by scope policy: {args.target}", file=sys.stderr)
        return 2

    scan_id = args.scan_id or f"retest-{uuid.uuid4().hex[:8]}"
    budget = BudgetManager(default_max_requests=policy.max_requests_budget)
    engine = RequestEngine(
        policy,
        config=RequestConfig(allow_private_ips=bool(args.allow_private_ips)),
    )
    if getattr(args, "session_file", None):
        try:
            engine = await _wrap_engine_with_session(engine, policy, args.target, args.session_file, args.session_identity)
        except Exception as exc:
            print(f"[DENY] Invalid session file: {exc}", file=sys.stderr)
            await engine.aclose()
            return 2
    pipeline = FindingsPipeline(db_name=args.db_path, enable_ai=False)
    reporter = Reporter()
    try:
        runners = build_default_retest_runners(
            engine,
            policy,
            budget_manager=budget,
            scan_id=scan_id,
            enable_lab_fixtures=bool(args.enable_lab_fixtures),
            seed_parameter_values=_parse_seed_params(args.seed_param or []),
        )
        retest = RetestEngine(pipeline)
        result = await retest.retest_project(
            project_id=args.project_id,
            scan_id=scan_id,
            scan_date=_utc_now(),
            runners=runners,
        )
        if args.output_json:
            reporter.export_json(result.findings, args.output_json)
        if args.output_csv:
            reporter.export_csv(result.findings, args.output_csv)
        if args.output_sarif:
            reporter.export_sarif(result.findings, args.output_sarif)
        print(json.dumps({
            "scan_id": result.scan_id,
            "present": result.present_count,
            "fixed": result.fixed_count,
            "reopened": result.reopened_count,
            "uncertain": result.uncertain_count,
        }))
        return 0
    finally:
        await pipeline.close()
        await engine.aclose()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ai-look", description="AI Look authorized Adapter 2 CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_assess = sub.add_parser("assess", help="Run an authorized full-pipeline Adapter 2 assessment")
    p_assess.add_argument("--scope-file", required=True, help="Explicit ScopeAuthorizationPolicy JSON/TOML/YAML file")
    p_assess.add_argument("--target", required=True, help="Authorized target URL")
    p_assess.add_argument("--project-id", required=True, help="Project identifier")
    p_assess.add_argument("--scan-id", default=None)
    p_assess.add_argument("--db-path", default="data/lifecycle.db")
    p_assess.add_argument("--config", default=None)
    p_assess.add_argument("--output-json", default=None)
    p_assess.add_argument("--output-csv", default=None)
    p_assess.add_argument("--output-sarif", default=None)
    p_assess.add_argument("--seed-param", action="append", default=[], help="Seed query parameter key=value")
    p_assess.add_argument("--check-exposures", action="store_true")
    p_assess.add_argument("--enable-lab-fixtures", action="store_true")
    p_assess.add_argument("--approve-tool", action="append", default=[])
    p_assess.add_argument("--source-hints", default=None, help="Optional Adapter 1 SARIF 2.1.0 hints file")
    p_assess.add_argument("--max-cycles", type=int, default=4)
    p_assess.add_argument("--allow-private-ips", action="store_true")
    p_assess.add_argument("--session-file", default=None, help="Local JSON session file (identity_id/role/headers); gitignored, never logged")
    p_assess.add_argument("--session-identity", default=None, help="Override identity_id from the session file")

    p_retest = sub.add_parser("retest", help="Run a scope-gated finding retest with real verifiers")
    p_retest.add_argument("--scope-file", required=True)
    p_retest.add_argument("--target", required=True)
    p_retest.add_argument("--project-id", required=True)
    p_retest.add_argument("--scan-id", default=None)
    p_retest.add_argument("--db-path", default="data/lifecycle.db")
    p_retest.add_argument("--seed-param", action="append", default=[])
    p_retest.add_argument("--enable-lab-fixtures", action="store_true")
    p_retest.add_argument("--allow-private-ips", action="store_true")
    p_retest.add_argument("--session-file", default=None, help="Local JSON session file (identity_id/role/headers); gitignored, never logged")
    p_retest.add_argument("--session-identity", default=None, help="Override identity_id from the session file")
    p_retest.add_argument("--output-json", default=None)
    p_retest.add_argument("--output-csv", default=None)
    p_retest.add_argument("--output-sarif", default=None)
    return parser


def cli_main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    if args.command == "assess":
        return asyncio.run(_run_assess(args))
    if args.command == "retest":
        return asyncio.run(_run_retest(args))
    return 2
