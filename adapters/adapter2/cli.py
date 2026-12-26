"""Scope-required CLI entrypoint for authorized Adapter 2 assessments (Phase 13).

Fail-closed by design:
* Missing, unreadable, expired, or non-matching ``--scope-file`` exits with
  code ``2`` and issues zero DNS or HTTP requests.
* Outputs JSON, CSV, and SARIF 2.1.0 reports cleanly.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from adapters.shared.ai.manager import load_ai_config
from core_engine import FindingsPipeline
from reporting.reporter import Reporter

from .assets import TargetSurfaceDiscoveryAdapter
from .authorization_policy import ScopeAuthorizationPolicy
from .budget import BudgetManager
from .context import create_context
from .exposure_assessor import ExposureAssessor
from .orchestrator import AssessmentOrchestrator
from .request import RequestConfig, RequestEngine
from .retest import RetestEngine
from .session import AssessmentLedgerStore
from .sqli import SQLiDetector
from .xss import XSSDetector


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
    pipeline = FindingsPipeline(db_name=args.db_path, enable_ai=False)
    store = AssessmentLedgerStore(args.db_path)
    reporter = Reporter()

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
        discovery = TargetSurfaceDiscoveryAdapter(
            engine, policy, budget_manager=budget, scan_id=scan_id,
            max_concurrent_requests=policy.max_concurrency,
        )
        await orch.discover_surface(discovery, seed_urls=[args.target])

        if args.check_exposures:
            exposure = ExposureAssessor(
                engine, policy, budget_manager=budget, scan_id=scan_id,
                max_concurrent_requests=policy.max_concurrency,
            )
            for rep in await exposure.assess_paths(args.target):
                orch.record_verification_report(rep, test_family="EXPOSURE")

        seed_params = _parse_seed_params(args.seed_param or [])
        if seed_params:
            sqli_det = SQLiDetector(
                engine, policy, enable_time_based=False, enable_union_based=False,
                budget_manager=budget, scan_id=scan_id,
                max_concurrent_requests=policy.max_concurrency,
            )
            await orch.assess_sqli(sqli_det, seed_params)
            xss_det = XSSDetector(
                engine, policy, budget_manager=budget, scan_id=scan_id,
                max_concurrent_requests=policy.max_concurrency,
            )
            await orch.assess_xss(xss_det, seed_params)

        assessment = await orch.finalize(args.output_json)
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
    pipeline = FindingsPipeline(db_name=args.db_path, enable_ai=False)
    try:
        retest = RetestEngine(pipeline)
        result = await retest.retest_project(
            project_id=args.project_id,
            scan_id=args.scan_id or f"retest-{uuid.uuid4().hex[:8]}",
            scan_date=_utc_now(),
            runners={},
        )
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


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ai-look", description="AI Look authorized Adapter 2 CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_assess = sub.add_parser("assess", help="Run an authorized Adapter 2 assessment")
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
    p_assess.add_argument("--allow-private-ips", action="store_true")

    p_retest = sub.add_parser("retest", help="Run a scope-gated finding retest")
    p_retest.add_argument("--scope-file", required=True)
    p_retest.add_argument("--target", required=True)
    p_retest.add_argument("--project-id", required=True)
    p_retest.add_argument("--scan-id", default=None)
    p_retest.add_argument("--db-path", default="data/lifecycle.db")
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
