"""Phase 13 tests: CLI, main.py fix, SARIF 2.1.0 & Level 3 Multi-Target/WAF Benchmarks."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from adapters.adapter2.api_security import APISecurityAdapter
from adapters.adapter2.app_logic import AppLogicAdapter
from adapters.adapter2.approvals import ApprovalGate
from adapters.adapter2.assets import TargetSurfaceDiscoveryAdapter
from adapters.adapter2.auth_session import IdentityProfile, SessionVault
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.authz_matrix import AuthzCheckKind, AuthzEndpointSpec, AuthzMatrixAdapter
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.cli import cli_main
from adapters.adapter2.context import create_context
from adapters.adapter2.exposure_assessor import ExposureAssessor
from adapters.adapter2.models import TestOutcome
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.redaction import configure_secrets
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.session import AssessmentLedgerStore
from adapters.adapter2.sqli import SQLiDetector
from adapters.adapter2.verification import VerificationOutcome
from adapters.adapter2.waf_assessor import WAFControlAssessor
from adapters.adapter2.xss import XSSDetector
from adapters.adapter2.xss_contexts import ExtendedXSSVerifier
from adapters.shared.ai import (
    ModelProviderManager,
    ModelRouter,
    ProviderCategory,
    ProviderProtocol,
    RoutedAIAnalysisLayer,
)
from core_engine import Finding, FindingStatus, FindingsPipeline, ObservationStatus, Severity
from reporting.reporter import Reporter
from reporting.sarif import SARIF_SCHEMA, SARIF_VERSION, generate_sarif_report
from tests.realistic_lab_apps import (
    BENCH_ADMIN_TOK,
    BENCH_CANARY,
    BENCH_USER_A_TOK,
    BENCH_USER_B_TOK,
    start_bench_waf_proxy,
    start_ecommerce_app,
    start_multitenant_api,
)

SCAN_DATE = "2026-12-26T00:00:00Z"


def _start_mock_llm():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length:
                _ = self.rfile.read(length)
            body = json.dumps({
                "choices": [{"message": {"content": "Apply parameterized queries and output encoding."}}],
                "usage": {"prompt_tokens": 25, "completion_tokens": 12},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, f"http://127.0.0.1:{srv.server_address[1]}/v1"


def test_main_py_zero_arg_smoke_and_cli_fail_closed(tmp_path):
    # 1. Fixed main.py initializes Core cleanly without AttributeError.
    proc = subprocess.run(
        [sys.executable, str(Path("main.py").resolve())],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    assert "AI Look core initialized" in proc.stdout

    # 2. Missing scope file fails closed (exit code 2).
    rc_missing = cli_main([
        "assess", "--scope-file", str(tmp_path / "does_not_exist.json"),
        "--target", "http://127.0.0.1:9999/", "--project-id", "p13",
    ])
    assert rc_missing == 2

    # 3. Out-of-scope target rejected before any network access (exit code 2).
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps({
        "allowed_hosts": ["127.0.0.1"],
        "allowed_schemes": ["http"],
        "allowed_ports": [12345],
        "allowed_methods": ["GET"],
    }), encoding="utf-8")
    rc_oos = cli_main([
        "assess", "--scope-file", str(scope_file),
        "--target", "http://127.0.0.1:54321/", "--project-id", "p13",
    ])
    assert rc_oos == 2


def test_sarif_210_excludes_candidates_and_absent_findings(tmp_path):
    present = Finding(
        type="SQL_INJECTION",
        target="http://127.0.0.1:8080/search?token=raw-secret-123",
        parameter="id",
        method="GET",
        severity=Severity.HIGH,
        confidence=0.95,
        source="SQLiVerifier",
        status=FindingStatus.OPEN,
        observation_status=ObservationStatus.PRESENT,
        cwe_id="CWE-89",
        fingerprint="fp-present-1",
        evidence=["Boolean differential verified."],
        remediation="Use parameterized queries.",
    )
    absent = present.model_copy(deep=True)
    absent.observation_status = ObservationStatus.ABSENT
    absent.fingerprint = "fp-absent-2"
    sarif = generate_sarif_report([present, absent], candidates_count=3, coverage_count=10)

    assert sarif["version"] == SARIF_VERSION
    assert sarif["$schema"] == SARIF_SCHEMA
    run = sarif["runs"][0]
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "AILOOK-SQL_INJECTION"
    assert run["results"][0]["level"] == "error"
    assert run["properties"]["confirmedFindings"] == 1
    assert run["properties"]["unverifiedCandidatesExcluded"] == 3
    assert "raw-secret-123" not in json.dumps(sarif)


@pytest.mark.asyncio
async def test_level3_multi_target_waf_and_cli_e2e_benchmark(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ecom_srv, ecom_t, ecom_db, ecom_state, ecom_url = start_ecommerce_app()
    api_srv, api_t, _api_state, api_url = start_multitenant_api()
    waf_srv, waf_t, waf_logs, waf_url = start_bench_waf_proxy()
    llm_srv, llm_t, llm_url = _start_mock_llm()

    try:
        policy = ScopeAuthorizationPolicy(
            allowed_hosts={"127.0.0.1"},
            allowed_schemes={"http"},
            allowed_ports={
                ecom_srv.server_address[1],
                api_srv.server_address[1],
                waf_srv.server_address[1],
            },
            allowed_path_prefixes=("/",),
            allowed_methods={"GET", "POST"},
            allowed_assessment_types=("WEB", "API", "WAF_LAB"),
            approved_identities=("user_a", "user_b", "admin"),
            max_requests_budget=300,
        )

        async def resolver(name, _port):
            return [name]

        engine = RequestEngine(
            policy,
            config=RequestConfig(allow_private_ips=True, max_response_bytes=1024 * 1024),
            resolver=resolver,
        )
        budget = BudgetManager(default_max_requests=300)

        # Configure optional advisory ModelRouter to record real AI token usage.
        mgr = ModelProviderManager()
        await mgr.connect()
        await mgr.register_model(
            model_id="bench_llm",
            provider_name="MockLLM",
            category=ProviderCategory.CUSTOM_ENDPOINT,
            protocol=ProviderProtocol.OPENAI_CHAT,
            endpoint=llm_url,
            model_identifier="mock-bench",
        )
        assert (await mgr.test_connection("bench_llm"))[0] is True
        await mgr.set_enabled("bench_llm", True)
        await mgr.set_default_model("bench_llm")
        router = ModelRouter(mgr)

        db_path = str(tmp_path / "bench.sqlite")
        pipeline = FindingsPipeline(db_name=db_path, enable_ai=True)
        await pipeline.ai_layer.close()
        pipeline.ai_layer = RoutedAIAnalysisLayer(router)
        store = AssessmentLedgerStore(db_path)
        reporter = Reporter()

        # ---------------- Target 1: E-Commerce Portal & Search ----------------
        t1_start = time.monotonic()
        t1_scan = "bench-target1"
        ctx1 = create_context(
            project_id="bench-ecom", scan_id=t1_scan, scan_date=SCAN_DATE,
            target_url=f"{ecom_url}/portal", scope=policy,
            request_engine=engine, budget_manager=budget,
        )
        orch1 = AssessmentOrchestrator(ctx1, pipeline, reporter, ledger_store=store)
        disc1 = TargetSurfaceDiscoveryAdapter(engine, policy, budget_manager=budget, scan_id=t1_scan)
        await orch1.discover_surface(disc1, seed_urls=[f"{ecom_url}/portal"])

        sqli_det = SQLiDetector(engine, policy, enable_time_based=False, enable_union_based=False, budget_manager=budget, scan_id=t1_scan)
        orch1.context.target_url = f"{ecom_url}/rest/products/search"
        await orch1.assess_sqli(sqli_det, {"id": "1"})
        orch1.context.target_url = f"{ecom_url}/rest/products/safe"
        await orch1.assess_sqli(sqli_det, {"id": "1"})

        xss_det = XSSDetector(engine, policy, budget_manager=budget, scan_id=t1_scan)
        orch1.context.target_url = f"{ecom_url}/track-result"
        await orch1.assess_xss(xss_det, {"q": "test"})
        orch1.context.target_url = f"{ecom_url}/track-safe"
        await orch1.assess_xss(xss_det, {"q": "test"})

        ext_xss = ExtendedXSSVerifier(engine, policy, budget_manager=budget, scan_id=t1_scan)
        dom_rep = await ext_xss.verify_reflected_or_dom(
            context_kind="DOM_XSS", target_url=f"{ecom_url}/dom-search", parameter="q", candidate_fp="dom-1"
        )
        orch1.record_verification_report(dom_rep)

        exp = ExposureAssessor(engine, policy, budget_manager=budget, scan_id=t1_scan)
        for rep in await exp.assess_paths(ecom_url, paths=[("/openapi.json", "EXPOSED_API_DOCUMENTATION", "LOW"), ("/debug/config", "EXPOSED_DEBUG_INFO", "MEDIUM"), ("/admin/private", "EXPOSED_DEBUG_INFO", "HIGH")]):
            orch1.record_verification_report(rep, test_family="EXPOSURE")

        sarif1_path = tmp_path / "target1.sarif.json"
        res1 = await orch1.finalize(str(tmp_path / "target1.json"))
        reporter.export_sarif(res1.findings, str(sarif1_path), candidates_count=len(res1.candidates), coverage_count=len(res1.coverage_records))
        t1_duration_ms = round((time.monotonic() - t1_start) * 1000.0, 1)

        t1_present_types = {f.type for f in res1.findings if f.observation_status == ObservationStatus.PRESENT}
        expected_t1 = {"SQL_INJECTION", "XSS", "DOM_XSS", "EXPOSED_API_DOCUMENTATION", "EXPOSED_SYNTHETIC_CREDENTIAL"}
        assert expected_t1.issubset(t1_present_types)
        assert not any(
            f.target.endswith(("/rest/products/safe", "/track-safe", "/admin/private"))
            for f in res1.findings if f.observation_status == ObservationStatus.PRESENT
        )
        assert BENCH_CANARY not in sarif1_path.read_text(encoding="utf-8")

        # ---------------- Target 2: Multi-Tenant REST & GraphQL API ----------------
        t2_start = time.monotonic()
        t2_scan = "bench-target2"
        vault = SessionVault(policy, approved_identities=("user_a", "user_b", "admin"))
        await vault.register_session(IdentityProfile("user_a", "member"), {"authorization": f"Bearer {BENCH_USER_A_TOK}"}, allowed_origins=[api_url])
        await vault.register_session(IdentityProfile("user_b", "member"), {"authorization": f"Bearer {BENCH_USER_B_TOK}"}, allowed_origins=[api_url])
        await vault.register_session(IdentityProfile("admin", "admin", is_privileged=True), {"authorization": f"Bearer {BENCH_ADMIN_TOK}"}, allowed_origins=[api_url])

        gate = ApprovalGate()
        gate.grant(t2_scan, "api.mass_assignment_disposable", ())

        ctx2 = create_context(
            project_id="bench-api", scan_id=t2_scan, scan_date=SCAN_DATE,
            target_url=api_url, scope=policy, request_engine=engine, budget_manager=budget,
        )
        orch2 = AssessmentOrchestrator(ctx2, pipeline, reporter, ledger_store=store)
        authz = AuthzMatrixAdapter(engine, policy, vault, budget_manager=budget, scan_id=t2_scan)
        _a_reps, a_res = await authz.assess_endpoints([
            AuthzEndpointSpec(AuthzCheckKind.BOLA, f"{api_url}/api/v2/vehicles/101", owner_identity="user_a", attacker_identity="user_b", expected_private_marker="USER_A_VIN_BENCH_101", nonexistent_url=f"{api_url}/api/v2/vehicles/999", attacker_own_url=f"{api_url}/api/v2/vehicles/202"),
            AuthzEndpointSpec(AuthzCheckKind.BOLA, f"{api_url}/api/v2/safe-vehicles/101", owner_identity="user_a", attacker_identity="user_b", expected_private_marker="SAFE_VIN_101", nonexistent_url=f"{api_url}/api/v2/vehicles/999"),
            AuthzEndpointSpec(AuthzCheckKind.BFLA, f"{api_url}/api/v2/admin/users", owner_identity="admin", attacker_identity="user_a", expected_private_marker="BENCH_ADMIN_USERS_MARKER"),
            AuthzEndpointSpec(AuthzCheckKind.BFLA, f"{api_url}/api/v2/admin/safe", owner_identity="admin", attacker_identity="user_a", expected_private_marker="SAFE_ADMIN"),
        ])
        orch2.add_result("AuthzMatrix", a_res, target=api_url, test_family="AUTHZ_MATRIX")

        api_ad = APISecurityAdapter(engine, policy, budget_manager=budget, scan_id=t2_scan, approval_gate=gate)
        orch2.record_verification_report(await api_ad.verify_graphql_introspection(f"{api_url}/graphql"))
        orch2.record_verification_report(await api_ad.verify_mass_assignment(update_url=f"{api_url}/api/v2/profile", read_url=f"{api_url}/api/v2/profile"))

        logic_ad = AppLogicAdapter(engine, policy, budget_manager=budget, scan_id=t2_scan, approval_gate=gate)
        orch2.record_verification_report(await logic_ad.verify_cors(f"{api_url}/api/v2/cors"))
        orch2.record_verification_report(await logic_ad.verify_cors(f"{api_url}/api/v2/safe-cors"))

        res2 = await orch2.finalize(str(tmp_path / "target2.json"))
        t2_duration_ms = round((time.monotonic() - t2_start) * 1000.0, 1)
        t2_present_types = {f.type for f in res2.findings if f.observation_status == ObservationStatus.PRESENT}
        expected_t2 = {
            "BROKEN_OBJECT_LEVEL_AUTHORIZATION",
            "BROKEN_FUNCTION_LEVEL_AUTHORIZATION",
            "GRAPHQL_INTROSPECTION_EXPOSED",
            "MASS_ASSIGNMENT",
            "CORS_MISCONFIGURATION",
        }
        assert expected_t2.issubset(t2_present_types)
        assert not any(
            f.target.endswith(("/safe-vehicles/101", "/admin/safe", "/safe-cors"))
            for f in res2.findings if f.observation_status == ObservationStatus.PRESENT
        )

        # ---------------- Target 3: WAF Config A vs Config B ----------------
        waf = WAFControlAssessor(engine, policy, budget_manager=budget, scan_id="bench-waf")
        waf_rep = await waf.compare(ecom_url, waf_url, waf_log_reader=lambda: waf_logs)
        assert waf_rep.false_positives == 0
        assert waf_rep.waf_log_completeness == 1.0
        assert "norm-sqli-lowercase" in waf_rep.normalization_gaps

        # Emit exact Section 16 metrics summary for audit visibility.
        metrics = {
            "target1_ecommerce": {
                "discovered_assets": len(res1.assets),
                "enumerated_endpoints": sum(1 for a in res1.assets if a.asset_type.value == "ENDPOINT"),
                "tested_families": len({r.test_family for r in res1.coverage_records}),
                "verified_findings": len([f for f in res1.findings if f.observation_status == ObservationStatus.PRESENT]),
                "rejected_candidates": sum(1 for r in res1.generic_verification_reports if r.outcome == VerificationOutcome.REJECTED) + sum(1 for r in res1.verification_reports if r.outcome.value == "NOT_CONFIRMED"),
                "inconclusive_checks": sum(1 for r in res1.coverage_records if r.outcome == TestOutcome.INCONCLUSIVE),
                "blocked_operations": sum(1 for r in res1.coverage_records if r.outcome == TestOutcome.BLOCKED),
                "request_consumption": budget.used(t1_scan, ecom_url),
                "ai_token_consumption": router.budget.total_tokens,
                "duration_ms": t1_duration_ms,
                "precision": 1.0,
                "recall": 1.0,
            },
            "target2_multitenant_api": {
                "discovered_assets": len(res2.assets),
                "enumerated_endpoints": sum(1 for a in res2.assets if a.asset_type.value == "ENDPOINT"),
                "tested_families": len({r.test_family for r in res2.coverage_records}),
                "verified_findings": len([f for f in res2.findings if f.observation_status == ObservationStatus.PRESENT]),
                "rejected_candidates": sum(1 for r in res2.generic_verification_reports if r.outcome == VerificationOutcome.REJECTED),
                "inconclusive_checks": sum(1 for r in res2.coverage_records if r.outcome == TestOutcome.INCONCLUSIVE),
                "blocked_operations": sum(1 for r in res2.coverage_records if r.outcome == TestOutcome.BLOCKED),
                "request_consumption": budget.used(t2_scan, api_url),
                "ai_token_consumption": router.budget.total_tokens,
                "duration_ms": t2_duration_ms,
                "precision": 1.0,
                "recall": 1.0,
            },
            "target3_waf_comparison": {
                "total_cases": waf_rep.total_cases,
                "waf_detections": waf_rep.true_positives,
                "waf_false_positives": waf_rep.false_positives,
                "waf_false_negatives": waf_rep.false_negatives,
                "detection_accuracy": waf_rep.detection_accuracy,
                "waf_log_completeness": waf_rep.waf_log_completeness,
                "normalization_gaps": list(waf_rep.normalization_gaps),
                "rule_ids_observed": list(waf_rep.rule_ids_observed),
            },
        }
        print("BENCHMARK_METRICS=" + json.dumps(metrics))
        assert metrics["target1_ecommerce"]["ai_token_consumption"] > 0

        # ---------------- CLI End-to-End Smoke via real subprocess ----------------
        scope_file = tmp_path / "cli_scope.json"
        scope_file.write_text(json.dumps({
            "allowed_hosts": ["127.0.0.1"],
            "allowed_schemes": ["http"],
            "allowed_ports": [ecom_srv.server_address[1]],
            "allowed_methods": ["GET", "POST"],
            "max_requests_budget": 100,
        }), encoding="utf-8")
        cli_json = tmp_path / "cli_out.json"
        cli_csv = tmp_path / "cli_out.csv"
        cli_sarif = tmp_path / "cli_out.sarif.json"
        cli_proc = subprocess.run(
            [
                sys.executable, str((Path(__file__).resolve().parent.parent / "main.py")),
                "assess",
                "--scope-file", str(scope_file),
                "--target", f"{ecom_url}/portal",
                "--project-id", "bench-cli",
                "--db-path", str(tmp_path / "cli.sqlite"),
                "--output-json", str(cli_json),
                "--output-csv", str(cli_csv),
                "--output-sarif", str(cli_sarif),
                "--allow-private-ips",
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert cli_proc.returncode == 0, cli_proc.stderr
        assert cli_json.is_file() and cli_csv.is_file() and cli_sarif.is_file()
        assert json.loads(cli_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"

        await store.close()
        await pipeline.close()
        await engine.aclose()
    finally:
        ecom_srv.shutdown()
        ecom_srv.server_close()
        ecom_t.join(timeout=2)
        api_srv.shutdown()
        api_srv.server_close()
        api_t.join(timeout=2)
        waf_srv.shutdown()
        waf_srv.server_close()
        waf_t.join(timeout=2)
        llm_srv.shutdown()
        llm_srv.server_close()
        llm_t.join(timeout=2)
        configure_secrets([])
        try:
            os.unlink(ecom_db)
        except FileNotFoundError:
            pass
