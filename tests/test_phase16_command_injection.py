"""Phase 16 tests: First-class safe Command Injection chain (13 required cases).

Uses a pure-Python loopback HTTP fixture that simulates command execution by
regex-parsing ``printf "%s%s" "<A>" "<B>"`` ONLY — zero ``subprocess`` or host
shell execution ever occurs!
"""
from __future__ import annotations

import html
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlparse

import pytest

from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.cmd import CommandInjectionDetector
from adapters.adapter2.cmd_verification import CommandInjectionVerificationOutcome
from adapters.adapter2.context import create_context
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.retest import RetestDisposition, RetestEngine
from adapters.adapter2.scope import ScopeEngine
from core_engine import Finding, FindingStatus, FindingsPipeline, ObservationStatus, Severity
from reporting.reporter import Reporter

_PRINTF_RE = re.compile(r'printf\s+"%s%s"\s+"([A-Z0-9]+)"\s+"([A-Z0-9]+)"')


def _sim_printf(value: str, *, require_quote: bool = False) -> str | None:
    if require_quote and "';" not in value:
        return None
    if not require_quote and not any(d in value for d in (";", "|")):
        return None
    m = _PRINTF_RE.search(value)
    if not m:
        return None
    return f"{m.group(1)}{m.group(2)}"


@pytest.fixture
async def cmdi_app():
    state = {"mode": "vulnerable"}  # vulnerable | fixed | waf

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send(self, code: int, body: str, content_type="text/html; charset=utf-8", headers=None):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _read_param(self, path: str, query: str) -> str:
            qs = parse_qs(query, keep_blank_values=True)
            return (qs.get("host") or [""])[0]

        def do_GET(self):
            parsed = urlparse(self.path)
            val = self._read_param(parsed.path, parsed.query)
            if parsed.path == "/cmd/vuln":
                if state["mode"] == "waf":
                    return self._send(403, "ModSecurity blocked", headers={"Server": "ModSecurity"})
                if state["mode"] == "vulnerable":
                    out = _sim_printf(val)
                    if out:
                        return self._send(200, f"<html><body>ok {out}</body></html>")
                return self._send(200, "<html><body>ok</body></html>")
            if parsed.path == "/cmd/quote":
                out = _sim_printf(val, require_quote=True)
                if out:
                    return self._send(200, f"<html><body>{out}</body></html>")
                return self._send(200, "<html><body>quoted-safe</body></html>")
            if parsed.path == "/cmd/reflect":
                return self._send(200, f"<html><body>echo: {val}</body></html>")
            if parsed.path == "/cmd/escaped":
                return self._send(200, f"<html><body>{html.escape(val, quote=True)}</body></html>")
            if parsed.path == "/cmd/invalid":
                if any(ch in val for ch in (";", "|", "'")):
                    return self._send(400, "invalid characters")
                return self._send(200, "ok")
            if parsed.path == "/cmd/waf":
                return self._send(403, "ModSecurity blocked", headers={"Server": "ModSecurity"})
            if parsed.path == "/cmd/redirect":
                return self._send(302, "redirecting", headers={"Location": "http://127.0.0.1/other"})
            if parsed.path == "/cmd/slow":
                time.sleep(0.4)
                return self._send(200, "slow")
            return self._send(404, "not found")

        def do_POST(self):
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            ct = (self.headers.get("Content-Type") or "").lower()
            val = ""
            if "application/json" in ct:
                val = str(json.loads(raw or "{}").get("host", ""))
            else:
                val = (parse_qs(raw).get("host") or [""])[0]
            if parsed.path in ("/cmd/form", "/cmd/json"):
                out = _sim_printf(val)
                if out:
                    return self._send(200, f"result={out}", "text/plain")
                return self._send(200, "ok", "text/plain")
            return self._send(404, "not found")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    policy = ScopeAuthorizationPolicy(
        allowed_hosts={host}, allowed_schemes={"http"}, allowed_ports={port},
        allowed_path_prefixes=("/",), allowed_methods={"GET", "POST"},
        allowed_assessment_types=("WEB", "LAB_FIXTURE"),
        max_requests_budget=200,
    )

    async def resolver(name, _p):
        return [name]

    engine = RequestEngine(
        policy,
        config=RequestConfig(allow_private_ips=True, read_timeout=0.25),
        resolver=resolver,
    )
    try:
        yield f"http://{host}:{port}", policy, engine, state
    finally:
        await engine.aclose()
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


@pytest.mark.asyncio
async def test_cmdi_full_matrix_positive_negative_and_boundaries(cmdi_app, tmp_path, monkeypatch):
    base, policy, engine, state = cmdi_app
    monkeypatch.chdir(tmp_path)
    scan_id = "p16-cmdi"
    budget = BudgetManager(default_max_requests=200)
    pipeline = FindingsPipeline(db_name=str(tmp_path / "p16.sqlite"), enable_ai=False)
    reporter = Reporter()

    ctx = create_context(
        project_id="p16-proj", scan_id=scan_id, scan_date="2026-12-26T00:00:00Z",
        target_url=f"{base}/cmd/vuln", scope=policy, request_engine=engine, budget_manager=budget,
    )
    orch = AssessmentOrchestrator(ctx, pipeline, reporter)

    # 1. Missing allow_lab_cmdi returns SKIPPED with zero requests.
    det_off = CommandInjectionDetector(engine, policy, budget_manager=budget, scan_id=scan_id, allow_lab_cmdi=False)
    res_off, _ = await det_off.scan_parameter_safe(f"{base}/cmd/vuln", "host", "localhost")
    assert res_off.coverage_outcome.value == "SKIPPED"
    assert budget.used(scan_id, base) == 0

    # 2. Non-loopback target blocked with zero requests.
    det = CommandInjectionDetector(engine, policy, budget_manager=budget, scan_id=scan_id, allow_lab_cmdi=True)
    res_ext, _ = await det.scan_parameter_safe("https://example.invalid/cmd", "host", "localhost")
    assert res_ext.coverage_outcome.value == "BLOCKED"
    assert budget.used(scan_id, base) == 0

    # 3. Unverified CMDi Finding forbidden in add_result().
    fake = Finding(
        type="CMDi", target=f"{base}/cmd/vuln", parameter="host", method="GET",
        severity=Severity.CRITICAL, confidence=0.9, source="Fake",
        status=FindingStatus.OPEN, observation_status=ObservationStatus.PRESENT,
    )
    from adapters.adapter2.framework import AdapterScanResult
    from adapters.adapter2.models import TestOutcome
    with pytest.raises(ValueError, match="assess_cmdi"):
        orch.add_result("Fake", AdapterScanResult([fake], [], TestOutcome.PRESENT, "bad"))

    # 4. Positive QUERY, quote-context, FORM, and JSON execution.
    r_vuln = await orch.assess_cmdi(det, {"host": "127.0.0.1"}, target_url=f"{base}/cmd/vuln")
    assert r_vuln[0].outcome == CommandInjectionVerificationOutcome.CONFIRMED
    r_quote = await orch.assess_cmdi(det, {"host": "abc"}, target_url=f"{base}/cmd/quote")
    assert r_quote[0].outcome == CommandInjectionVerificationOutcome.CONFIRMED
    r_form = await orch.assess_cmdi(det, {"host": "abc"}, target_url=f"{base}/cmd/form", parameter_location="FORM", method="POST")
    assert r_form[0].outcome == CommandInjectionVerificationOutcome.CONFIRMED
    r_json = await orch.assess_cmdi(det, {"host": "abc"}, target_url=f"{base}/cmd/json", parameter_location="JSON", method="POST")
    assert r_json[0].outcome == CommandInjectionVerificationOutcome.CONFIRMED

    # 5. Negative controls: reflected, escaped, HTTP 400 invalid input, WAF 403, redirect 302, timeout.
    for path in ("/cmd/reflect", "/cmd/escaped", "/cmd/invalid"):
        r_neg = await orch.assess_cmdi(det, {"host": "abc"}, target_url=f"{base}{path}")
        assert r_neg == []
    r_waf = await orch.assess_cmdi(det, {"host": "abc"}, target_url=f"{base}/cmd/waf")
    assert r_waf == []
    r_redir = await orch.assess_cmdi(det, {"host": "abc"}, target_url=f"{base}/cmd/redirect")
    assert r_redir == []
    r_slow = await orch.assess_cmdi(det, {"host": "abc"}, target_url=f"{base}/cmd/slow")
    assert r_slow == []

    # 6. Budget exhaustion fails safe.
    tight = BudgetManager(default_max_requests=1)
    det_tight = CommandInjectionDetector(engine, policy, budget_manager=tight, scan_id="tight-cmdi", allow_lab_cmdi=True)
    res_b1, _ = await det_tight.scan_parameter_safe(f"{base}/cmd/escaped", "host", "abc")
    assert res_b1.coverage_outcome.value == "SKIPPED"

    # 7. Finalize & export JSON, CSV, SARIF 2.1.0.
    sarif_path = tmp_path / "cmdi.sarif.json"
    assessment = await orch.finalize(str(tmp_path / "cmdi.json"))
    reporter.export_csv(assessment.findings, str(tmp_path / "cmdi.csv"))
    reporter.export_sarif(assessment.findings, str(sarif_path))
    cmdi_findings = [f for f in assessment.findings if f.type == "COMMAND_INJECTION" and f.observation_status == ObservationStatus.PRESENT]
    assert len(cmdi_findings) == 4
    assert all(f.cwe_id == "CWE-78" for f in cmdi_findings)
    sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert any(r["ruleId"] == "AILOOK-COMMAND_INJECTION" for r in sarif_data["runs"][0]["results"])

    # 8. RetestEngine lifecycle: OPEN -> FIXED -> REOPENED -> WAF NOT_TESTED.
    retest = RetestEngine(pipeline)
    from adapters.adapter2.cmd_verification import CommandInjectionVerifier
    from adapters.adapter2.framework import DetectionCandidate, Evidence, TestRequest, TestResponse
    verifier = CommandInjectionVerifier(engine, policy, budget_manager=budget, scan_id=scan_id, allow_lab_cmdi=True)

    async def _retest_runner(finding):
        if not finding.target.endswith("/cmd/vuln"):
            return (await verifier.verify(
                DetectionCandidate("COMMAND_INJECTION", finding.target, finding.parameter, finding.method, "split-nonce-printf-semicolon-v1", 0.85, (), "retest", "2-round"),
                "abc", parameter_location="FORM" if finding.target.endswith("/cmd/form") else ("JSON" if finding.target.endswith("/cmd/json") else "QUERY"),
            )).to_verification_report()
        rep = await verifier.verify(
            DetectionCandidate("COMMAND_INJECTION", finding.target, finding.parameter, "GET", "split-nonce-printf-semicolon-v1", 0.85, (), "retest", "2-round"),
            "127.0.0.1",
        )
        return rep.to_verification_report()

    state["mode"] = "fixed"
    rt1 = await retest.retest_project(project_id="p16-proj", scan_id="p16-rt1", scan_date="2026-12-27T00:00:00Z", runners={"COMMAND_INJECTION": _retest_runner})
    vuln_rec1 = next(r for r in rt1.records if r.new_status == FindingStatus.FIXED)
    assert vuln_rec1.disposition == RetestDisposition.FIXED_VERIFIED

    state["mode"] = "vulnerable"
    rt2 = await retest.retest_project(project_id="p16-proj", scan_id="p16-rt2", scan_date="2026-12-28T00:00:00Z", runners={"COMMAND_INJECTION": _retest_runner})
    assert rt2.reopened_count == 1

    state["mode"] = "waf"
    rt3 = await retest.retest_project(project_id="p16-proj", scan_id="p16-rt3", scan_date="2026-12-29T00:00:00Z", runners={"COMMAND_INJECTION": _retest_runner})
    assert any(r.disposition == RetestDisposition.NOT_TESTED_UNCERTAIN and r.new_status == FindingStatus.REOPENED for r in rt3.records)
    await pipeline.close()
