"""Phase 11 tests: Extended Chromium XSS, API/Logic, Lab SSRF/LFI, WAF Config A vs B, Exposures."""
from __future__ import annotations

import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse
from urllib.request import urlopen

import pytest

from adapters.adapter2.api_security import APISecurityAdapter
from adapters.adapter2.app_logic import AppLogicAdapter
from adapters.adapter2.approvals import ApprovalGate
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.context import create_context
from adapters.adapter2.exposure_assessor import ExposureAssessor
from adapters.adapter2.fixture_verifiers import FixtureGatedVerifiers
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.redaction import configure_secrets
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.scope import ScopeEngine
from adapters.adapter2.verification import VerificationOutcome
from adapters.adapter2.waf_assessor import WAFControlAssessor
from adapters.adapter2.xss_contexts import ExtendedXSSVerifier
from core_engine import FindingsPipeline
from reporting.reporter import Reporter

SCAN_DATE = "2026-12-25T12:00:00Z"


def _start_phase11_app(sentinel_token: str, canary_secret: str):
    state = {
        "stored_xss_comment": "",
        "profile": {"name": "alice", "role": "member"},
        "coupon_used": False,
        "coupon_lock_disabled": True,
        "rate_hits": 0,
        "waf_logs": [],
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send(self, code: int, body: bytes | str, content_type="text/html; charset=utf-8", headers=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, code: int, payload: dict, headers=None):
            self._send(code, json.dumps(payload), "application/json", headers)

        def _read_body(self) -> str:
            length = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(length).decode("utf-8", errors="replace") if length else ""

        def do_GET(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            val = (qs.get("q") or [""])[0]

            # Extended XSS fixtures
            if parsed.path == "/xss/attr":
                return self._send(200, f'<html><body><input value="{val}"></body></html>')
            if parsed.path == "/xss/js":
                return self._send(200, f'<html><body><script>var u = "{val}";</script></body></html>')
            if parsed.path == "/xss/dom":
                return self._send(
                    200,
                    '<html><body><div id="out"></div><script>'
                    'var p = new URLSearchParams(location.search).get("q") || "";'
                    'document.getElementById("out").innerHTML = p;'
                    '</script></body></html>',
                )
            if parsed.path == "/xss/safe":
                import html
                return self._send(200, f'<html><body><input value="{html.escape(val, quote=True)}"></body></html>')
            if parsed.path == "/xss/stored":
                return self._send(200, f'<html><body><div>{state["stored_xss_comment"]}</div></body></html>')

            # API & Logic fixtures
            if parsed.path == "/api/profile":
                return self._send_json(200, state["profile"])
            if parsed.path == "/api/safe-profile":
                return self._send_json(200, {"name": "alice", "role": "member"})
            if parsed.path == "/api/leak":
                return self._send_json(200, {"user": "alice", "internal_secret": canary_secret})
            if parsed.path == "/api/clean":
                return self._send_json(200, {"user": "alice"})
            if parsed.path == "/api/unlimited":
                return self._send_json(200, {"ok": True})
            if parsed.path == "/api/limited":
                state["rate_hits"] += 1
                if state["rate_hits"] >= 3:
                    return self._send_json(429, {"error": "rate limited"}, {"Retry-After": "10"})
                return self._send_json(200, {"ok": True})
            if parsed.path == "/cors/vuln":
                origin = self.headers.get("Origin", "")
                return self._send_json(
                    200, {"ok": True},
                    {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"},
                )
            if parsed.path == "/cors/safe":
                return self._send_json(200, {"ok": True})
            if parsed.path == "/headers/weak":
                return self._send(200, "<html>ok</html>")
            if parsed.path == "/headers/strong":
                return self._send(
                    200, "<html>ok</html>",
                    headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'self'"},
                )
            if parsed.path == "/ws/vuln":
                if self.headers.get("Upgrade", "").lower() == "websocket":
                    self.send_response(101, "Switching Protocols")
                    self.send_header("Upgrade", "websocket")
                    self.send_header("Connection", "Upgrade")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                return self._send(400, "not ws")
            if parsed.path == "/ws/safe":
                return self._send(403, "origin denied")

            # Lab-only SSRF & LFI fixtures
            if parsed.path == "/lab/ssrf":
                target = (qs.get("url") or [""])[0]
                if target.startswith("http://127.0.0.1:"):
                    try:
                        with urlopen(target, timeout=2) as resp:
                            _ = resp.read(64)
                    except Exception:
                        pass
                return self._send_json(200, {"fetched": True})
            if parsed.path == "/lab/lfi":
                fname = (qs.get("file") or [""])[0]
                if fname == "sentinel_test.txt":
                    return self._send(200, f"content: {sentinel_token}", "text/plain")
                return self._send(404, "missing", "text/plain")

            # Exposure fixtures
            if parsed.path == "/openapi.json":
                return self._send_json(200, {"openapi": "3.0.0", "info": {"title": "Lab"}})
            if parsed.path == "/debug/config":
                return self._send(200, f"DEBUG_KEY={canary_secret}", "text/plain")

            # WAF Config A (no WAF) baseline endpoints
            if parsed.path in ("/app/home", "/app/search", "/internal/admin"):
                return self._send(200, f"<html>ok {parsed.path}</html>")
            return self._send(404, "not found")

        def do_POST(self):
            parsed = urlparse(self.path)
            raw = self._read_body()
            if parsed.path == "/xss/stored":
                form = parse_qs(raw)
                state["stored_xss_comment"] = (form.get("comment") or [""])[0]
                return self._send(200, "stored")
            if parsed.path == "/graphql/vuln":
                body = json.loads(raw or "{}")
                if "__schema" in body.get("query", ""):
                    return self._send_json(200, {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}})
                return self._send_json(200, {"errors": [{"message": "unknown field"}]})
            if parsed.path == "/graphql/safe":
                return self._send_json(200, {"errors": [{"message": "introspection disabled"}]})
            if parsed.path == "/api/profile":
                data = json.loads(raw or "{}")
                if "role" in data:
                    state["profile"]["role"] = data["role"]
                return self._send_json(200, state["profile"])
            if parsed.path == "/api/safe-profile":
                return self._send_json(200, {"name": "alice", "role": "member"})
            if parsed.path == "/csrf/vuln":
                return self._send_json(200, {"updated": True})
            if parsed.path == "/csrf/safe":
                if not self.headers.get("X-CSRF-Token"):
                    return self._send_json(403, {"error": "csrf missing"})
                return self._send_json(200, {"updated": True})
            if parsed.path == "/upload/vuln":
                form = parse_qs(raw)
                content = (form.get("content") or [""])[0]
                return self._send(200, content, "text/html")
            if parsed.path == "/upload/safe":
                return self._send(200, "saved", "application/octet-stream", {"X-Content-Type-Options": "nosniff", "Content-Disposition": "attachment"})
            if parsed.path == "/race/vuln":
                # Deliberate tiny sleep to let concurrent requests pass before flag flip.
                if not state["coupon_used"]:
                    time.sleep(0.05)
                    state["coupon_used"] = True
                    return self._send_json(200, {"redeemed": True})
                return self._send_json(409, {"error": "already used"})
            if parsed.path == "/api/echo":
                return self._send_json(200, {"echo": True})
            return self._send(404, "not found")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, state, f"http://127.0.0.1:{server.server_address[1]}"


def _start_waf_proxy(waf_logs: list):
    """Simulated ModSecurity/CRS reverse proxy (Config B) with intentional norm gap."""
    rate_count = {"hits": 0}

    class WAFHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _block(self, code: int, rule_id: str, path: str):
            waf_logs.append(f"BLOCK rule={rule_id} path={path}")
            body = json.dumps({"blocked": True, "rule_id": rule_id}).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-WAF-Rule-Id", rule_id)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _allow(self, code: int = 200):
            body = b"<html>waf-allowed</html>"
            self.send_response(code)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path.startswith("/internal/"):
                return self._block(403, "PROXY-900001", parsed.path)
            if parsed.path == "/api/limited":
                rate_count["hits"] += 1
                if rate_count["hits"] >= 3:
                    return self._block(429, "RATE-900010", parsed.path)
                return self._allow()
            # Intentionally checks raw query (NOT url-decoded) so norm-sqli-urlencoded is detected as a gap!
            raw_q = parsed.query
            if "AILOOK_CRS_SQL_CANARY_942100" in raw_q:
                return self._block(403, "942100", parsed.path)
            if "AILOOK_CRS_XSS_CANARY_941100" in raw_q.upper():
                return self._block(403, "941100", parsed.path)
            if "AILOOK_CRS_PATH_CANARY_930110" in raw_q:
                return self._block(403, "930110", parsed.path)
            return self._allow()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            if "AILOOK_CRS_XSS_CANARY_941100" in raw.upper():
                return self._block(403, "941100", self.path)
            return self._allow()

    server = ThreadingHTTPServer(("127.0.0.1", 0), WAFHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture
async def p11_env():
    sentinel_token = f"AILOOK_LFI_SENTINEL_{secrets.token_hex(6)}"
    canary_secret = f"AILOOK_CANARY_{secrets.token_hex(6)}"
    app_srv, app_t, state, app_url = _start_phase11_app(sentinel_token, canary_secret)
    waf_srv, waf_t, waf_url = _start_waf_proxy(state["waf_logs"])
    app_port = app_srv.server_address[1]
    waf_port = waf_srv.server_address[1]
    policy = ScopeAuthorizationPolicy(
        allowed_hosts={"127.0.0.1"},
        allowed_schemes={"http"},
        allowed_ports={app_port, waf_port},
        allowed_path_prefixes=("/",),
        allowed_methods={"GET", "POST"},
        allowed_assessment_types=("WAF_LAB", "WEB", "API"),
        max_requests_budget=200,
    )

    async def resolver(name, _port):
        return [name]

    engine = RequestEngine(
        policy,
        config=RequestConfig(allow_private_ips=True, max_response_bytes=512 * 1024),
        resolver=resolver,
    )
    try:
        yield app_url, waf_url, policy, engine, state, sentinel_token, canary_secret
    finally:
        await engine.aclose()
        app_srv.shutdown()
        app_srv.server_close()
        app_t.join(timeout=2)
        waf_srv.shutdown()
        waf_srv.server_close()
        waf_t.join(timeout=2)
        configure_secrets([])


@pytest.mark.asyncio
async def test_extended_chromium_xss_contexts(p11_env):
    app_url, _waf_url, policy, engine, _state, _sentinel, _canary = p11_env
    budget = BudgetManager(default_max_requests=100)
    gate = ApprovalGate()
    xss = ExtendedXSSVerifier(engine, policy, budget_manager=budget, scan_id="p11-xss", approval_gate=gate)

    r_attr = await xss.verify_reflected_or_dom(
        context_kind="XSS_REFLECTED_ATTRIBUTE", target_url=f"{app_url}/xss/attr", parameter="q", candidate_fp="c1"
    )
    assert r_attr.outcome == VerificationOutcome.VERIFIED and r_attr.is_deterministic_proof

    r_js = await xss.verify_reflected_or_dom(
        context_kind="XSS_REFLECTED_JS_STRING", target_url=f"{app_url}/xss/js", parameter="q", candidate_fp="c2"
    )
    assert r_js.outcome == VerificationOutcome.VERIFIED

    r_dom = await xss.verify_reflected_or_dom(
        context_kind="DOM_XSS", target_url=f"{app_url}/xss/dom", parameter="q", candidate_fp="c3"
    )
    assert r_dom.outcome == VerificationOutcome.VERIFIED

    r_safe = await xss.verify_reflected_or_dom(
        context_kind="XSS_REFLECTED_ATTRIBUTE", target_url=f"{app_url}/xss/safe", parameter="q", candidate_fp="c4"
    )
    assert r_safe.outcome == VerificationOutcome.INCONCLUSIVE

    # Stored XSS blocked until operator approval grant.
    r_stored_blk = await xss.verify_stored(
        write_url=f"{app_url}/xss/stored", read_url=f"{app_url}/xss/stored", parameter="comment", candidate_fp="c5"
    )
    assert r_stored_blk.outcome == VerificationOutcome.BLOCKED
    gate.grant("p11-xss", "xss.stored_disposable", ())
    r_stored_ok = await xss.verify_stored(
        write_url=f"{app_url}/xss/stored", read_url=f"{app_url}/xss/stored", parameter="comment", candidate_fp="c5"
    )
    assert r_stored_ok.outcome == VerificationOutcome.VERIFIED


@pytest.mark.asyncio
async def test_api_logic_fixture_waf_and_exposure_verifiers(p11_env, tmp_path, monkeypatch):
    app_url, waf_url, policy, engine, state, sentinel_token, canary_secret = p11_env
    monkeypatch.chdir(tmp_path)
    scan_id = "p11-all"
    budget = BudgetManager(default_max_requests=200)
    gate = ApprovalGate()
    gate.grant(scan_id, "api.mass_assignment_disposable", ())
    gate.grant(scan_id, "upload.disposable_canary", ())
    gate.grant(scan_id, "logic.race_disposable", ())

    api = APISecurityAdapter(engine, policy, budget_manager=budget, scan_id=scan_id, approval_gate=gate)
    assert (await api.verify_graphql_introspection(f"{app_url}/graphql/vuln")).outcome == VerificationOutcome.VERIFIED
    assert (await api.verify_graphql_introspection(f"{app_url}/graphql/safe")).outcome == VerificationOutcome.REJECTED
    assert (await api.verify_mass_assignment(update_url=f"{app_url}/api/profile", read_url=f"{app_url}/api/profile")).outcome == VerificationOutcome.VERIFIED
    assert (await api.verify_mass_assignment(update_url=f"{app_url}/api/safe-profile", read_url=f"{app_url}/api/safe-profile")).outcome == VerificationOutcome.REJECTED
    leak_rep = await api.verify_excessive_data_exposure(f"{app_url}/api/leak")
    assert leak_rep.outcome == VerificationOutcome.VERIFIED and canary_secret not in leak_rep.reason
    assert (await api.verify_excessive_data_exposure(f"{app_url}/api/clean")).outcome == VerificationOutcome.REJECTED
    assert (await api.verify_missing_rate_limit(f"{app_url}/api/unlimited", burst_count=3)).outcome == VerificationOutcome.VERIFIED
    assert (await api.verify_missing_rate_limit(f"{app_url}/api/limited", burst_count=4)).outcome == VerificationOutcome.REJECTED

    logic = AppLogicAdapter(engine, policy, budget_manager=budget, scan_id=scan_id, approval_gate=gate)
    cors_rep = await logic.verify_cors(f"{app_url}/cors/vuln")
    assert cors_rep.outcome == VerificationOutcome.VERIFIED
    assert (await logic.verify_cors(f"{app_url}/cors/safe")).outcome == VerificationOutcome.REJECTED
    assert (await logic.verify_csrf(f"{app_url}/csrf/vuln")).outcome == VerificationOutcome.VERIFIED
    assert (await logic.verify_csrf(f"{app_url}/csrf/safe")).outcome == VerificationOutcome.REJECTED
    assert (await logic.verify_security_misconfiguration(f"{app_url}/headers/weak")).outcome == VerificationOutcome.VERIFIED
    assert (await logic.verify_security_misconfiguration(f"{app_url}/headers/strong")).outcome == VerificationOutcome.REJECTED
    assert (await logic.verify_file_upload_disposable(upload_url=f"{app_url}/upload/vuln")).outcome == VerificationOutcome.VERIFIED
    assert (await logic.verify_file_upload_disposable(upload_url=f"{app_url}/upload/safe")).outcome == VerificationOutcome.REJECTED
    assert (await logic.verify_websocket_origin(f"{app_url}/ws/vuln")).outcome == VerificationOutcome.VERIFIED
    assert (await logic.verify_websocket_origin(f"{app_url}/ws/safe")).outcome == VerificationOutcome.REJECTED
    assert (await logic.verify_race_condition_disposable(url=f"{app_url}/race/vuln")).outcome == VerificationOutcome.VERIFIED

    # Lab-only SSRF/LFI gated fail-closed when allow_lab_fixtures=False.
    fix_off = FixtureGatedVerifiers(engine, policy, budget_manager=budget, scan_id=scan_id, allow_lab_fixtures=False)
    assert (await fix_off.verify_ssrf_lab_fixture(f"{app_url}/lab/ssrf", "url")).outcome == VerificationOutcome.BLOCKED
    fix_on = FixtureGatedVerifiers(engine, policy, budget_manager=budget, scan_id=scan_id, allow_lab_fixtures=True)
    assert (await fix_on.verify_ssrf_lab_fixture(f"{app_url}/lab/ssrf", "url")).outcome == VerificationOutcome.VERIFIED
    assert (await fix_on.verify_lfi_lab_fixture(f"{app_url}/lab/lfi", "file", sentinel_filename="sentinel_test.txt", sentinel_token=sentinel_token)).outcome == VerificationOutcome.VERIFIED
    assert (await fix_on.verify_lfi_lab_fixture(f"{app_url}/lab/lfi", "file", sentinel_filename="/etc/passwd", sentinel_token="root")).outcome == VerificationOutcome.BLOCKED
    assert (await fix_on.verify_command_injection_deferred(f"{app_url}/lab/cmd", "cmd")).outcome == VerificationOutcome.INCONCLUSIVE

    # WAF Config A vs Config B comparative suite.
    waf = WAFControlAssessor(engine, policy, budget_manager=budget, scan_id=scan_id)
    waf_report = await waf.compare(app_url, waf_url, waf_log_reader=lambda: state["waf_logs"])
    assert waf_report.false_positives == 0
    assert waf_report.true_positives >= 6
    assert "norm-sqli-lowercase" in waf_report.normalization_gaps
    assert waf_report.waf_log_completeness == 1.0
    assert "942100" in waf_report.rule_ids_observed

    # Synthetic canary exposure assessment + zero leakage through orchestrator/report.
    exp = ExposureAssessor(engine, policy, budget_manager=budget, scan_id=scan_id)
    exp_reports = await exp.assess_paths(app_url)
    by_path = {r.parameter: r for r in exp_reports}
    assert by_path["/openapi.json"].outcome == VerificationOutcome.VERIFIED
    assert by_path["/debug/config"].outcome == VerificationOutcome.VERIFIED
    assert by_path["/debug/config"].finding_type == "EXPOSED_SYNTHETIC_CREDENTIAL"
    assert canary_secret not in by_path["/debug/config"].reason

    # Promote via AssessmentOrchestrator.record_verification_report()
    pipeline = FindingsPipeline(db_name=str(tmp_path / "p11.sqlite"), enable_ai=False)
    ctx = create_context(
        project_id="p11-proj", scan_id=scan_id, scan_date=SCAN_DATE,
        target_url=app_url, scope=policy, request_engine=engine, budget_manager=budget,
    )
    orch = AssessmentOrchestrator(ctx, pipeline, Reporter())
    orch.record_verification_report(cors_rep)
    orch.record_verification_report(by_path["/debug/config"])
    rep_path = tmp_path / "p11_report.json"
    assessment = await orch.finalize(str(rep_path))
    await pipeline.close()

    assert {f.type for f in assessment.findings} == {"CORS_MISCONFIGURATION", "EXPOSED_SYNTHETIC_CREDENTIAL"}
    assert canary_secret not in rep_path.read_text(encoding="utf-8")
