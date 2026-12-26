"""Phase 15 tests: Taxonomy normalization, OPEN_REDIRECT, GraphQL authz, PATH_TRAVERSAL."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from adapters.adapter2.api_security import APISecurityAdapter
from adapters.adapter2.app_logic import AppLogicAdapter
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.fixture_verifiers import FixtureGatedVerifiers
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.scope import ScopeEngine
from adapters.adapter2.taxonomy import (
    get_vulnerability_spec,
    is_cmdi_finding_type,
    normalize_vulnerability_type,
)
from adapters.adapter2.verification import VerificationOutcome


def test_taxonomy_normalizes_aliases():
    assert normalize_vulnerability_type("sqli") == "SQL_INJECTION"
    assert normalize_vulnerability_type("cmdi") == "COMMAND_INJECTION"
    assert normalize_vulnerability_type("OS Command Injection") == "COMMAND_INJECTION"
    assert is_cmdi_finding_type("os_command_injection") is True
    assert normalize_vulnerability_type("idor") == "BROKEN_OBJECT_LEVEL_AUTHORIZATION"
    assert normalize_vulnerability_type("bola") == "BROKEN_OBJECT_LEVEL_AUTHORIZATION"
    assert normalize_vulnerability_type("bfla") == "BROKEN_FUNCTION_LEVEL_AUTHORIZATION"
    assert normalize_vulnerability_type("lfi") == "LOCAL_FILE_INCLUSION"
    assert normalize_vulnerability_type("open-redirect") == "OPEN_REDIRECT"
    assert get_vulnerability_spec("cmdi").cwe_id == "CWE-78"


@pytest.fixture
async def p15_app():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            if parsed.path == "/redirect/vuln":
                dest = (qs.get("next") or ["/"])[0]
                self.send_response(302)
                self.send_header("Location", dest)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if parsed.path == "/redirect/safe":
                dest = (qs.get("next") or ["/"])[0]
                if not dest.startswith("/") or dest.startswith("//"):
                    dest = "/home"
                self.send_response(302)
                self.send_header("Location", dest)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if parsed.path == "/files/vuln":
                f = (qs.get("path") or [""])[0]
                if f == "../ailook_disposable_sentinel.txt":
                    body = b"AILOOK_TRAV_SENTINEL_77"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            _ = self.rfile.read(length) if length else b""
            auth = self.headers.get("Authorization", "")
            if self.path == "/graphql/vuln":
                body = json.dumps({"data": {"secretNote": "GQL_PRIVATE_MARKER_42"}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/graphql/safe":
                if auth != "Bearer priv-tok":
                    body = json.dumps({"errors": [{"message": "forbidden"}]}).encode("utf-8")
                    self.send_response(403)
                else:
                    body = json.dumps({"data": {"secretNote": "GQL_PRIVATE_MARKER_42"}}).encode("utf-8")
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    scope = ScopeEngine(
        allowed_hosts={host}, allowed_schemes={"http"}, allowed_ports={port},
        allowed_path_prefixes=("/",), allowed_methods={"GET", "POST"},
    )

    async def resolver(name, _p):
        return [name]

    engine = RequestEngine(scope, config=RequestConfig(allow_private_ips=True), resolver=resolver)
    try:
        yield f"http://{host}:{port}", scope, engine
    finally:
        await engine.aclose()
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


@pytest.mark.asyncio
async def test_open_redirect_graphql_authz_and_path_traversal(p15_app):
    base, scope, engine = p15_app
    budget = BudgetManager(default_max_requests=100)
    logic = AppLogicAdapter(engine, scope, budget_manager=budget, scan_id="p15-test")
    cand = await logic.screen_open_redirect(f"{base}/redirect/vuln", "next")
    assert cand is not None and cand.finding_type == "OPEN_REDIRECT"
    assert (await logic.verify_open_redirect(f"{base}/redirect/vuln", "next")).outcome == VerificationOutcome.VERIFIED
    assert (await logic.verify_open_redirect(f"{base}/redirect/safe", "next")).outcome == VerificationOutcome.REJECTED
    assert (await logic.screen_open_redirect(f"{base}/redirect/safe", "next")) is None

    api = APISecurityAdapter(engine, scope, budget_manager=budget, scan_id="p15-test")
    gql_v = await api.verify_graphql_authorization(
        f"{base}/graphql/vuln",
        query="{ secretNote }",
        expected_private_marker="GQL_PRIVATE_MARKER_42",
        privileged_headers={"Authorization": "Bearer priv-tok"},
        low_priv_headers={"Authorization": "Bearer low-tok"},
    )
    assert gql_v.outcome == VerificationOutcome.VERIFIED
    gql_s = await api.verify_graphql_authorization(
        f"{base}/graphql/safe",
        query="{ secretNote }",
        expected_private_marker="GQL_PRIVATE_MARKER_42",
        privileged_headers={"Authorization": "Bearer priv-tok"},
        low_priv_headers={"Authorization": "Bearer low-tok"},
    )
    assert gql_s.outcome == VerificationOutcome.REJECTED

    fix_off = FixtureGatedVerifiers(engine, scope, budget_manager=budget, scan_id="p15-test", allow_lab_fixtures=False)
    assert (await fix_off.verify_path_traversal_lab_fixture(f"{base}/files/vuln", "path", sentinel_token="AILOOK_TRAV_SENTINEL_77")).outcome == VerificationOutcome.BLOCKED
    fix_on = FixtureGatedVerifiers(engine, scope, budget_manager=budget, scan_id="p15-test", allow_lab_fixtures=True)
    assert (await fix_on.verify_path_traversal_lab_fixture(f"{base}/files/vuln", "path", sentinel_token="AILOOK_TRAV_SENTINEL_77")).outcome == VerificationOutcome.VERIFIED
    assert (await fix_on.verify_path_traversal_lab_fixture(f"{base}/files/vuln", "path", relative_sentinel_path="/etc/passwd", sentinel_token="root")).outcome == VerificationOutcome.BLOCKED
