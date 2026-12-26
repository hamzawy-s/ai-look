"""Phase 20: exposure-assessor SPA-fallback false-positive regression tests.

Against the Docker lab, SPA front-ends (Juice Shop, crAPI) answer every
unknown path with the identical application shell and HTTP 200. The old
assessor confirmed exposures on status alone. These tests pin the fix:
shell bodies are REJECTED, while bodies carrying the real resource
signature (KEY=VALUE config, JSON OpenAPI, Swagger UI bundle, Prometheus
metrics, non-HTML backup) remain VERIFIED.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.exposure_assessor import ExposureAssessor
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.verification import VerificationOutcome

SPA_SHELL = (
    "<!-- shell --><!DOCTYPE html><html><head><title>SPA</title></head>"
    "<body><app-root></app-root><script src=\"main.js\"></script></body></html>"
)


def _start():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: A002
            return

        def _send(self, code, body, ctype="text/html; charset=utf-8"):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/real.env":
                return self._send(200, "EXAMPLE_KEY=example-value\nOTHER_FLAG=1\n", "text/plain")
            if path == "/api-docs":
                return self._send(200, "<html><head><title>Swagger UI</title></head><body>swagger-ui static distribution bundle</body></html>")
            if path == "/metrics":
                return self._send(200, "# HELP x_total total\n# TYPE x_total counter\nx_total 3\n", "text/plain")
            if path == "/real.bak":
                return self._send(200, b"PK\x03\x04backup-bytes", "application/octet-stream")
            if path == "/openapi.json-real":
                return self._send(200, json.dumps({"openapi": "3.0.0", "info": {"title": "Lab"}}), "application/json")
            # SPA fallback for everything else (incl. probed exposure paths).
            return self._send(200, SPA_SHELL)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture()
async def env():
    srv, t, base = _start()
    port = srv.server_address[1]
    policy = ScopeAuthorizationPolicy(
        allowed_hosts={"127.0.0.1"}, allowed_schemes={"http"}, allowed_ports={port},
        allowed_path_prefixes=("/",), allowed_methods={"GET", "POST"},
        allowed_assessment_types=("WEB", "API"), max_requests_budget=200,
    )

    async def resolver(name, _port):
        return [name]

    engine = RequestEngine(policy, config=RequestConfig(allow_private_ips=True), resolver=resolver)
    try:
        yield base, policy, engine
    finally:
        await engine.aclose()
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


@pytest.mark.asyncio
async def test_spa_shell_exposure_paths_rejected_not_verified(env):
    base, policy, engine = env
    budget = BudgetManager(default_max_requests=200)
    exp = ExposureAssessor(engine, policy, budget_manager=budget, scan_id="p20-spa")
    reports = await exp.assess_paths(base)
    by_path = {r.parameter: r for r in reports}
    # Default probe paths all fall through to the SPA shell in this fixture.
    for path in ("/openapi.json", "/swagger.json", "/.env.example", "/debug/config", "/backup/app.bak", "/.well-known/security-repo.txt"):
        assert by_path[path].outcome == VerificationOutcome.REJECTED, path
        assert "SPA" in by_path[path].reason or "signature" in by_path[path].reason
    # /metrics on this fixture serves real Prometheus text -> verified.
    assert by_path["/metrics"].outcome == VerificationOutcome.VERIFIED
    # /api-docs/swagger.json also shell here -> rejected.
    assert by_path["/api-docs/swagger.json"].outcome == VerificationOutcome.REJECTED


@pytest.mark.asyncio
async def test_real_signatures_still_verified(env):
    base, policy, engine = env
    budget = BudgetManager(default_max_requests=200)
    exp = ExposureAssessor(engine, policy, budget_manager=budget, scan_id="p20-real")
    reports = await exp.assess_paths(base, paths=[
        ("/real.env", "EXPOSED_CONFIG_FILE", "MEDIUM"),
        ("/api-docs", "EXPOSED_API_DOCUMENTATION", "LOW"),
        ("/metrics", "EXPOSED_DEBUG_INFO", "MEDIUM"),
        ("/real.bak", "EXPOSED_BACKUP_ARTIFACT", "HIGH"),
        ("/openapi.json-real", "EXPOSED_API_DOCUMENTATION", "LOW"),
        ("/.env.example", "EXPOSED_CONFIG_FILE", "MEDIUM"),
    ])
    by_path = {r.parameter: r for r in reports}
    assert by_path["/real.env"].outcome == VerificationOutcome.VERIFIED
    assert by_path["/api-docs"].outcome == VerificationOutcome.VERIFIED
    assert by_path["/metrics"].outcome == VerificationOutcome.VERIFIED
    assert by_path["/real.bak"].outcome == VerificationOutcome.VERIFIED
    assert by_path["/openapi.json-real"].outcome == VerificationOutcome.VERIFIED
    assert by_path["/.env.example"].outcome == VerificationOutcome.REJECTED
