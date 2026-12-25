"""Phase 10 tests: ScopeAuthorizationPolicy, Encrypted SessionVault & AuthzMatrix."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from adapters.adapter2.auth_session import IdentityProfile, SessionLifecycleState, SessionVault
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.authz_matrix import (
    AuthzCheckKind,
    AuthzEndpointSpec,
    AuthzMatrixAdapter,
)
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.context import create_context
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.redaction import configure_secrets
from adapters.adapter2.request import RequestConfig, RequestEngine
from core_engine import FindingsPipeline
from reporting.reporter import Reporter

SCAN_DATE = "2026-12-25T12:00:00Z"

USER_A_TOK = "tok-user-a-private-11111"
USER_B_TOK = "tok-user-b-private-22222"
ADMIN_TOK = "tok-admin-private-33333"


def _start_multi_user_app():
    """Loopback multi-tenant fixture with BOLA, safe control, BFLA & cross-origin redirect."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _auth_role(self):
            auth = self.headers.get("Authorization", "")
            if auth == f"Bearer {USER_A_TOK}":
                return "user_a"
            if auth == f"Bearer {USER_B_TOK}":
                return "user_b"
            if auth == f"Bearer {ADMIN_TOK}":
                return "admin"
            cookie = self.headers.get("Cookie", "")
            if "sid=user_a_cookie" in cookie:
                return "user_a"
            return None

        def _send_json(self, code: int, payload: dict, extra_headers=None):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            role = self._auth_role()
            # Vulnerable horizontal BOLA: any authenticated user can read order 101.
            if self.path == "/api/orders/101":
                if not role:
                    return self._send_json(401, {"error": "unauthenticated"})
                return self._send_json(200, {"id": 101, "owner": "user_a", "note": "ORDER_101_USER_A_SECRET"})
            if self.path == "/api/orders/202":
                if not role:
                    return self._send_json(401, {"error": "unauthenticated"})
                return self._send_json(200, {"id": 202, "owner": "user_b", "note": "ORDER_202_USER_B_SECRET"})
            if self.path == "/api/orders/999":
                return self._send_json(404, {"error": "not found"})

            # Safe horizontal control: enforces ownership strictly.
            if self.path == "/api/safe-orders/101":
                if role != "user_a":
                    return self._send_json(403, {"error": "forbidden"})
                return self._send_json(200, {"id": 101, "owner": "user_a", "note": "SAFE_101_USER_A"})

            # Vulnerable vertical BFLA: blocks anonymous (401) but allows user_a (200).
            if self.path == "/api/admin/audit":
                if not role:
                    return self._send_json(401, {"error": "auth required"})
                return self._send_json(200, {"audit": "ADMIN_AUDIT_TRAIL_MARKER"})

            # Safe admin control: blocks both anonymous and non-admin.
            if self.path == "/api/admin/safe-config":
                if not role:
                    return self._send_json(401, {"error": "auth required"})
                if role != "admin":
                    return self._send_json(403, {"error": "admin required"})
                return self._send_json(200, {"config": "SAFE_ADMIN_MARKER"})

            # Cross-origin redirect trap (must never leak credentials).
            if self.path == "/redirect-out":
                return self._send_json(302, {"redirect": True}, {"Location": "https://outside.invalid/steal"})

            if self.path == "/logout":
                return self._send_json(200, {"logged_out": True})

            return self._send_json(404, {"error": "unknown"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, server.server_address[0], server.server_address[1]


@pytest.fixture
async def multi_user_app():
    server, thread, host, port = _start_multi_user_app()
    policy = ScopeAuthorizationPolicy(
        allowed_hosts={host},
        allowed_schemes={"http"},
        allowed_ports={port},
        allowed_path_prefixes=("/",),
        excluded_path_prefixes=("/logout",),
        allowed_methods={"GET", "POST"},
        approved_identities=("user_a", "user_b", "admin"),
        expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        max_requests_budget=100,
    )
    resolver_calls = []

    async def resolver(name, req_port):
        resolver_calls.append((name, req_port))
        return [host]

    engine = RequestEngine(
        policy,
        config=RequestConfig(allow_private_ips=True, max_response_bytes=512 * 1024),
        resolver=resolver,
    )
    try:
        yield f"http://{host}:{port}", host, port, policy, engine, resolver_calls
    finally:
        await engine.aclose()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        configure_secrets([])


def test_scope_authorization_policy_guards():
    # External non-loopback host requires authorization_reference.
    with pytest.raises(ValueError):
        ScopeAuthorizationPolicy(allowed_hosts={"corp.example"}, allowed_schemes={"https"})

    pol = ScopeAuthorizationPolicy(
        allowed_hosts={"api.corp.example"},
        wildcard_subdomains=("*.stage.corp.example",),
        allowed_schemes={"https"},
        excluded_path_prefixes=("/logout", "/admin/reset"),
        authorization_reference="TICKET-AUTHZ-2026-01",
    )
    assert pol.is_authorized("https://api.corp.example/v1/orders", "GET") is True
    assert pol.is_authorized("https://svc.stage.corp.example/health", "GET") is True
    assert pol.is_authorized("https://api.corp.example/logout", "POST") is False
    assert pol.is_authorized("https://evil.invalid/", "GET") is False

    # Expired policy fails closed.
    expired = ScopeAuthorizationPolicy(
        allowed_hosts={"127.0.0.1"},
        allowed_schemes={"http"},
        expires_at=(datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
    )
    assert expired.is_authorized("http://127.0.0.1/", "GET") is False
    assert len(pol.audit_log()) >= 4


@pytest.mark.asyncio
async def test_session_vault_import_expiry_revocation_and_secret_scrubbing(multi_user_app):
    base, host, _port, policy, _engine, _calls = multi_user_app
    vault = SessionVault(policy, approved_identities=("user_a",))
    prof = IdentityProfile(identity_id="user_a", role="member", owned_markers=("ORDER_101",))

    # Unapproved identity rejected.
    with pytest.raises(PermissionError):
        await vault.register_session(IdentityProfile("rogue", "guest"), {"authorization": "Bearer rogue-tok"})

    # Playwright storage_state import ignores out-of-scope domains.
    imported = await vault.import_playwright_storage_state(
        prof,
        {
            "cookies": [
                {"name": "sid", "value": "user_a_cookie_secret", "domain": host},
                {"name": "other", "value": "evil_cookie", "domain": "evil.invalid"},
            ]
        },
        target_url=f"{base}/api/orders/101",
    )
    assert imported == 1
    assert "user_a_cookie_secret" not in repr(vault)

    # Excluded route /logout MUST NOT receive session headers.
    assert await vault.headers_for_request("user_a", f"{base}/logout", "GET") is None
    # Authorized route gets cookie header.
    hdrs = await vault.headers_for_request("user_a", f"{base}/api/orders/101", "GET")
    assert hdrs is not None and "user_a_cookie_secret" in hdrs["cookie"]

    # Revocation deletes secret and blocks subsequent header requests.
    await vault.revoke_identity("user_a")
    assert vault.state_of("user_a") == SessionLifecycleState.REVOKED
    assert await vault.headers_for_request("user_a", f"{base}/api/orders/101", "GET") is None


@pytest.mark.asyncio
async def test_authz_matrix_verifies_bola_bfla_and_blocks_revoked_and_leaks(
    multi_user_app, tmp_path, monkeypatch
):
    base, host, _port, policy, engine, resolver_calls = multi_user_app
    monkeypatch.chdir(tmp_path)
    scan_id = "p10-authz"
    budget = BudgetManager(default_max_requests=100)
    vault = SessionVault(policy, approved_identities=("user_a", "user_b", "admin"))
    await vault.register_session(
        IdentityProfile("user_a", "member", owned_markers=("ORDER_101_USER_A_SECRET",)),
        {"authorization": f"Bearer {USER_A_TOK}"},
        allowed_origins=[base],
    )
    await vault.register_session(
        IdentityProfile("user_b", "member", owned_markers=("ORDER_202_USER_B_SECRET",)),
        {"authorization": f"Bearer {USER_B_TOK}"},
        allowed_origins=[base],
    )
    await vault.register_session(
        IdentityProfile("admin", "admin", is_privileged=True),
        {"authorization": f"Bearer {ADMIN_TOK}"},
        allowed_origins=[base],
    )

    adapter = AuthzMatrixAdapter(engine, policy, vault, budget_manager=budget, scan_id=scan_id)
    specs = [
        # Positive BOLA
        AuthzEndpointSpec(
            kind=AuthzCheckKind.BOLA,
            url=f"{base}/api/orders/101",
            owner_identity="user_a",
            attacker_identity="user_b",
            expected_private_marker="ORDER_101_USER_A_SECRET",
            nonexistent_url=f"{base}/api/orders/999",
            attacker_own_url=f"{base}/api/orders/202",
        ),
        # Safe BOLA control (must REJECT, zero finding)
        AuthzEndpointSpec(
            kind=AuthzCheckKind.BOLA,
            url=f"{base}/api/safe-orders/101",
            owner_identity="user_a",
            attacker_identity="user_b",
            expected_private_marker="SAFE_101_USER_A",
            nonexistent_url=f"{base}/api/orders/999",
            attacker_own_url=f"{base}/api/orders/202",
        ),
        # Positive BFLA
        AuthzEndpointSpec(
            kind=AuthzCheckKind.BFLA,
            url=f"{base}/api/admin/audit",
            owner_identity="admin",
            attacker_identity="user_a",
            expected_private_marker="ADMIN_AUDIT_TRAIL_MARKER",
        ),
        # Safe BFLA control
        AuthzEndpointSpec(
            kind=AuthzCheckKind.BFLA,
            url=f"{base}/api/admin/safe-config",
            owner_identity="admin",
            attacker_identity="user_a",
            expected_private_marker="SAFE_ADMIN_MARKER",
        ),
    ]
    reports, scan_result = await adapter.assess_endpoints(specs)
    by_target = {r.target: r for r in reports}
    assert by_target[f"{base}/api/orders/101"].outcome == "VERIFIED"
    assert by_target[f"{base}/api/safe-orders/101"].outcome == "REJECTED"
    assert by_target[f"{base}/api/admin/audit"].outcome == "VERIFIED"
    assert by_target[f"{base}/api/admin/safe-config"].outcome == "REJECTED"

    # Cross-origin redirect MUST stop cleanly and never resolve outside.invalid.
    redir_hdrs = await vault.headers_for_request("user_a", f"{base}/redirect-out", "GET")
    redir_res = await engine.send_request("GET", f"{base}/redirect-out", headers=redir_hdrs, follow_redirects=False)
    assert redir_res.status_code == 302
    assert all(name == host for name, _p in resolver_calls)

    # Orchestrator + Reporter integration & zero raw token leakage!
    pipeline = FindingsPipeline(db_name=str(tmp_path / "p10.sqlite"), enable_ai=False)
    ctx = create_context(
        project_id="p10-proj",
        scan_id=scan_id,
        scan_date=SCAN_DATE,
        target_url=base,
        scope=policy,
        request_engine=engine,
        budget_manager=budget,
    )
    orch = AssessmentOrchestrator(ctx, pipeline, Reporter())
    orch.add_result("AuthzMatrix", scan_result, target=base, test_family="AUTHZ_MATRIX")
    report_path = tmp_path / "p10_report.json"
    assessment = await orch.finalize(str(report_path))
    await pipeline.close()

    finding_types = {f.type for f in assessment.findings}
    assert "BROKEN_OBJECT_LEVEL_AUTHORIZATION" in finding_types
    assert "BROKEN_FUNCTION_LEVEL_AUTHORIZATION" in finding_types
    assert len(assessment.findings) == 2

    exported = report_path.read_text(encoding="utf-8") + json.dumps(orch.ledger.summary())
    for raw_tok in (USER_A_TOK, USER_B_TOK, ADMIN_TOK):
        assert raw_tok not in exported

    # Revoking attacker identity yields BLOCKED (never REJECTED/FIXED).
    await vault.revoke_identity("user_b")
    blocked_reps, _ = await adapter.assess_endpoints([specs[0]])
    assert blocked_reps[0].outcome == "BLOCKED"
