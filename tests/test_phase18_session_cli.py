"""Phase 18: governed authenticated-session CLI wrapper tests.

The wrapper must release SessionVault headers only for ACTIVE identities on
the authorized origin, never override per-request adapter headers, and never
bypass the canonical engine (all transport still delegated to the inner
engine, which re-validates scope/DNS/TLS itself).
"""
from __future__ import annotations

import json

import pytest

from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.cli import _build_parser, _wrap_engine_with_session


class _FakeInnerEngine:
    def __init__(self) -> None:
        self.calls = []

    async def send_request(self, method="GET", url="", **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        return object()

    async def aclose(self) -> None:
        pass


def _policy() -> ScopeAuthorizationPolicy:
    return ScopeAuthorizationPolicy(
        allowed_hosts=("127.0.0.1",),
        allowed_schemes=("http",),
        allowed_ports=[13000],
        allowed_path_prefixes=("/",),
        allowed_methods=("GET", "POST"),
        max_requests_budget=200,
        authorization_reference="TEST-PHASE18",
        require_reference_for_external=True,
    )


def _session_file(tmp_path, identity="lab-user-a"):
    path = tmp_path / "test.session.json"
    path.write_text(json.dumps({
        "identity_id": identity,
        "role": "user",
        "headers": {"Authorization": "Bearer SYNTHETIC-SESSION-TOKEN-123", "Cookie": "session=synthetic-cookie-value"},
    }), encoding="utf-8")
    return str(path)


@pytest.mark.asyncio
async def test_session_headers_released_for_authorized_origin(tmp_path):
    inner = _FakeInnerEngine()
    wrapped = await _wrap_engine_with_session(inner, _policy(), "http://127.0.0.1:13000/", _session_file(tmp_path))
    await wrapped.send_request(method="GET", url="http://127.0.0.1:13000/rest/user/whoami")
    assert inner.calls[0]["headers"]["authorization"] == "Bearer SYNTHETIC-SESSION-TOKEN-123"
    assert inner.calls[0]["headers"]["cookie"] == "session=synthetic-cookie-value"


@pytest.mark.asyncio
async def test_session_headers_withheld_for_other_origin(tmp_path):
    inner = _FakeInnerEngine()
    wrapped = await _wrap_engine_with_session(inner, _policy(), "http://127.0.0.1:13000/", _session_file(tmp_path))
    # Different port: origin mismatch (and out of scope) -> no session headers.
    await wrapped.send_request(method="GET", url="http://127.0.0.1:18081/login.php")
    sent = inner.calls[0].get("headers") or {}
    assert "authorization" not in {k.lower() for k in sent}
    assert "cookie" not in {k.lower() for k in sent}
    # Different host entirely: also withheld.
    await wrapped.send_request(method="GET", url="http://example.com:13000/")
    sent = inner.calls[1].get("headers") or {}
    assert "authorization" not in {k.lower() for k in sent}


@pytest.mark.asyncio
async def test_per_request_header_takes_precedence(tmp_path):
    inner = _FakeInnerEngine()
    wrapped = await _wrap_engine_with_session(inner, _policy(), "http://127.0.0.1:13000/", _session_file(tmp_path))
    await wrapped.send_request(
        method="GET",
        url="http://127.0.0.1:13000/rest/user/whoami",
        headers={"Authorization": "Bearer PER-REQUEST-TOKEN"},
    )
    sent = inner.calls[0]["headers"]
    assert sent["Authorization"] == "Bearer PER-REQUEST-TOKEN"
    # Session cookie still merged (no per-request Cookie set).
    assert sent.get("cookie") == "session=synthetic-cookie-value"


@pytest.mark.asyncio
async def test_invalid_session_file_rejected(tmp_path):
    inner = _FakeInnerEngine()
    bad = tmp_path / "bad.session.json"
    bad.write_text(json.dumps({"headers": {}}), encoding="utf-8")
    with pytest.raises((ValueError, KeyError)):
        await _wrap_engine_with_session(inner, _policy(), "http://127.0.0.1:13000/", str(bad))
    with pytest.raises(FileNotFoundError):
        await _wrap_engine_with_session(inner, _policy(), "http://127.0.0.1:13000/", str(tmp_path / "missing.json"))


def test_cli_parser_accepts_session_flags():
    parser = _build_parser()
    args = parser.parse_args([
        "assess", "--scope-file", "s.json", "--target", "http://127.0.0.1:13000/",
        "--project-id", "p", "--session-file", "x.session.json", "--session-identity", "lab-user-a",
    ])
    assert args.session_file == "x.session.json"
    assert args.session_identity == "lab-user-a"
    rargs = parser.parse_args([
        "retest", "--scope-file", "s.json", "--target", "http://127.0.0.1:13000/",
        "--project-id", "p", "--session-file", "y.session.json",
    ])
    assert rargs.session_file == "y.session.json"
