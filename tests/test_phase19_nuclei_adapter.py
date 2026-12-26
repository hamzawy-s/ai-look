"""Phase 19: governed Nuclei external-tool adapter tests.

Covers scope denial before spawn, fixed-argv construction, timeout,
missing-executable, invalid/oversized output handling, deduplication,
redaction, and ToolRegistry approval gating. Nuclei observations must never
be promoted to findings by this adapter.
"""
from __future__ import annotations

import json
import subprocess

import pytest

from adapters.adapter2.approvals import ApprovalGate
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.nuclei_adapter import NucleiRunner, build_nuclei_tool_spec
from adapters.adapter2.tool_registry import ToolExecutionContext, ToolRegistry


def _policy() -> ScopeAuthorizationPolicy:
    return ScopeAuthorizationPolicy(
        allowed_hosts=("127.0.0.1",),
        allowed_schemes=("http",),
        allowed_ports=[13000, 19000, 18080, 18081, 18888, 9999],
        allowed_path_prefixes=("/",),
        allowed_methods=("GET", "POST"),
        max_requests_budget=200,
        authorization_reference="TEST-PHASE19",
        require_reference_for_external=True,
    )


def _sample_line(template="exposed-env", matched="http://juice-shop:3000/.env?token=SUPERSECRETVALUE"):
    return json.dumps({
        "template-id": template,
        "info": {"name": "Env exposed", "severity": "high"},
        "host": "juice-shop:3000",
        "matched-at": matched,
        "matcher-name": "word",
        "extracted-results": ["SOME-EXTRACTED-SECRET-VALUE"],
    }).encode() + b"\n"


class _FakeScope:
    def is_authorized(self, url, method="GET"):
        return "127.0.0.1" in url


def test_run_maps_loopback_target_and_dedupes():
    calls = []

    def fake(argv, timeout):
        calls.append((argv, timeout))
        return 0, _sample_line() + _sample_line() + _sample_line(template="missing-headers")

    runner = NucleiRunner(_policy(), command_runner=fake)
    result = runner.run("http://127.0.0.1:13000/")
    assert result.status == "OK"
    assert len(result.observations) == 2  # duplicate deduplicated
    argv = calls[0][0]
    assert argv[0] == "docker" or "docker" in argv[0]
    assert "run" in argv and "--rm" in argv
    assert "lab_ailook_lab_loopback" in argv
    assert "http://juice-shop:3000/" in argv
    assert "shell" not in argv
    assert any("v3.11.1" in a for a in argv)  # pinned image
    # No interactsh callbacks, intrusive tags excluded by construction.
    assert "-no-interactsh" in argv
    assert any("intrusive" in a for a in argv)


def test_out_of_scope_target_never_spawns():
    calls = []

    def fake(argv, timeout):
        calls.append(argv)
        return 0, b""

    runner = NucleiRunner(_policy(), command_runner=fake)
    r1 = runner.run("http://127.0.0.1:13000.evil.example/")
    r2 = runner.run("http://example.com:13000/")
    r3 = runner.run("https://127.0.0.1:9999/")  # in policy ports? scheme/port mapping check
    assert r1.status.startswith("DENIED")
    assert r2.status.startswith("DENIED")
    assert r3.status.startswith("DENIED")  # 9999 not a mapped lab service
    assert calls == []


def test_timeout_and_missing_executable_states():
    def slow(argv, timeout):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)

    runner = NucleiRunner(_policy(), command_runner=slow, timeout_seconds=5)
    result = runner.run("http://127.0.0.1:13000/")
    assert result.status == "TIMEOUT"

    class _Exploding:
        def __call__(self, argv, timeout):
            raise FileNotFoundError("docker missing")

    runner2 = NucleiRunner(_policy(), command_runner=_Exploding())
    assert runner2.run("http://127.0.0.1:19000/").status == "ERROR"

    runner3 = NucleiRunner(_policy(), docker_executable=None)
    # No injected runner: default path resolution yields None -> ERROR, no spawn.
    assert runner3.run("http://127.0.0.1:19000/").status == "ERROR"


def test_invalid_and_oversized_output_bounded():
    def fake(argv, timeout):
        return 0, b"not-json\n" + _sample_line() + b"x" * 5000

    runner = NucleiRunner(_policy(), command_runner=fake, max_output_bytes=1024)
    result = runner.run("http://127.0.0.1:18081/login.php")
    assert result.status == "OK"
    assert result.truncated is True
    assert result.invalid_lines >= 1
    assert len(result.observations) == 1


def test_observations_are_redacted():
    def fake(argv, timeout):
        return 0, _sample_line()

    runner = NucleiRunner(_policy(), command_runner=fake)
    result = runner.run("http://127.0.0.1:13000/")
    blob = json.dumps(result.as_dict())
    assert "SUPERSECRETVALUE" not in blob
    assert "SOME-EXTRACTED-SECRET-VALUE" not in blob
    assert result.observations[0].as_dict()["kind"] == "EXTERNAL_OBSERVATION_NOT_VERIFIED"


@pytest.mark.asyncio
async def test_registry_requires_operator_approval():
    def fake(argv, timeout):
        return 0, _sample_line()

    runner = NucleiRunner(_policy(), command_runner=fake)
    gate = ApprovalGate()
    reg = ToolRegistry(approval_gate=gate)
    reg.register(build_nuclei_tool_spec(runner))
    budget = BudgetManager(default_max_requests=200)
    ctx = ToolExecutionContext(
        scan_id="scan-test", worker_role="RECON_DISCOVERY_WORKER",
        scope_engine=_policy(), budget_manager=budget,
    )
    denied = await reg.invoke("external.nuclei.observe", {"url": "http://127.0.0.1:13000/"}, ctx)
    assert denied.status in ("DEFERRED", "DENIED")
    gate.grant("scan-test", "external.nuclei.observe", ())
    allowed = await reg.invoke("external.nuclei.observe", {"url": "http://127.0.0.1:13000/"}, ctx)
    assert allowed.status == "OK"
    assert allowed.data["observations"]
    assert allowed.requests_spent == 0  # observations only; no findings created
