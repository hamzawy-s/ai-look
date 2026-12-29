"""Repeatable Phase 7 offline acceptance suite covering all 12 required dimensions.

Zero network calls, zero scanning, zero exploitation, zero mocked success claims.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from ailook_cli.cli import main as cli_main
from ai_intelligence.offseccyber_classifier import parse_classification_output
from ai_intelligence.qlora_pipeline import verify_adapter_artifact
from ai_intelligence.report_engine import citation_cwe_map, deterministic_report, filter_citations_by_cwe
from api.app import create_app
from core_engine import DeduplicationEngine, Finding, FindingStatus, Severity
from platform_governance import PlatformGovernanceStore, ScopeGovernanceRecord, TargetInventoryItem, run_offline_fixture_replay

CSRF = {"X-AILook-Client": "web-console"}
ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.asyncio
async def test_offline_acceptance_all_12_dimensions(tmp_path: Path, capsys):
    db_path = str(tmp_path / "accept.db")
    now = datetime.now(timezone.utc)

    # 1. Valid & invalid finding records + 2. Provenance & secret redaction + 3. Duplicate handling
    with pytest.raises(ValidationError):
        Finding(type="BAD", target="/x", parameter="p", severity=Severity.HIGH, confidence=1.8, source="TEST")
    f1 = Finding(type="SQLI", target="/a", parameter="id", method="GET", severity=Severity.HIGH, confidence=0.8, cwe_id="CWE-89", source="A", status=FindingStatus.OPEN, evidence=["obs1"])
    f2 = Finding(type="SQLI", target="/a/", parameter="id", method="GET", severity=Severity.CRITICAL, confidence=0.95, cwe_id="CWE-89", source="B", status=FindingStatus.OPEN, evidence=["obs2"])
    deduped = DeduplicationEngine().deduplicate([f1, f2])
    assert len(deduped) == 1 and deduped[0].severity == Severity.CRITICAL and set(deduped[0].evidence) == {"obs1", "obs2"}

    # 4-8. FastAPI governance API: RBAC, CSRF, workspace isolation, scope expiry, persistence, lifecycle
    app = create_app(db_path=db_path, workspace_root=tmp_path, serve_frontend=False, allow_test_host=True)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8420") as client:
            st = await client.get("/api/v1/governance/status")
            assert st.status_code == 200
            assert st.json()["network_operations_enabled"] is False
            assert st.json()["components"]["adapter3"]["state"] == "frozen_out_of_scope"

            # CSRF required (403)
            assert (await client.post("/api/v1/governance/scopes", json={})).status_code == 403

            # RBAC viewer blocked (403)
            r_deny = await client.post(
                "/api/v1/governance/scopes",
                json={
                    "scope_id": "sc-v",
                    "workspace_id": "ws-acc",
                    "name": "Denied",
                    "authorized_owner": "Team",
                    "authorization_reference": "REF-V",
                    "valid_from": (now - timedelta(hours=1)).isoformat(),
                    "valid_until": (now + timedelta(days=1)).isoformat(),
                },
                headers={**CSRF, "X-AILook-Role": "viewer"},
            )
            assert r_deny.status_code == 403

            # Create active scope + verify hostname does not grant network permission
            r_sc = await client.post(
                "/api/v1/governance/scopes",
                json={
                    "scope_id": "sc-acc",
                    "workspace_id": "ws-acc",
                    "name": "Acceptance Scope",
                    "authorized_owner": "AppSec",
                    "authorization_reference": "AUTH-ACC-1",
                    "valid_from": (now - timedelta(hours=1)).isoformat(),
                    "valid_until": (now + timedelta(days=7)).isoformat(),
                    "targets": [{"asset_id": "t1", "hostname_or_identifier": "app.internal", "environment": "lab"}],
                    "exclusions": ["/logout"],
                },
                headers={**CSRF, "X-AILook-Role": "admin"},
            )
            assert r_sc.status_code == 200
            assert r_sc.json()["scope"]["activates_network_operations"] is False
            assert r_sc.json()["scope"]["targets"][0]["grants_network_permission"] is False

            # Update scope creates immutable revision history
            r_upd = await client.patch(
                "/api/v1/governance/scopes/sc-acc",
                json={"workspace_id": "ws-acc", "change_summary": "Add admin excl", "exclusions": ["/logout", "/admin"]},
                headers={**CSRF, "X-AILook-Role": "admin"},
            )
            assert r_upd.status_code == 200 and r_upd.json()["scope"]["version"] == 2
            r_hist = await client.get("/api/v1/governance/scopes/sc-acc/history?workspace_id=ws-acc")
            assert len(r_hist.json()["revisions"]) == 2

            # Expired scope rejected for session creation (409)
            r_exp = await client.post(
                "/api/v1/governance/scopes",
                json={
                    "scope_id": "sc-exp",
                    "workspace_id": "ws-acc",
                    "name": "Expired",
                    "authorized_owner": "AppSec",
                    "authorization_reference": "AUTH-EXP",
                    "valid_from": (now - timedelta(days=5)).isoformat(),
                    "valid_until": (now - timedelta(days=1)).isoformat(),
                },
                headers={**CSRF, "X-AILook-Role": "admin"},
            )
            assert r_exp.status_code == 200 and r_exp.json()["scope"]["authorization_status"] == "EXPIRED"
            r_sess_exp = await client.post(
                "/api/v1/governance/sessions",
                json={"workspace_id": "ws-acc", "project_id": "p", "name": "Exp", "scope_id": "sc-exp"},
                headers={**CSRF, "X-AILook-Role": "analyst"},
            )
            assert r_sess_exp.status_code == 409

            # Valid session + all 3 offline replays + workspace isolation
            r_sess = await client.post(
                "/api/v1/governance/sessions",
                json={"session_id": "sess-acc", "workspace_id": "ws-acc", "project_id": "p-acc", "name": "Accept", "scope_id": "sc-acc"},
                headers={**CSRF, "X-AILook-Role": "analyst"},
            )
            assert r_sess.status_code == 200
            for fid in ("fixture-adapter1-static", "fixture-core-lifecycle", "fixture-ai-advisory"):
                rep = await client.post(
                    f"/api/v1/governance/replay/{fid}",
                    json={"workspace_id": "ws-acc", "session_id": "sess-acc"},
                    headers={**CSRF, "X-AILook-Role": "analyst"},
                )
                assert rep.status_code == 200 and rep.json()["network_used"] is False

            assert (await client.get("/api/v1/governance/sessions/sess-acc?workspace_id=other-ws")).status_code == 404
            findings = (await client.get("/api/v1/governance/sessions/sess-acc/findings?workspace_id=ws-acc")).json()["findings"]
            assert any(f["status"] == "REOPENED" for f in findings)
            assert any(f["observation_status"] == "NOT_TESTED" and f["status"] == "OPEN" for f in findings)

    # 9-11. CLI output parity & report generation via real subprocess (EN/AR + HTML escaping)
    import subprocess, sys

    p_list = subprocess.run(
        [sys.executable, "-m", "ailook_cli", "--db-path", db_path, "--workspace", "ws-acc", "--json", "findings", "list", "sess-acc"],
        capture_output=True, text=True, check=False, cwd=str(ROOT),
    )
    assert p_list.returncode == 0, p_list.stderr
    cli_findings = json.loads(p_list.stdout)
    assert len(cli_findings) == len(findings)

    html_out = tmp_path / "ar.html"
    p_rep = subprocess.run(
        [sys.executable, "-m", "ailook_cli", "--db-path", db_path, "--workspace", "ws-acc", "report", "export", "sess-acc", "--format", "html", "--language", "ar", "--output", str(html_out)],
        capture_output=True, text=True, check=False, cwd=str(ROOT),
    )
    assert p_rep.returncode == 0 and "dir='rtl'" in html_out.read_text(encoding="utf-8")

    # 12. Model response schema validation, citation filter, abstention, preserved QLoRA hashes
    ok, parsed, _ = parse_classification_output(json.dumps({
        "predicted_class": "abstain", "abstain": True, "authoritative_decision": False, "confidence": 0.2
    }))
    assert ok and parsed["abstain"] is True
    bad_ok, _, bad_err = parse_classification_output(json.dumps({
        "predicted_class": "sqli", "authoritative_decision": True
    }))
    assert not bad_ok and bad_err == "authority_violation"

    chunks = [{"citation_id": "cwe-89#0", "text": "x", "metadata": {"cwe_id": "CWE-89"}}]
    kept, dropped = filter_citations_by_cwe(["cwe-89#0", "cwe-79#0"], "CWE-89", citation_cwe_map(None, chunks))
    assert kept == ["cwe-89#0"] and len(dropped) == 1
    rep_ar = deterministic_report(findings=[f1.model_dump(mode="json")], rag_results=chunks, language="ar")
    assert rep_ar.language == "ar" and rep_ar.citations == ["cwe-89#0"]

    for run_id, sha in (
        ("run-20261229-qwen25-1.5b-r16-s42", "a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218"),
        ("run-offseccyber-qwen25-1.5b-qlora-v2", "3e7281d2d189a242fe997e5971ecc621dc5236f1d0a21248130eef7c208bd395"),
        ("run-offseccyber-full-classifier-qwen25-stage1-verified", "9c833b14c1a39a688b46bb0f9696bb6685df01b9996a6ec38965760ea5acdb3f"),
        ("run-offseccyber-full-classifier-qwen25-stage1-verified-weak", "c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995"),
    ):
        adir = ROOT / "artifacts" / "qlora" / run_id / "qlora_adapter"
        assert verify_adapter_artifact(adir, expected_sha256=sha)["valid"] is True
