"""Zero-skip tests for platform scope governance, session registry, RBAC, and offline replay."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from platform_governance import (
    ExpiredScopeError,
    Permission,
    PermissionDeniedError,
    PlatformGovernanceStore,
    Role,
    ScopeGovernanceRecord,
    TargetInventoryItem,
    require_permission,
    run_offline_fixture_replay,
    validate_config_file,
)


def _scope(
    scope_id: str,
    ws: str,
    *,
    days_offset: int = 30,
) -> ScopeGovernanceRecord:
    now = datetime.now(timezone.utc)
    valid_until = now + timedelta(days=days_offset)
    valid_from = (valid_until - timedelta(days=2)) if days_offset <= 0 else (now - timedelta(days=1))
    return ScopeGovernanceRecord(
        scope_id=scope_id,
        workspace_id=ws,
        name="Lab Scope",
        authorized_owner="AppSec Team",
        authorization_reference="AUTH-2026-001",
        valid_from=valid_from,
        valid_until=valid_until,
        targets=[TargetInventoryItem(asset_id="a1", hostname_or_identifier="demo.internal", environment="lab")],
        exclusions=["/admin/reset"],
        created_by="admin-1",
        created_at=now,
        updated_at=now,
    )


@pytest.mark.asyncio
async def test_migrations_scope_history_isolation_and_expiry(tmp_path: Path):
    db = str(tmp_path / "gov.db")
    store = PlatformGovernanceStore(db)
    await store.connect()
    try:
        assert await store.schema_version() == 1
        assert await store.migrate_down(0) == 0
        assert await store.migrate_up(1) == 1

        sc = _scope("scope-1", "ws-a")
        assert sc.activates_network_operations is False
        assert sc.targets[0].grants_network_permission is False
        await store.create_scope(sc, actor="admin-1", role="admin")

        upd = await store.update_scope(
            "scope-1",
            workspace_id="ws-a",
            actor="admin-1",
            role="admin",
            change_summary="Add exclusion",
            exclusions=["/admin/reset", "/logout"],
        )
        assert upd.version == 2
        revs = await store.list_scope_revisions("scope-1", workspace_id="ws-a")
        assert len(revs) == 2 and revs[1].version == 2

        # Workspace isolation
        assert await store.get_scope("scope-1", workspace_id="ws-b") is None

        # Expired scope rejected for session creation unless allow_expired_inspection=True
        exp = _scope("scope-exp", "ws-a", days_offset=-2)
        exp = exp.model_copy(update={"valid_from": exp.valid_until - timedelta(days=1)})
        await store.create_scope(exp, actor="admin-1", role="admin")
        assert exp.authorization_status() == "EXPIRED"

        with pytest.raises(ExpiredScopeError):
            await store.create_session(
                workspace_id="ws-a", project_id="p1", name="Blocked", scope_id="scope-exp", actor="a1", role="analyst"
            )

        sess_exp = await store.create_session(
            workspace_id="ws-a",
            project_id="p1",
            name="Inspection Only",
            scope_id="scope-exp",
            actor="a1",
            role="analyst",
            allow_expired_inspection=True,
        )
        assert sess_exp.scope_authorization_status == "EXPIRED"
        with pytest.raises(ExpiredScopeError):
            await run_offline_fixture_replay(
                store,
                fixture_id="fixture-core-lifecycle",
                workspace_id="ws-a",
                session_id=sess_exp.session_id,
                actor="a1",
                role="analyst",
            )
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_all_three_offline_fixture_replays_and_rbac(tmp_path: Path):
    # RBAC checks
    require_permission(Role.VIEWER, Permission.READ_AUDIT)
    with pytest.raises(PermissionDeniedError):
        require_permission(Role.VIEWER, Permission.MANAGE_SCOPES)
    with pytest.raises(PermissionDeniedError):
        require_permission(Role.ANALYST, Permission.MANAGE_SCOPES)
    require_permission(Role.ADMIN, Permission.MANAGE_SCOPES)

    db = str(tmp_path / "replay.db")
    store = PlatformGovernanceStore(db)
    await store.connect()
    try:
        await store.create_scope(_scope("sc-ok", "ws-1"), actor="admin", role="admin")
        sess = await store.create_session(
            workspace_id="ws-1", project_id="demo", name="Replay Session", scope_id="sc-ok", actor="an1", role="analyst"
        )
        for fid in ("fixture-adapter1-static", "fixture-core-lifecycle", "fixture-ai-advisory"):
            res = await run_offline_fixture_replay(
                store, fixture_id=fid, workspace_id="ws-1", session_id=sess.session_id, actor="an1", role="analyst"
            )
            assert res["network_used"] is False
            assert res["recorded_findings"] >= 1

        findings = await store.list_session_findings(workspace_id="ws-1", session_id=sess.session_id)
        assert len(findings) >= 5
        assert all(f.ai_advisory_only is True for f in findings)
        assert await store.list_session_findings(workspace_id="ws-2", session_id=sess.session_id) == []

        audit = await store.list_audit_events(workspace_id="ws-1", session_id=sess.session_id)
        assert len(audit) >= 4
    finally:
        await store.close()


def test_validate_config_file_yaml_json_secrets_and_expiry(tmp_path: Path):
    repo_cfg = Path(__file__).resolve().parent.parent / "config.yaml"
    res = validate_config_file(repo_cfg)
    assert res["valid"] is True and res["activates_network_operations"] is False

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("app:\n  name: x\napi_key: leaked\n", encoding="utf-8")
    res_bad = validate_config_file(bad_yaml)
    assert res_bad["valid"] is False
    assert any("secret" in e.lower() for e in res_bad["errors"])

    exp_scope = tmp_path / "expired_scope.json"
    exp_scope.write_text(
        json.dumps({"allowed_hosts": ["example.com"], "valid_until": "2020-01-01T00:00:00Z"}),
        encoding="utf-8",
    )
    res_exp = validate_config_file(exp_scope)
    assert res_exp["valid"] is False
    assert any("expired" in e.lower() for e in res_exp["errors"])
    assert any("authorization_reference" in e.lower() for e in res_exp["errors"])
