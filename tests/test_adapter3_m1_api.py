"""Zero-skip FastAPI tests for Adapter 3 M1 API routes, authorization, isolation, and invariants."""
from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from api.app import create_app

CSRF = {"X-AILook-Client": "web-console"}


@pytest.mark.asyncio
async def test_adapter3_m1_api_lifecycle_isolation_and_guards(tmp_path: Path):
    app = create_app(
        db_path=str(tmp_path / "a3_api.db"),
        workspace_root=tmp_path,
        serve_frontend=False,
        allow_test_host=True,
    )
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8420"
        ) as client:
            # 1. Status truthful, zero DB path / secret exposure
            st = await client.get("/api/v1/adapter3/status")
            assert st.status_code == 200
            sb = st.json()
            assert sb["m1_implemented"] is True
            assert sb["implemented"] is False
            assert sb["executes_security_scans"] is False
            assert "a3_api.db" not in st.text
            assert "api_key" not in st.text.lower()

            # 2. Missing CSRF header blocked (403)
            no_csrf = await client.post("/api/v1/adapter3/schedules", json={})
            assert no_csrf.status_code == 403

            # 3. Cross-origin Origin header blocked (403)
            cross = await client.post(
                "/api/v1/adapter3/schedules",
                json={},
                headers={**CSRF, "Origin": "https://evil.example"},
            )
            assert cross.status_code == 403

            # 4. Create schedule
            payload = {
                "tenant_id": "tenant-a",
                "workspace_id": "ws-1",
                "scope_ref": "lab/lab-scope.json",
                "target_ref": "app-alpha",
                "trigger_type": "CRON",
                "cadence_expr": "0 3 * * *",
                "adapters": ["adapter1", "adapter2"],
                "idempotency_key": "api-idem-001",
                "next_run_at": "2027-01-10T12:00:00+02:00",
            }
            c1 = await client.post("/api/v1/adapter3/schedules", json=payload, headers=CSRF)
            assert c1.status_code == 200
            assert c1.json()["created"] is True
            sid = c1.json()["schedule"]["schedule_id"]
            assert c1.json()["schedule"]["next_run_at"] == "2027-01-10T10:00:00Z"

            # Idempotent repeat returns 200 with created=False
            c_idem = await client.post("/api/v1/adapter3/schedules", json=payload, headers=CSRF)
            assert c_idem.status_code == 200 and c_idem.json()["created"] is False

            # Different idempotency key with same schedule returns 409
            c_dup = await client.post(
                "/api/v1/adapter3/schedules",
                json={**payload, "idempotency_key": "api-idem-002"},
                headers=CSRF,
            )
            assert c_dup.status_code == 409

            # Naive timestamp returns 400
            c_naive = await client.post(
                "/api/v1/adapter3/schedules",
                json={**payload, "idempotency_key": "api-idem-003", "next_run_at": "2027-01-10T12:00:00"},
                headers=CSRF,
            )
            assert c_naive.status_code == 400

            # Workspace isolation: ws-2 sees 404 for ws-1 schedule
            iso = await client.get(
                f"/api/v1/adapter3/schedules/{sid}?tenant_id=tenant-a&workspace_id=ws-2"
            )
            assert iso.status_code == 404

            # Update schedule
            upd = await client.patch(
                f"/api/v1/adapter3/schedules/{sid}",
                json={
                    "tenant_id": "tenant-a",
                    "workspace_id": "ws-1",
                    "status": "PAUSED",
                    "cadence_expr": "0 5 * * *",
                },
                headers=CSRF,
            )
            assert upd.status_code == 200
            assert upd.json()["schedule"]["status"] == "PAUSED"

            # Execution bookkeeping
            ex = await client.post(
                f"/api/v1/adapter3/schedules/{sid}/executions",
                json={
                    "tenant_id": "tenant-a",
                    "workspace_id": "ws-1",
                    "state": "RECORDED",
                    "idempotency_key": "exec-api-001",
                },
                headers=CSRF,
            )
            assert ex.status_code == 200 and ex.json()["created"] is True

            # Cancel schedule (and reject subsequent update with 409)
            can = await client.post(
                f"/api/v1/adapter3/schedules/{sid}/cancel",
                json={"tenant_id": "tenant-a", "workspace_id": "ws-1", "reason": "done"},
                headers=CSRF,
            )
            assert can.status_code == 200 and can.json()["schedule"]["status"] == "CANCELLED"
            bad_upd = await client.patch(
                f"/api/v1/adapter3/schedules/{sid}",
                json={"tenant_id": "tenant-a", "workspace_id": "ws-1", "enabled": True},
                headers=CSRF,
            )
            assert bad_upd.status_code == 409

            # Historical regression comparison preserving NOT_TESTED invariant over HTTP
            reg = await client.post(
                "/api/v1/adapter3/regressions/compare",
                json={
                    "tenant_id": "tenant-a",
                    "workspace_id": "ws-1",
                    "project_id": "proj-1",
                    "baseline_revision": "r1",
                    "current_revision": "r2",
                    "idempotency_key": "snap-api-001",
                    "baseline": [
                        {"record_key": "k1", "observation_status": "PRESENT", "upstream_status": "CONFIRMED", "source_revision": "r1"},
                        {"record_key": "k2", "observation_status": "PRESENT", "upstream_status": "OPEN", "source_revision": "r1"},
                    ],
                    "current": [
                        {"record_key": "k1", "observation_status": "NOT_TESTED", "upstream_status": "FIXED", "authoritative_upstream": True, "source_revision": "r2"},
                        {"record_key": "k2", "observation_status": "ABSENT", "authoritative_upstream": False, "source_revision": "r2"},
                    ],
                },
                headers=CSRF,
            )
            assert reg.status_code == 200
            snap = reg.json()["snapshot"]
            by_k = {e["record_key"]: e for e in snap["entries"]}
            assert by_k["k1"]["lifecycle_state"] == "NOT_TESTED"
            assert by_k["k1"]["regression_state"] == "UNOBSERVED"
            assert by_k["k2"]["lifecycle_state"] == "NO_LONGER_OBSERVED"

            # Audit log strictly scoped
            audit_ws1 = await client.get("/api/v1/adapter3/audit?tenant_id=tenant-a&workspace_id=ws-1")
            audit_ws2 = await client.get("/api/v1/adapter3/audit?tenant_id=tenant-a&workspace_id=ws-2")
            assert audit_ws1.status_code == 200 and len(audit_ws1.json()["events"]) >= 4
            assert audit_ws2.status_code == 200 and audit_ws2.json()["events"] == []
