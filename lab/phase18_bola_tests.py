"""Phase 18 crAPI authorization tests (deterministic, synthetic A/B accounts).

Exercises BOLA/BFLA-relevant crAPI surfaces with the two synthetic lab
identities created by ``phase18_setup_accounts.py``. Output contains only
status codes, marker booleans, and PASS/FAIL verdicts versus the expected
permission -- never tokens, emails, phone numbers, or raw response bodies.
Results are written to ``artifacts/phase18/bola-results.json`` (local only).
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parent.parent
SESSIONS = REPO / "artifacts" / "phase18" / "sessions"
BASE = "http://127.0.0.1:18888"
# Seeded demo vehicle present in the crAPI 1.1.6-rc8 seed data (public lab data).
SEEDED_VIN = "7ECOX34KJTV359804"
MECHANIC_CODE = "TRAC_JHN"  # public from the mechanic directory endpoint


def _headers(name: str) -> dict:
    return json.loads((SESSIONS / name).read_text(encoding="utf-8"))["headers"]


def main() -> int:
    ha = _headers("crapi-a.session.json")
    hb = _headers("crapi-b.session.json")
    marker = f"phase18-bola-{uuid.uuid4().hex[:8]}"
    results = []

    def record(test, actor, expected, status, marker_found=None):
        passed = (status == expected)
        results.append({
            "test": test, "actor": actor, "expected_status": expected,
            "actual_status": status, "marker_found": marker_found,
            "verdict": "PASS" if passed else "FAIL",
        })

    # 1) Dashboard isolation control: each identity sees only itself.
    ra = httpx.get(f"{BASE}/identity/api/v2/user/dashboard", headers=ha, timeout=20)
    rb = httpx.get(f"{BASE}/identity/api/v2/user/dashboard", headers=hb, timeout=20)
    ea = (ra.json() or {}).get("email", "")
    eb = (rb.json() or {}).get("email", "")
    results.append({
        "test": "dashboard_identity_isolation", "actor": "A/B",
        "expected_status": 200, "actual_status": ra.status_code,
        "marker_found": bool(ea and eb and ea != eb),
        "verdict": "PASS" if (ra.status_code == 200 and rb.status_code == 200 and ea != eb) else "FAIL",
    })

    # 2) A creates a mechanic report about the seeded vehicle.
    payload = {
        "mechanic_code": MECHANIC_CODE,
        "problem_details": marker,
        "vin": SEEDED_VIN,
        "mechanic_api": "http://crapi-web/workshop/api/mechanic/receive_report",
        "repeat_request_if_failed": False,
        "number_of_repeats": 1,
    }
    r = httpx.post(f"{BASE}/workshop/api/merchant/contact_mechanic", json=payload, headers=ha, timeout=30)
    report_id = None
    try:
        inner = (r.json() or {}).get("response_from_mechanic_api") or {}
        report_id = inner.get("id")
    except Exception:
        pass
    results.append({
        "test": "A_creates_mechanic_report", "actor": "A", "expected_status": 200,
        "actual_status": r.status_code, "marker_found": report_id is not None,
        "verdict": "PASS" if (r.status_code == 200 and report_id) else "FAIL",
    })

    # 3) Cross-user read of A's report by B (expected: denied).
    if report_id is not None:
        r = httpx.get(f"{BASE}/workshop/api/mechanic/mechanic_report",
                      params={"report_id": report_id}, headers=hb, timeout=20)
        record("B_reads_A_mechanic_report_BOLA", "B", 403, r.status_code, marker in r.text)
        r = httpx.get(f"{BASE}/workshop/api/mechanic/mechanic_report",
                      params={"report_id": report_id}, timeout=20)
        record("anon_reads_mechanic_report", "anonymous", 401, r.status_code, marker in r.text)

    # 4) Unauthenticated report creation via the callback endpoint (expected: denied).
    r = httpx.get(f"{BASE}/workshop/api/mechanic/receive_report",
                  params={"mechanic_code": MECHANIC_CODE, "vin": SEEDED_VIN,
                          "problem_details": marker + "-anon"}, timeout=20)
    record("anon_creates_mechanic_report_BFLA", "anonymous", 401, r.status_code, (marker + "-anon") in r.text)

    # 5) Authorized community control: B may comment on A's public post.
    r = httpx.post(f"{BASE}/community/api/v2/community/posts",
                   json={"title": "phase18 bola control", "content": marker}, headers=ha, timeout=20)
    post_id = None
    try:
        post_id = (r.json() or {}).get("id")
    except Exception:
        pass
    if post_id:
        r = httpx.post(f"{BASE}/community/api/v2/community/posts/{post_id}/comment",
                       json={"text": "phase18 control comment"}, headers=hb, timeout=20)
        record("B_comments_A_public_post_authorized", "B", 200, r.status_code)

    out = REPO / "artifacts" / "phase18" / "bola-results.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"base": BASE, "results": results}, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
