"""Phase 18 lab account setup (local synthetic accounts only).

Creates/uses synthetic test accounts in the intentionally-vulnerable local
Docker lab and writes AI Look session files (``*.session.json``) for the
governed ``assess --session-file`` flow. Credentials are generated on first
run into ``lab/.env.lab-creds`` (gitignored) and are never printed.
Session files land in ``artifacts/phase18/sessions/`` (gitignored).

Usage:  .venv\\Scripts\\python.exe lab\\phase18_setup_accounts.py
"""
from __future__ import annotations

import json
import re
import secrets
import string
import sys
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parent.parent
ENV_FILE = Path(__file__).resolve().parent / ".env.lab-creds"
SESSIONS = REPO / "artifacts" / "phase18" / "sessions"

JUICE = "http://127.0.0.1:13000"
WEBGOAT = "http://127.0.0.1:18080"
DVWA = "http://127.0.0.1:18081"
CRAPI = "http://127.0.0.1:18888"


def _strong_password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "P18-" + "".join(secrets.choice(alphabet) for _ in range(12)) + "!"


def _webgoat_password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "WG-" + "".join(secrets.choice(alphabet) for _ in range(7))  # exactly 10 chars


def load_or_create_creds() -> dict:
    creds: dict = {}
    if ENV_FILE.is_file():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                creds[k.strip()] = v.strip()
    defaults = {
        "JUICE_A_EMAIL": "p18juice.a@example.com",
        "JUICE_A_PASSWORD": _strong_password(),
        "JUICE_B_EMAIL": "p18juice.b@example.com",
        "JUICE_B_PASSWORD": _strong_password(),
        "WEBGOAT_A_USERNAME": "ailook-p18a",
        "WEBGOAT_A_PASSWORD": _webgoat_password(),
        "CRAPI_A_EMAIL": "p18crapi.a@example.com",
        "CRAPI_A_PASSWORD": _strong_password(),
        "CRAPI_B_EMAIL": "p18crapi.b@example.com",
        "CRAPI_B_PASSWORD": _strong_password(),
    }
    changed = False
    for k, v in defaults.items():
        if k not in creds:
            creds[k] = v
            changed = True
    if changed:
        ENV_FILE.write_text("".join(f"{k}={v}\n" for k, v in creds.items()), encoding="utf-8")
    return creds


def write_session(name: str, identity: str, role: str, headers: dict) -> Path:
    SESSIONS.mkdir(parents=True, exist_ok=True)
    path = SESSIONS / f"{name}.session.json"
    path.write_text(json.dumps({"identity_id": identity, "role": role, "headers": headers}, indent=2), encoding="utf-8")
    return path


def _token(html: str, name: str):
    m = re.search(rf"name=['\"]{re.escape(name)}['\"][^>]*value=['\"]([^'\"]+)['\"]", html)
    if not m:
        m = re.search(rf"value=['\"]([^'\"]+)['\"][^>]*name=['\"]{name}['\"]", html)
    return m.group(1) if m else None


def setup_juice(creds: dict, suffix: str) -> dict:
    email = creds[f"JUICE_{suffix}_EMAIL"]
    password = creds[f"JUICE_{suffix}_PASSWORD"]
    identity = f"juice-{suffix.lower()}"
    with httpx.Client(base_url=JUICE, timeout=20) as c:
        r = c.post("/api/Users", json={
            "email": email, "password": password,
            "securityQuestionId": 1, "securityAnswer": "phase18lab",
        })
        registered = r.status_code in (200, 201) or "unique" in r.text.lower()
        r = c.post("/rest/user/login", json={"email": email, "password": password})
        if r.status_code != 200:
            return {"identity": identity, "registered_or_existing": registered, "login": r.status_code, "session_file": None}
        token = r.json().get("authentication", {}).get("token", "")
        who = c.get("/rest/user/whoami", headers={"Authorization": f"Bearer {token}"})
        headers = {"Authorization": f"Bearer {token}"}
        cookies = "; ".join(f"{k}={v}" for k, v in c.cookies.items())
        if cookies:
            headers["Cookie"] = cookies
        path = write_session(f"juice-{suffix.lower()}", identity, "user", headers)
        return {"identity": identity, "registered_or_existing": registered, "login": 200,
                "whoami_status": who.status_code, "session_file": str(path.relative_to(REPO))}


def setup_webgoat(creds: dict) -> dict:
    username = creds["WEBGOAT_A_USERNAME"]
    password = creds["WEBGOAT_A_PASSWORD"]
    with httpx.Client(base_url=WEBGOAT, timeout=20, follow_redirects=False) as c:
        c.get("/WebGoat/registration")
        r = c.post("/WebGoat/register.mvc", data={
            "username": username, "password": password,
            "matchingPassword": password, "agree": "agree",
        })
        registered = r.status_code in (302, 200)
        r = c.post("/WebGoat/login", data={"username": username, "password": password})
        login_ok = r.status_code == 302 and "welcome" in (r.headers.get("location") or "")
        if not login_ok:
            return {"identity": "webgoat-a", "registered_or_existing": registered, "login": r.status_code, "session_file": None}
        jsession = c.cookies.get("JSESSIONID", "")
        r = c.get("/WebGoat/start.mvc")
        path = write_session("webgoat-a", "webgoat-a", "user", {"Cookie": f"JSESSIONID={jsession}"})
        return {"identity": "webgoat-a", "registered_or_existing": registered, "login": 302,
                "start_status": r.status_code, "session_file": str(path.relative_to(REPO))}


def _dvwa_login(c: httpx.Client) -> bool:
    r = c.get("/login.php")
    tok = _token(r.text, "user_token")
    r = c.post("/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": tok})
    return r.status_code == 302 and "index" in (r.headers.get("location") or "")


def setup_dvwa() -> dict:
    with httpx.Client(base_url=DVWA, timeout=30, follow_redirects=False) as c:
        ok = _dvwa_login(c)
        db_created = False
        if not ok:
            r = c.get("/setup.php")
            tok = _token(r.text, "user_token")
            c.post("/setup.php", data={"create_db": "Create / Reset Database", "user_token": tok})
            db_created = True
            ok = _dvwa_login(c)
        if not ok:
            return {"identity": "dvwa-admin", "login_ok": False, "session_file": None}
        # Set security level to low (documented DVWA feature) via token flow.
        r = c.get("/security.php")
        tok = _token(r.text, "user_token")
        c.post("/security.php", data={"security": "low", "secForm": "Submit", "user_token": tok})
        cookies = "; ".join(f"{k}={v}" for k, v in c.cookies.items() if k in ("PHPSESSID", "security"))
        r = c.get("/index.php")
        path = write_session("dvwa-a", "dvwa-admin", "user", {"Cookie": cookies})
        return {"identity": "dvwa-admin", "login_ok": True, "db_created": db_created,
                "index_status": r.status_code, "security_cookie_low": "security=low" in cookies,
                "session_file": str(path.relative_to(REPO))}


def setup_crapi(creds: dict, suffix: str) -> dict:
    email = creds[f"CRAPI_{suffix}_EMAIL"]
    password = creds[f"CRAPI_{suffix}_PASSWORD"]
    identity = f"crapi-{suffix.lower()}"
    with httpx.Client(base_url=CRAPI, timeout=20, follow_redirects=False) as c:
        # crAPI enforces unique phone numbers per account.
        number = "9000000001" if suffix == "A" else "9000000002"
        r = c.post("/identity/api/auth/signup", json={
            "name": f"AI Look Phase18 {suffix}", "email": email,
            "number": number, "password": password,
        })
        registered = r.status_code == 200
        r = c.post("/identity/api/auth/login", json={"email": email, "password": password})
        if r.status_code != 200:
            return {"identity": identity, "registered_or_existing": registered, "login": r.status_code, "session_file": None}
        token = r.json().get("token", "")
        probe = c.get("/identity/api/v2/user/videos", headers={"Authorization": f"Bearer {token}"})
        path = write_session(f"crapi-{suffix.lower()}", identity, "user", {"Authorization": f"Bearer {token}"})
        return {"identity": identity, "registered_or_existing": registered, "login": 200,
                "videos_probe_status": probe.status_code, "session_file": str(path.relative_to(REPO))}


def main() -> int:
    creds = load_or_create_creds()
    results = {
        "juice_a": setup_juice(creds, "A"),
        "juice_b": setup_juice(creds, "B"),
        "webgoat_a": setup_webgoat(creds),
        "dvwa_a": setup_dvwa(),
        "crapi_a": setup_crapi(creds, "A"),
        "crapi_b": setup_crapi(creds, "B"),
    }
    print(json.dumps(results, indent=2))
    ok = all((v.get("session_file") for v in results.values()))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
