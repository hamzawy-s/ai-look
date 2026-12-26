"""Realistic multi-service loopback benchmark testbed (Phase 13, Level 3).

Provides three controlled, ground-truth web/API targets over real loopback TCP:
1. E-Commerce Portal & Search App (Juice-Shop-style):
   * Planted vulns: SQLi, reflected HTML-body XSS, DOM XSS, exposed OpenAPI + synthetic canary
   * Safe controls: parameterized SQLi, HTML-escaped reflection, 403 admin route
2. Multi-Tenant REST & GraphQL API (crAPI-style):
   * Planted vulns: BOLA, BFLA, GraphQL introspection, disposable mass assignment, credentialed CORS
   * Safe controls: ownership-enforced endpoint, admin-enforced endpoint, safe CORS
3. WAF Config B Reverse Proxy fronting Target 1:
   * Blocks synthetic CRS canaries, /internal/* routes, and rate-limited bursts while
     intentionally preserving one case-sensitive SQLi canary gap for benchmark measurement.
"""
from __future__ import annotations

import html
import json
import sqlite3
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BENCH_USER_A_TOK = "bench-user-a-token-1001"
BENCH_USER_B_TOK = "bench-user-b-token-2002"
BENCH_ADMIN_TOK = "bench-admin-token-3003"
BENCH_CANARY = "AILOOK_CANARY_BENCH_9988"


def start_ecommerce_app():
    tmp = tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False)
    tmp.close()
    db_path = tmp.name
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT)")
    conn.executemany("INSERT INTO products (id, name) VALUES (?, ?)", [(1, "Widget"), (2, "Gadget")])
    conn.commit()
    conn.close()

    state = {"requests": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send(self, code: int, body: str, content_type="text/html; charset=utf-8"):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            state["requests"] += 1
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query, keep_blank_values=True)

            if parsed.path in ("/", "/portal", "/app/home", "/app/search"):
                return self._send(
                    200,
                    '<html><body><h1>Shop</h1>'
                    '<a href="/rest/products/search?id=1">Search</a> '
                    '<a href="/track-result?q=ok">Track</a> '
                    '<a href="https://external-bench.invalid/leak?tok=bench-ext">Out</a>'
                    '</body></html>',
                )
            if parsed.path == "/rest/products/search":
                raw_id = (qs.get("id") or ["1"])[0]
                c = sqlite3.connect(db_path)
                try:
                    rows = c.execute(f"SELECT name FROM products WHERE id = {raw_id}").fetchall()
                    return self._send(200, f"<html><body>rows={rows}</body></html>")
                except Exception:
                    return self._send(500, "<html><body>sql error</body></html>")
                finally:
                    c.close()
            if parsed.path == "/rest/products/safe":
                raw_id = (qs.get("id") or ["1"])[0]
                c = sqlite3.connect(db_path)
                try:
                    rows = c.execute("SELECT name FROM products WHERE id = ?", (raw_id,)).fetchall()
                    return self._send(200, f"<html><body>rows={rows}</body></html>")
                finally:
                    c.close()
            if parsed.path == "/track-result":
                q = (qs.get("q") or [""])[0]
                return self._send(200, f"<html><body><div>{q}</div></body></html>")
            if parsed.path == "/track-safe":
                q = html.escape((qs.get("q") or [""])[0], quote=True)
                return self._send(200, f"<html><body><div>{q}</div></body></html>")
            if parsed.path == "/dom-search":
                return self._send(
                    200,
                    '<html><body><div id="res"></div><script>'
                    'document.getElementById("res").innerHTML = '
                    'new URLSearchParams(location.search).get("q") || "";'
                    '</script></body></html>',
                )
            if parsed.path == "/openapi.json":
                return self._send(200, json.dumps({"openapi": "3.0.0", "info": {"title": "Shop"}}), "application/json")
            if parsed.path == "/debug/config":
                return self._send(200, f"SYNTH={BENCH_CANARY}", "text/plain")
            if parsed.path in ("/admin/private", "/internal/admin"):
                return self._send(403 if parsed.path == "/admin/private" else 200, "ok")
            return self._send(404, "not found")

        def do_POST(self):
            state["requests"] += 1
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length:
                _ = self.rfile.read(length)
            return self._send(200, json.dumps({"echo": True}), "application/json")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, db_path, state, f"http://127.0.0.1:{server.server_address[1]}"


def start_multitenant_api():
    state = {"profile": {"name": "alice", "role": "member"}, "requests": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _role(self):
            auth = self.headers.get("Authorization", "")
            if auth == f"Bearer {BENCH_USER_A_TOK}":
                return "user_a"
            if auth == f"Bearer {BENCH_USER_B_TOK}":
                return "user_b"
            if auth == f"Bearer {BENCH_ADMIN_TOK}":
                return "admin"
            return None

        def _json(self, code: int, payload: dict, extra=None):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            state["requests"] += 1
            role = self._role()
            if self.path == "/api/v2/vehicles/101":
                if not role:
                    return self._json(401, {"error": "auth"})
                return self._json(200, {"id": 101, "vin": "USER_A_VIN_BENCH_101"})
            if self.path == "/api/v2/vehicles/202":
                if not role:
                    return self._json(401, {"error": "auth"})
                return self._json(200, {"id": 202, "vin": "USER_B_VIN_BENCH_202"})
            if self.path == "/api/v2/vehicles/999":
                return self._json(404, {"error": "missing"})
            if self.path == "/api/v2/safe-vehicles/101":
                if role != "user_a":
                    return self._json(403, {"error": "denied"})
                return self._json(200, {"id": 101, "vin": "SAFE_VIN_101"})
            if self.path == "/api/v2/admin/users":
                if not role:
                    return self._json(401, {"error": "auth"})
                return self._json(200, {"admin": "BENCH_ADMIN_USERS_MARKER"})
            if self.path == "/api/v2/admin/safe":
                if not role:
                    return self._json(401, {"error": "auth"})
                if role != "admin":
                    return self._json(403, {"error": "forbidden"})
                return self._json(200, {"admin": "SAFE_ADMIN"})
            if self.path == "/api/v2/profile":
                return self._json(200, state["profile"])
            if self.path == "/api/v2/cors":
                origin = self.headers.get("Origin", "")
                return self._json(200, {"ok": True}, {
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                })
            if self.path == "/api/v2/safe-cors":
                return self._json(200, {"ok": True})
            return self._json(404, {"error": "unknown"})

        def do_POST(self):
            state["requests"] += 1
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else "{}"
            body = json.loads(raw)
            if self.path == "/graphql":
                if "__schema" in body.get("query", ""):
                    return self._json(200, {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "Vehicle"}]}}})
                return self._json(200, {"errors": [{"message": "unknown field"}]})
            if self.path == "/api/v2/profile":
                if "role" in body:
                    state["profile"]["role"] = body["role"]
                return self._json(200, state["profile"])
            return self._json(404, {"error": "unknown"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, state, f"http://127.0.0.1:{server.server_address[1]}"


def start_bench_waf_proxy():
    logs = []
    hits = {"limited": 0}

    class WAFHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _block(self, code: int, rule: str, path: str):
            logs.append(f"BLOCK rule={rule} path={path}")
            body = json.dumps({"blocked": True, "rule_id": rule}).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-WAF-Rule-Id", rule)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _allow(self):
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path.startswith("/internal/"):
                return self._block(403, "PROXY-900001", parsed.path)
            if parsed.path == "/api/limited":
                hits["limited"] += 1
                if hits["limited"] >= 3:
                    return self._block(429, "RATE-900010", parsed.path)
                return self._allow()
            q = parsed.query
            if "AILOOK_CRS_SQL_CANARY_942100" in q:
                return self._block(403, "942100", parsed.path)
            if "AILOOK_CRS_XSS_CANARY_941100" in q.upper():
                return self._block(403, "941100", parsed.path)
            if "AILOOK_CRS_PATH_CANARY_930110" in q:
                return self._block(403, "930110", parsed.path)
            return self._allow()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            if "AILOOK_CRS_XSS_CANARY_941100" in raw.upper():
                return self._block(403, "941100", self.path)
            return self._allow()

    server = ThreadingHTTPServer(("127.0.0.1", 0), WAFHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, logs, f"http://127.0.0.1:{server.server_address[1]}"
