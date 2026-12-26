"""Phase 17 end-to-end CLI pipeline, retest wiring, and source-hints tests.

Uses an in-process loopback ThreadingHTTPServer with pure-Python simulation
(ZERO subprocess/OS shell execution inside the test fixture) and runs the real
``main.py assess`` and ``main.py retest`` CLI subprocesses with real headless
Chromium for reflected XSS verification.
"""
from __future__ import annotations

import html
import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Tuple
from urllib.parse import parse_qs, urlsplit

_REPO_ROOT = Path(__file__).resolve().parent.parent
_MAIN_PY = _REPO_ROOT / "main.py"
_CANARY_SECRET = "AILOOK_CANARY_PHASE17_SECRET99"
_PRINTF_SIM_RE = re.compile(r';\s*printf\s+"%s%s"\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_]+)"')


def _start_mutable_portal() -> Tuple[ThreadingHTTPServer, threading.Thread, Dict[str, bool], str]:
    state: Dict[str, bool] = {"remediated": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt, *_args):
            return

        def _send(self, code: int, body: str, content_type: str = "text/html; charset=utf-8", extra_headers=None):
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            if state["remediated"]:
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            parts = urlsplit(self.path)
            path = parts.path
            qs = parse_qs(parts.query, keep_blank_values=True)
            remediated = state["remediated"]

            if path == "/portal":
                html_doc = (
                    "<html><body><h1>Lab Portal</h1>"
                    '<a href="/search?id=1">Search</a>'
                    '<a href="/safe-search?id=1">Safe Search</a>'
                    '<a href="/track?q=hello">Track</a>'
                    '<a href="/go?next=/home">Go</a>'
                    '<a href="/cmd?host=127.0.0.1">Diag</a>'
                    '<a href="/safe-cmd?host=127.0.0.1">Safe Diag</a>'
                    '<a href="/api/cors">CORS</a>'
                    '<a href="/graphql">GraphQL</a>'
                    "</body></html>"
                )
                return self._send(200, html_doc)

            if path == "/search":
                val = (qs.get("id") or ["1"])[0]
                if remediated:
                    return self._send(200, "<html><body>Product Alpha (safe)</body></html>")
                if "1=2" in val or "'1'='2" in val:
                    return self._send(200, "<html><body>No results</body></html>")
                return self._send(200, "<html><body>Product Alpha</body></html>")

            if path == "/safe-search":
                return self._send(200, "<html><body>Safe catalog listing</body></html>")

            if path == "/track":
                val = (qs.get("q") or [""])[0]
                rendered = html.escape(val, quote=True) if remediated else val
                return self._send(200, f"<html><body>Results for: {rendered}</body></html>")

            if path == "/go":
                target = (qs.get("next") or ["/home"])[0]
                if remediated:
                    if target.startswith("/") and not target.startswith("//"):
                        return self._send(302, "", extra_headers={"Location": target})
                    return self._send(400, "<html><body>Invalid redirect target</body></html>")
                if target.startswith(("http://", "https://", "/")):
                    return self._send(302, "", extra_headers={"Location": target})
                return self._send(400, "<html><body>Invalid redirect target</body></html>")

            if path == "/cmd":
                host = (qs.get("host") or ["127.0.0.1"])[0]
                if remediated:
                    return self._send(200, "<html><body>Invalid host format</body></html>")
                m = _PRINTF_SIM_RE.search(host)
                if m:
                    # Pure-Python simulation of split-nonce printf output; zero OS shell execution.
                    return self._send(200, f"PING 127.0.0.1 OK\n{m.group(1)}{m.group(2)}\n", content_type="text/plain; charset=utf-8")
                return self._send(200, "PING 127.0.0.1 OK\n", content_type="text/plain; charset=utf-8")

            if path == "/safe-cmd":
                host = (qs.get("host") or ["127.0.0.1"])[0]
                return self._send(200, f"<html><body>Echo: {html.escape(host, quote=True)}</body></html>")

            if path == "/api/cors":
                origin = self.headers.get("Origin")
                headers = {}
                if not remediated and origin:
                    headers["Access-Control-Allow-Origin"] = origin
                    headers["Access-Control-Allow-Credentials"] = "true"
                return self._send(200, json.dumps({"ok": True}), content_type="application/json", extra_headers=headers)

            if path == "/debug/config":
                if remediated:
                    return self._send(404, "Not Found", content_type="text/plain")
                return self._send(200, f"env=lab\napi_token={_CANARY_SECRET}\n", content_type="text/plain")

            return self._send(404, "Not Found", content_type="text/plain")

        def do_POST(self):
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
            if parts.path == "/graphql":
                if state["remediated"]:
                    return self._send(200, json.dumps({"errors": [{"message": "Introspection disabled"}]}), content_type="application/json")
                if "__schema" in raw_body:
                    return self._send(200, json.dumps({"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}), content_type="application/json")
                return self._send(200, json.dumps({"errors": [{"message": "Cannot query field"}]}), content_type="application/json")
            return self._send(404, "Not Found", content_type="text/plain")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, state, f"http://127.0.0.1:{srv.server_address[1]}"


def test_cli_full_pipeline_assess_and_retest_lifecycle(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    srv, thread, state, base_url = _start_mutable_portal()
    try:
        port = srv.server_address[1]
        scope_file = tmp_path / "scope.json"
        scope_file.write_text(json.dumps({
            "allowed_hosts": ["127.0.0.1"],
            "allowed_schemes": ["http"],
            "allowed_ports": [port],
            "allowed_path_prefixes": ["/"],
            "allowed_methods": ["GET", "POST"],
            "allowed_assessment_types": ["WEB", "API", "EXPOSURE", "LAB_FIXTURE"],
            "max_requests_budget": 300,
            "max_concurrency": 3,
        }), encoding="utf-8")

        db_path = tmp_path / "p17.sqlite"
        out_json = tmp_path / "assess.json"
        out_csv = tmp_path / "assess.csv"
        out_sarif = tmp_path / "assess.sarif.json"

        assess_proc = subprocess.run(
            [
                sys.executable, str(_MAIN_PY),
                "assess",
                "--scope-file", str(scope_file),
                "--target", f"{base_url}/portal",
                "--project-id", "p17-e2e",
                "--db-path", str(db_path),
                "--output-json", str(out_json),
                "--output-csv", str(out_csv),
                "--output-sarif", str(out_sarif),
                "--check-exposures",
                "--enable-lab-fixtures",
                "--allow-private-ips",
                "--max-cycles", "4",
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert assess_proc.returncode == 0, f"stderr:\n{assess_proc.stderr}\nstdout:\n{assess_proc.stdout}"
        summary = json.loads(assess_proc.stdout.strip().splitlines()[-1])
        # 25 since Phase 19 (governed external.nuclei.observe added; was 24 in Phase 17).
        assert summary["tools_registered"] == 25
        assert summary["planner_cycles"] >= 2
        assert summary["worker_traces"] >= 5
        assert summary["requests_used"] > 0

        json_text = out_json.read_text(encoding="utf-8")
        csv_text = out_csv.read_text(encoding="utf-8")
        sarif_text = out_sarif.read_text(encoding="utf-8")
        for blob_name, blob in (("stdout", assess_proc.stdout), ("json", json_text), ("csv", csv_text), ("sarif", sarif_text)):
            assert _CANARY_SECRET not in blob, f"Raw canary leaked in {blob_name}"

        report = json.loads(json_text)
        findings = report.get("findings") or []
        present = [f for f in findings if f.get("observation_status") == "PRESENT"]
        present_types = {f["type"] for f in present}
        expected = {
            "SQL_INJECTION",
            "XSS",
            "OPEN_REDIRECT",
            "COMMAND_INJECTION",
            "CORS_MISCONFIGURATION",
            "GRAPHQL_INTROSPECTION_EXPOSED",
            "EXPOSED_SYNTHETIC_CREDENTIAL",
        }
        assert expected.issubset(present_types), f"Missing finding types: {expected - present_types}; got {sorted(present_types)}"
        assert not any(
            ("/safe-search" in (f.get("target") or "") or "/safe-cmd" in (f.get("target") or ""))
            and f.get("type") != "SECURITY_MISCONFIGURATION"
            for f in present
        ), f"False positive on safe negative control: {present}"

        sarif = json.loads(sarif_text)
        assert sarif["version"] == "2.1.0"
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        assert "AILOOK-COMMAND_INJECTION" in rule_ids
        assert "AILOOK-OPEN_REDIRECT" in rule_ids

        # Flip fixture to remediated state and run real CLI retest runners.
        state["remediated"] = True
        retest_json = tmp_path / "retest.json"
        retest_csv = tmp_path / "retest.csv"
        retest_sarif = tmp_path / "retest.sarif.json"
        retest_proc = subprocess.run(
            [
                sys.executable, str(_MAIN_PY),
                "retest",
                "--scope-file", str(scope_file),
                "--target", f"{base_url}/portal",
                "--project-id", "p17-e2e",
                "--db-path", str(db_path),
                "--enable-lab-fixtures",
                "--allow-private-ips",
                "--output-json", str(retest_json),
                "--output-csv", str(retest_csv),
                "--output-sarif", str(retest_sarif),
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert retest_proc.returncode == 0, f"stderr:\n{retest_proc.stderr}\nstdout:\n{retest_proc.stdout}"
        retest_summary = json.loads(retest_proc.stdout.strip().splitlines()[-1])
        print(f"PHASE17_ASSESS_SUMMARY={json.dumps(summary)}")
        print(f"PHASE17_RETEST_SUMMARY={json.dumps(retest_summary)}")
        assert retest_summary["present"] == 0, f"Expected all findings fixed after remediation: {retest_summary}"
        assert retest_summary["fixed"] >= 7, f"Expected >= 7 fixed findings: {retest_summary}"

        retest_findings = json.loads(retest_json.read_text(encoding="utf-8"))
        assert isinstance(retest_findings, list)
        assert all(f["status"] == "FIXED" and f["observation_status"] == "ABSENT" for f in retest_findings)
        retest_sarif_data = json.loads(retest_sarif.read_text(encoding="utf-8"))
        assert retest_sarif_data["version"] == "2.1.0"
        assert len(retest_sarif_data["runs"][0]["results"]) == 0
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def test_cli_source_hints_sarif_seeding_never_promotes_unverified(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    srv, thread, _state, base_url = _start_mutable_portal()
    try:
        port = srv.server_address[1]
        scope_file = tmp_path / "scope.json"
        scope_file.write_text(json.dumps({
            "allowed_hosts": ["127.0.0.1"],
            "allowed_schemes": ["http"],
            "allowed_ports": [port],
            "allowed_path_prefixes": ["/"],
            "allowed_methods": ["GET", "POST"],
            "allowed_assessment_types": ["WEB"],
            "max_requests_budget": 100,
        }), encoding="utf-8")
        hints_file = tmp_path / "adapter1-hints.sarif.json"
        hints_file.write_text(json.dumps({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Adapter1-SAST"}},
                "results": [
                    {
                        "ruleId": "SSTI_RULE_001",
                        "message": {"text": "Possible template expression sink"},
                        "properties": {"route": "/safe-search", "parameter": "id", "method": "GET", "vuln_class": "SSTI"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/views.py"}, "region": {"startLine": 42}}}],
                    },
                    {
                        "ruleId": "OOS_RULE_002",
                        "message": {"text": "Should be ignored as out-of-scope"},
                        "properties": {"route": "http://evil.example/x", "method": "GET", "vuln_class": "SQL_INJECTION"},
                    },
                ],
            }],
        }), encoding="utf-8")

        out_json = tmp_path / "hints_out.json"
        out_sarif = tmp_path / "hints_out.sarif.json"
        proc = subprocess.run(
            [
                sys.executable, str(_MAIN_PY),
                "assess",
                "--scope-file", str(scope_file),
                "--target", f"{base_url}/safe-search",
                "--project-id", "p17-hints",
                "--db-path", str(tmp_path / "hints.sqlite"),
                "--source-hints", str(hints_file),
                "--output-json", str(out_json),
                "--output-sarif", str(out_sarif),
                "--allow-private-ips",
                "--max-cycles", "2",
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
        data = json.loads(out_json.read_text(encoding="utf-8"))
        present_types = {f["type"] for f in (data.get("findings") or []) if f.get("observation_status") == "PRESENT"}
        assert "SSTI" not in present_types
        assert "SQL_INJECTION" not in present_types
        ledger = data.get("exploration_ledger") or {}
        assert ledger.get("nodes_by_kind", {}).get("HYPOTHESIS", 0) >= 1
        assert any(
            n.get("kind") == "HYPOTHESIS" and "SSTI_RULE_001" in str(n.get("title", ""))
            for n in ledger.get("nodes", [])
        )
        assert not any("evil.example" in str(a.get("display_name", "")) for a in (data.get("assets") or []))
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
