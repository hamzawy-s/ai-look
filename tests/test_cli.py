"""Zero-skip end-to-end tests for the unified offline ai-look administrative CLI."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from ailook_cli.cli import main as cli_main


def _run(args: list[str], capsys) -> tuple[int, str]:
    rc = cli_main(args)
    out = capsys.readouterr()
    return rc, out.out + out.err


def test_cli_full_offline_workflow_and_rbac(tmp_path: Path, capsys):
    db = str(tmp_path / "cli_test.db")
    base = ["--db-path", db, "--workspace", "ws-cli", "--json"]

    # 1. Status & config validation
    rc, out = _run([*base, "status"], capsys)
    assert rc == 0
    st = json.loads(out)
    assert st["network_operations_enabled"] is False
    assert st["components"]["adapter3"]["state"] == "frozen_out_of_scope"
    assert st["components"]["adapter1"]["sandbox"] == "unavailable"

    cfg_path = Path(__file__).resolve().parent.parent / "config.yaml"
    rc, out = _run([*base, "validate-config", str(cfg_path)], capsys)
    assert rc == 0 and json.loads(out)["valid"] is True

    # 2. RBAC: viewer cannot create scope or run replay
    rc_deny, err_deny = _run(
        ["--db-path", db, "--workspace", "ws-cli", "--role", "viewer", "scope", "create",
         "--scope-id", "sc-denied", "--name", "No", "--owner", "X", "--auth-ref", "REF-1"],
        capsys,
    )
    assert rc_deny == 3 and "PERMISSION_DENIED" in err_deny

    # 3. Scope create + show + history
    rc, out = _run(
        [*base, "scope", "create", "--scope-id", "sc-cli-1", "--name", "CLI Demo Scope",
         "--owner", "AppSec", "--auth-ref", "AUTH-CLI-1", "--target", "app.local", "--exclude", "/logout"],
        capsys,
    )
    assert rc == 0
    sc = json.loads(out)
    assert sc["activates_network_operations"] is False and sc["authorization_status"] == "ACTIVE"

    # 4. Session create + list + show + scope show by session ID
    rc, out = _run(
        [*base, "session", "create", "--session-id", "sess-cli-1", "--project-id", "proj-cli",
         "--name", "CLI Session", "--scope-id", "sc-cli-1"],
        capsys,
    )
    assert rc == 0
    rc, out = _run([*base, "scope", "show", "sess-cli-1"], capsys)
    assert rc == 0 and json.loads(out)["scope_id"] == "sc-cli-1"
    rc, out = _run([*base, "scope", "history", "sc-cli-1"], capsys)
    assert rc == 0 and len(json.loads(out)) == 1

    # 5. Replay list + run Adapter 1 static & Core lifecycle fixtures offline
    rc, out = _run([*base, "replay", "list"], capsys)
    assert rc == 0 and len(json.loads(out)) == 3
    rc, out = _run([*base, "replay", "fixture-adapter1-static", "--session-id", "sess-cli-1"], capsys)
    assert rc == 0 and json.loads(out)["network_used"] is False
    rc, out = _run([*base, "replay", "fixture-core-lifecycle", "--session-id", "sess-cli-1"], capsys)
    assert rc == 0

    # 6. Findings list (filtered) + show (provenance & lifecycle)
    rc, out = _run([*base, "findings", "list", "sess-cli-1", "--severity", "HIGH"], capsys)
    assert rc == 0
    flist = json.loads(out)
    assert len(flist) >= 1
    fid = flist[0]["finding_id"]
    rc, out = _run([*base, "findings", "show", "sess-cli-1", fid], capsys)
    assert rc == 0
    fdet = json.loads(out)
    assert fdet["ai_advisory_only"] is True and len(fdet["lifecycle_history"]) >= 1

    # 7. Report export (JSON, Markdown, HTML AR, SARIF)
    for fmt, lang in (("json", "en"), ("markdown", "en"), ("html", "ar"), ("sarif", "en")):
        out_file = tmp_path / f"rep_{fmt}_{lang}.out"
        rc, out = _run([*base, "report", "export", "sess-cli-1", "--format", fmt, "--language", lang, "--output", str(out_file)], capsys)
        assert rc == 0 and out_file.is_file() and out_file.stat().st_size > 0
        if fmt == "html" and lang == "ar":
            assert "dir='rtl'" in out_file.read_text(encoding="utf-8")

    # 8. Audit & AI commands (secret-free)
    rc, out = _run([*base, "audit", "sess-cli-1"], capsys)
    assert rc == 0 and len(json.loads(out)) >= 3
    for sub_cmd in ("status", "providers", "evaluations"):
        rc, out = _run([*base, "ai", sub_cmd], capsys)
        assert rc == 0
        assert "sk-or-v1-" not in out

    # 9. main.py routing works cleanly via subprocess
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parent.parent / "main.py"), "--db-path", db, "--json", "status"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["cli_mode"] == "offline_administrative_only"


def test_cli_help_version_and_distinction():
    root = Path(__file__).resolve().parent.parent
    help_proc = subprocess.run(
        [sys.executable, "-m", "ailook_cli", "--help"],
        capture_output=True,
        text=True,
        cwd=root,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "Administrative" in help_proc.stdout
    assert "Offline synthetic fixture replay" in help_proc.stdout
    assert "NOT live security assessment" in help_proc.stdout
    assert "Exit codes:" in help_proc.stdout

    ver_proc = subprocess.run(
        [sys.executable, "-m", "ailook_cli", "--version"],
        capture_output=True,
        text=True,
        cwd=root,
        check=False,
    )
    assert ver_proc.returncode == 0
    assert "ai-look 1.0.0" in ver_proc.stdout


def test_cli_exit_codes_and_workspace_isolation(tmp_path: Path, capsys):
    db = str(tmp_path / "cli_codes.db")
    ws_a = ["--db-path", db, "--workspace", "ws-a", "--json"]
    ws_b = ["--db-path", db, "--workspace", "ws-b", "--json"]

    # Exit 2: invalid config file
    bad_cfg = tmp_path / "bad_config.yaml"
    bad_cfg.write_text("ai:\n  api_key: should-not-be-here\n", encoding="utf-8")
    rc, _ = _run([*ws_a, "validate-config", str(bad_cfg)], capsys)
    assert rc == 2

    # Exit 2: replay missing --session-id
    rc, err = _run([*ws_a, "replay", "fixture-adapter1-static"], capsys)
    assert rc == 2 and "VALIDATION_ERROR" in err

    # Exit 2: invalid ISO timestamp on scope create
    rc, err = _run(
        [*ws_a, "scope", "create", "--scope-id", "sc-bad-date", "--name", "Bad Date",
         "--owner", "Sec", "--auth-ref", "AUTH-BAD", "--valid-until", "not-a-date"],
        capsys,
    )
    assert rc == 2 and "VALIDATION_ERROR" in err

    # Create expired scope -> Exit 4 on session create without override
    rc, _ = _run(
        [*ws_a, "scope", "create", "--scope-id", "sc-exp", "--name", "Expired Scope",
         "--owner", "Sec", "--auth-ref", "AUTH-EXP",
         "--valid-from", "2020-01-01T00:00:00Z", "--valid-until", "2020-01-02T00:00:00Z"],
        capsys,
    )
    assert rc == 0
    rc, err = _run(
        [*ws_a, "session", "create", "--project-id", "p1", "--name", "Blocked", "--scope-id", "sc-exp"],
        capsys,
    )
    assert rc == 4 and "SCOPE_EXPIRED" in err

    # Create active scope + session in ws-a; verify ws-b isolation and Exit 5
    rc, _ = _run(
        [*ws_a, "scope", "create", "--scope-id", "sc-a", "--name", "Scope A",
         "--owner", "Sec", "--auth-ref", "AUTH-A"],
        capsys,
    )
    assert rc == 0
    rc, _ = _run(
        [*ws_a, "session", "create", "--session-id", "sess-a", "--project-id", "p-a",
         "--name", "Sess A", "--scope-id", "sc-a"],
        capsys,
    )
    assert rc == 0

    # Cross-workspace isolation -> Exit 5
    rc, err = _run([*ws_b, "scope", "show", "sc-a"], capsys)
    assert rc == 5 and "NOT_FOUND" in err
    rc, err = _run([*ws_b, "session", "show", "sess-a"], capsys)
    assert rc == 5 and "NOT_FOUND" in err
    rc, err = _run([*ws_a, "findings", "show", "sess-a", "missing-finding-id"], capsys)
    assert rc == 5 and "NOT_FOUND" in err

    # Exit 2: unknown fixture ID on valid session
    rc, err = _run([*ws_a, "replay", "fixture-does-not-exist", "--session-id", "sess-a"], capsys)
    assert rc == 2 and "VALIDATION_ERROR" in err

    # Human-readable titles include workspace identifier
    rc, out = _run(["--db-path", db, "--workspace", "ws-a", "scopes".replace("scopes", "scope"), "list"], capsys)
    assert rc == 0 and "workspace=ws-a" in out
