"""Zero-skip tests for canonical Adapter 1 SAST, SCA, Sandbox, SARIF, and Bridge."""
from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from adapters.adapter1.bridge import (
    adapter1_status,
    analyze_zip_archive,
    findings_to_sarif,
    findings_to_source_hints,
)
from adapters.adapter1.deps import (
    Advisory,
    DependencyAdapter,
    KnowledgeOSVProvider,
    LocalAdvisoryProvider,
)
from adapters.adapter1.sandbox import DockerSandbox
from adapters.adapter1.sast import SASTAdapter, SemgrepEngine
from adapters.adapter2.source_hints import SourceHintBundle
from core_engine import DeduplicationEngine, FindingStatus


def _write_zip(path: Path, files: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return path


def test_python_ast_rules_redaction_and_safe_twins(tmp_path: Path):
    vuln = tmp_path / "vuln.py"
    vuln.write_text(
        "import os, pickle, yaml, hashlib, requests\n"
        "from flask import request\n"
        "api_key = 'super-secret-value-12345'\n"
        "def f(cur):\n"
        "    u = request.args.get('q')\n"
        "    cur.execute(f'SELECT * FROM t WHERE name={u}')\n"
        "    os.system('echo ' + u)\n"
        "    eval(u)\n"
        "    pickle.loads(u)\n"
        "    yaml.load(u)\n"
        "    open('/var/data/' + u)\n"
        "    requests.get(u)\n"
        "    hashlib.md5(b'x')\n"
        "    cur.execute(f'SELECT * FROM u WHERE x={u}')\n",
        encoding="utf-8",
    )
    safe = tmp_path / "safe.py"
    safe.write_text(
        "import subprocess, yaml, hashlib\n"
        "def g(cur):\n"
        "    cur.execute('SELECT * FROM t WHERE id=?', (1,))\n"
        "    subprocess.run(['echo', 'ok'], shell=False)\n"
        "    yaml.safe_load('a: 1')\n"
        "    hashlib.md5(b'x', usedforsecurity=False)\n"
        "    password = 'changeme'\n",
        encoding="utf-8",
    )

    res = SASTAdapter().scan_path(tmp_path)
    rule_ids = [f.type for f in res.findings]
    for expected in (
        "SAST-HARDCODED-SECRET",
        "SAST-SQL-INJECTION",
        "SAST-COMMAND-INJECTION",
        "SAST-CODE-INJECTION",
        "SAST-UNSAFE-DESERIALIZATION",
        "SAST-PATH-TRAVERSAL",
        "SAST-SSRF",
        "SAST-WEAK-HASH",
    ):
        assert expected in rule_ids, f"Missing {expected}"

    # No false positives on safe twins
    assert all(f.target == "vuln.py" for f in res.findings)
    # Secret literal MUST be redacted
    joined = "\n".join(ev for f in res.findings for ev in f.evidence)
    assert "super-secret-value-12345" not in joined
    assert "<redacted>" in joined
    # Every SAST finding MUST be OPEN + human review
    for f in res.findings:
        assert f.status == FindingStatus.OPEN
        assert f.requires_human_review is True
        assert f.method == "SAST"
        assert f.source == "SAST"
    # Two SQLi findings in same file MUST stay distinct
    sqli = [f for f in res.findings if f.type == "SAST-SQL-INJECTION"]
    assert len(sqli) == 2
    dedup = DeduplicationEngine()
    assert dedup.generate_fingerprint(sqli[0]) != dedup.generate_fingerprint(sqli[1])


def test_fingerprints_invariant_across_temp_workspaces(tmp_path: Path):
    code = {"src/app.py": "from flask import request\ndef f():\n    eval(request.args.get('expr'))\n"}
    z1 = _write_zip(tmp_path / "one.zip", code)
    z2 = _write_zip(tmp_path / "two.zip", code)
    r1 = analyze_zip_archive(z1, temp_root=tmp_path / "root_alpha", modes=("sast",))
    r2 = analyze_zip_archive(z2, temp_root=tmp_path / "root_beta", modes=("sast",))
    fp1 = [f.fingerprint for f in r1["findings"]]
    fp2 = [f.fingerprint for f in r2["findings"]]
    assert len(fp1) == 1
    assert fp1 == fp2
    assert r1["findings"][0].target == "src/app.py"


def test_js_and_php_bounded_checks_and_semgrep_mock(tmp_path: Path):
    (tmp_path / "app.js").write_text("eval(userInput);\n", encoding="utf-8")
    (tmp_path / "index.php").write_text("<?php system('ls ' . $_GET['d']);\n", encoding="utf-8")
    res = SASTAdapter().scan_path(tmp_path)
    types = {f.type for f in res.findings}
    assert "SAST-JS-EVAL" in types
    assert "SAST-PHP-CMDI" in types

    # Missing semgrep binary fails explicitly
    eng_missing = SemgrepEngine(executable=None)
    with patch("adapters.adapter1.sast.shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="semgrep_binary_unavailable"):
            eng_missing.scan_root(tmp_path)

    # Mocked semgrep subprocess asserts --metrics=off and relative paths
    fake_out = json.dumps({
        "results": [{
            "check_id": "custom.php.sqli",
            "path": str(tmp_path / "index.php"),
            "start": {"line": 1},
            "extra": {
                "severity": "ERROR",
                "message": "Dynamic SQL",
                "lines": "mysqli_query($c, $q);",
                "metadata": {"cwe": ["CWE-89: SQL Injection"]},
            },
        }]
    })
    eng = SemgrepEngine(executable="/usr/bin/semgrep", timeout_seconds=30)
    with patch("adapters.adapter1.sast.subprocess.run") as mock_run:
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout=fake_out, stderr="")
        found = eng.scan_root(tmp_path)
    called_cmd = mock_run.call_args.args[0]
    assert "--metrics=off" in called_cmd
    assert mock_run.call_args.kwargs["timeout"] == 30
    assert len(found) == 1
    assert found[0].target == "index.php"
    assert found[0].cwe_id == "CWE-89"
    assert found[0].status == FindingStatus.OPEN
    assert found[0].requires_human_review is True


def test_sca_all_ecosystems_and_knowledge_osv_provider(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["flask==2.0.1"]\n', encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"lodash": "^4.17.15"}}), encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/minimist": {"version": "1.2.5"}}}), encoding="utf-8"
    )
    (tmp_path / "composer.json").write_text(
        json.dumps({"require": {"php": ">=8.1", "symfony/http-kernel": "5.4.0"}}), encoding="utf-8"
    )
    (tmp_path / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "twig/twig", "version": "v3.0.0"}]}), encoding="utf-8"
    )

    provider = LocalAdvisoryProvider([
        Advisory("pypi", "requests", "<2.20.0", "2.20.0", "PYSEC-1", "CVE-2018-18074", "CWE-200", "HIGH"),
        Advisory("pypi", "flask", "<2.1.0", "2.1.0", "GHSA-1", "CVE-2023-30861", "CWE-539", "HIGH"),
        Advisory("npm", "lodash", "<4.17.21", "4.17.21", "GHSA-2", "CVE-2021-23337", "CWE-94", "HIGH"),
        Advisory("npm", "minimist", "<1.2.6", "1.2.6", "GHSA-3", "CVE-2021-44906", "CWE-1321", "CRITICAL"),
        Advisory("packagist", "twig/twig", "<3.4.3", "3.4.3", "GHSA-4", "CVE-2022-39261", "CWE-94", "HIGH"),
    ])
    res = DependencyAdapter(provider=provider).scan_path(tmp_path)
    assert res.manifests_scanned == 6
    assert len(res.findings) == 5
    for f in res.findings:
        assert f.status == FindingStatus.OPEN
        assert f.requires_human_review is True
        assert f.method == "SCA"
        assert f.source == "SCA"

    # Reuse existing KnowledgeService.lookup_osv contract (mocked, no network)
    fake_ks = MagicMock()
    fake_ks.lookup_osv.return_value = {
        "available": True,
        "facts": {
            "vulnerabilities": [{
                "id": "GHSA-test-osv",
                "aliases": ["CVE-2024-0001"],
                "summary": "Mocked OSV hit",
            }]
        },
    }
    res_osv = DependencyAdapter(provider=KnowledgeOSVProvider(fake_ks)).scan_path(tmp_path / "requirements.txt")
    assert len(res_osv.findings) == 1
    assert "GHSA-test-osv" in res_osv.findings[0].parameter
    assert res_osv.findings[0].status == FindingStatus.OPEN
    fake_ks.lookup_osv.assert_called_once()


def test_sarif_round_trip_source_hints_and_sandbox_status(tmp_path: Path):
    z = _write_zip(tmp_path / "app.zip", {"src/api.py": "import pickle\ndef load(x):\n    return pickle.loads(x)\n"})
    out = analyze_zip_archive(z, temp_root=tmp_path / "ws", modes=("sast",), include_sarif=True)
    sarif = out["sarif"]
    assert sarif["version"] == "2.1.0"
    bundle = SourceHintBundle.from_sarif(sarif)
    assert len(bundle.hints) == 1
    assert bundle.hints[0].source_file == "src/api.py"
    hints2 = findings_to_source_hints(out["findings"])
    assert len(hints2.hints) == 1
    assert out["provenance"]["authoritative_confirmation"] is False

    sb = DockerSandbox()
    assert sb.status()["available"] is False
    assert sb.status()["docker_lab_modified"] is False
    st = adapter1_status()
    assert st["sandbox"]["available"] is False
    assert st["authority_contract"]["default_finding_status"] == "OPEN"


def test_adapter1_package_exports_and_status_governance():
    import adapters.adapter1 as a1

    assert a1.ADAPTER1_VERSION == "1.0.0"
    assert a1.ADAPTER1_STATUS_SCHEMA_VERSION == "adapter1.status.v1"
    st = a1.adapter1_status()
    assert st["schema_version"] == "adapter1.status.v1"
    assert st["version"] == "1.0.0"
    assert st["acceptance_status"] == "ACCEPTED_WITH_LIMITATIONS"
    assert st["component_states"]["archive_upload"] == "implemented_verified"
    assert st["component_states"]["sast_python_ast"] == "implemented_verified"
    assert st["component_states"]["sast_js_ts_php"] == "partially_implemented"
    assert st["component_states"]["sast_semgrep_optional"] == "partially_implemented"
    assert st["component_states"]["sca_pypi_npm_packagist"] == "implemented_verified"
    assert st["component_states"]["sca_other_ecosystems"] == "unavailable"
    assert st["component_states"]["sarif_source_hints"] == "implemented_verified"
    assert st["component_states"]["sandbox"] == "deferred"
    # API limits in status match single-source constants enforced by api/app.py & api/service.py
    assert st["api_limits"]["max_upload_bytes"] == a1.ADAPTER1_MAX_UPLOAD_BYTES
    assert st["api_limits"]["max_files"] == a1.ADAPTER1_API_LIMITS.max_files
    assert st["api_limits"]["max_file_bytes"] == a1.ADAPTER1_API_LIMITS.max_file_bytes
    assert st["api_limits"]["max_total_bytes"] == a1.ADAPTER1_API_LIMITS.max_total_bytes
    assert st["dependencies"]["python_required"] == ">=3.10"
    assert st["dependencies"]["optional_requirements_file"] == "requirements-adapter1.txt"
    assert st["dependencies"]["optional_external_tools"][0]["enabled_by_default"] is False
    assert st["documentation"]["completion_audit"] == "docs/adapter1-completion-audit.md"


@pytest.mark.asyncio
async def test_adapter1_fastapi_endpoints_csrf_limits_and_cleanup(tmp_path: Path):
    import httpx
    from api.app import create_app

    app = create_app(
        db_path=str(tmp_path / "a1.db"),
        workspace_root=tmp_path,
        serve_frontend=False,
        allow_test_host=True,
    )
    csrf = {"X-AILook-Client": "web-console", "Content-Type": "application/zip"}
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8420"
        ) as client:
            # 1. Status endpoint truthful and secret-free
            st = await client.get("/api/v1/adapter1/status")
            assert st.status_code == 200
            body = st.json()
            assert body["state"] == "ready"
            assert body["acceptance_status"] == "ACCEPTED_WITH_LIMITATIONS"
            assert body["sandbox"]["available"] is False
            assert body["authority_contract"]["authoritative_confirmation"] is False
            assert "api_key" not in st.text.lower()

            # 2. Missing CSRF header rejected (403)
            no_csrf = await client.post(
                "/api/v1/adapter1/analyze-archive",
                content=b"dummy",
                headers={"Content-Type": "application/zip"},
            )
            assert no_csrf.status_code == 403

            # 2b. RBAC viewer role denied (403) & invalid role rejected (400)
            viewer_res = await client.post(
                "/api/v1/adapter1/analyze-archive",
                content=b"PK\x05\x06" + b"\x00" * 18,
                headers={**csrf, "X-AILook-Role": "viewer"},
            )
            assert viewer_res.status_code == 403
            assert viewer_res.json()["error"]["code"] == "PERMISSION_DENIED"
            bad_role = await client.post(
                "/api/v1/adapter1/analyze-archive",
                content=b"PK\x05\x06" + b"\x00" * 18,
                headers={**csrf, "X-AILook-Role": "superroot"},
            )
            assert bad_role.status_code == 400
            assert bad_role.json()["error"]["code"] == "INVALID_ROLE"

            # 2c. Invalid workspace_id rejected (400)
            bad_ws = await client.post(
                "/api/v1/adapter1/analyze-archive?workspace_id=../escape",
                content=b"PK\x05\x06" + b"\x00" * 18,
                headers=csrf,
            )
            assert bad_ws.status_code == 400
            assert bad_ws.json()["error"]["code"] == "INVALID_WORKSPACE_ID"

            # 3. Arbitrary path parameter rejected (400)
            bad_param = await client.post(
                "/api/v1/adapter1/analyze-archive?source_path=C:/Windows",
                content=b"PK\x05\x06" + b"\x00" * 18,
                headers=csrf,
            )
            assert bad_param.status_code == 400
            assert bad_param.json()["error"]["code"] == "ARBITRARY_PATH_FORBIDDEN"

            # 3b. Corrupt non-ZIP body rejected cleanly (400)
            corrupt = await client.post(
                "/api/v1/adapter1/analyze-archive",
                content=b"not-a-valid-zip-stream",
                headers=csrf,
            )
            assert corrupt.status_code == 400
            assert corrupt.json()["error"]["code"] == "INVALID_ARCHIVE"

            # 4. Oversize stream rejected (413)
            big = await client.post(
                "/api/v1/adapter1/analyze-archive",
                content=b"Z" * (10 * 1024 * 1024 + 16),
                headers=csrf,
            )
            assert big.status_code == 413

            # 5. Traversal ZIP rejected (400)
            trav_zip = _write_zip(tmp_path / "trav.zip", {"../evil.py": "eval(x)\n"})
            bad_zip = await client.post(
                "/api/v1/adapter1/analyze-archive",
                content=trav_zip.read_bytes(),
                headers=csrf,
            )
            assert bad_zip.status_code == 400
            assert bad_zip.json()["error"]["code"] == "PATH_TRAVERSAL"

            # 6. Valid ZIP with analyst role, workspace_id, SARIF & SourceHintBundle projection
            good_zip = _write_zip(
                tmp_path / "good.zip",
                {
                    "src/app.py": "from flask import request\ndef f():\n    eval(request.args.get('q'))\n",
                    "requirements.txt": "requests==2.31.0\n",
                },
            )
            ok = await client.post(
                "/api/v1/adapter1/analyze-archive?modes=sast,sca&include_sarif=true&include_source_hints=true&workspace_id=ws-a1",
                content=good_zip.read_bytes(),
                headers={**csrf, "X-AILook-Role": "analyst"},
            )
            assert ok.status_code == 200
            res = ok.json()
            assert res["finding_count"] >= 1
            assert res["sarif"]["version"] == "2.1.0"
            assert res["source_hints"]["bundle_id"] == "adapter1-static-hints"
            assert res["source_hints"]["hint_count"] == res["finding_count"]
            assert res["provenance"]["workspace_id"] == "ws-a1"
            assert res["provenance"]["target_code_executed"] is False
            assert res["provenance"]["authoritative_confirmation"] is False
            assert all(f["status"] == "OPEN" and f["requires_human_review"] for f in res["findings"])

            # Verify zero leftover upload archives or extraction workspaces
            up_dir = tmp_path / ".tmp" / "adapter1-uploads"
            ws_dir = tmp_path / ".tmp" / "adapter1-ws"
            assert not up_dir.exists() or list(up_dir.iterdir()) == []
            assert not ws_dir.exists() or list(ws_dir.iterdir()) == []

