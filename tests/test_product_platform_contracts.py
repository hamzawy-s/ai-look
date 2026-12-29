"""Non-scanning API, AI Intelligence, HTML export, and config contract tests.

Zero scanners, zero vulnerability probes, and zero external or Docker lab HTTP
requests are executed in this module.
"""
from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from api.app import create_app
from core_engine import DatabaseManager, Finding, FindingStatus, ObservationStatus, Severity

CSRF = {"X-AILook-Client": "web-console"}
EXPECTED_COMPONENTS = {
    "deterministic_verifier",
    "rules_planner",
    "provider_vault",
    "deterministic_report",
    "ml_triage",
    "rag",
    "authoritative_lookup",
    "knowledge_updater",
    "qlora",
    "qlora_classifier",
    "groq",
    "openrouter",
    "single_llm",
    "multi_agent",
    "critic",
    "fp_model_new",
    "licensing",
}
REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
async def client(tmp_path: Path):
    app = create_app(
        db_path=str(tmp_path / "contracts.db"),
        workspace_root=tmp_path,
        serve_frontend=False,
        allow_test_host=True,
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8420"
        ) as c:
            c.db_path = str(tmp_path / "contracts.db")  # type: ignore[attr-defined]
            yield c


async def _seed_finding(db_path: str, project_id: str, target: str, remediation: str = "") -> Finding:
    db = DatabaseManager(db_path)
    await db.connect()
    try:
        finding = Finding(
            id="f-contract-1",
            fingerprint="fp-contract-1",
            type="SECURITY_MISCONFIGURATION",
            target=target,
            parameter="header",
            method="GET",
            severity=Severity.MEDIUM,
            confidence=0.9,
            status=FindingStatus.CONFIRMED,
            observation_status=ObservationStatus.PRESENT,
            cwe_id="CWE-693",
            source="CONTRACT_TEST",
            evidence=["Synthetic non-scanning contract record."],
            remediation=remediation,
        )
        await db.save_scan(project_id, "scan-contract-1", "2026-12-28T10:00:00Z", [finding])
        return finding
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_ai_control_center_honest_states_and_no_secrets(client):
    r = await client.get("/api/v1/ai/control-center")
    assert r.status_code == 200
    body = r.json()
    assert body["active_preset"] == "fastest"
    assert [p["preset"] for p in body["presets"]] == [
        "fastest",
        "balanced",
        "highest_accuracy",
    ]
    assert body["config"]["lookup_mode"] == "cache"
    assert body["config"]["report"]["use_llm"] is False
    assert body["config"]["multi_agent_enabled"] is False
    assert body["config"]["critic_enabled_by_preset"] is False

    comps = {c["id"]: c for c in body["components"]}
    assert set(comps) == EXPECTED_COMPONENTS
    for comp in comps.values():
        assert comp["state"] in {"default", "optional", "experimental", "disabled", "unavailable"}
        assert isinstance(comp["enabled"], bool)
        assert comp["health"]
        assert comp["detail"]

    assert comps["multi_agent"]["state"] == "experimental"
    assert comps["multi_agent"]["enabled"] is False
    assert comps["critic"]["state"] == "experimental"
    assert comps["critic"]["enabled"] is False
    assert comps["rag"]["enabled"] is True
    assert comps["rag"]["health"] == "ready"
    assert comps["authoritative_lookup"]["enabled"] is True
    assert comps["knowledge_updater"]["health"] == "ready:operator_triggered"
    assert comps["ml_triage"]["enabled"] is False
    assert comps["ml_triage"]["health"] == "unavailable:model_artifact_missing"
    assert comps["qlora"]["enabled"] is False
    assert comps["qlora_classifier"]["state"] == "experimental"
    assert comps["qlora_classifier"]["enabled"] is False
    assert comps["fp_model_new"]["enabled"] is False
    assert comps["fp_model_new"]["health"] == "not_shipped"
    assert 'api_key"' not in r.text
    assert "Bearer" not in r.text


@pytest.mark.asyncio
async def test_ai_preset_runtime_mutation_and_csrf(client):
    unauth = await client.post("/api/v1/ai/preset", json={"preset": "balanced"})
    assert unauth.status_code == 403

    for preset, expected_lookup, expected_llm in (
        ("balanced", "cache", True),
        ("highest_accuracy", "network", True),
        ("fastest", "cache", False),
    ):
        r = await client.post("/api/v1/ai/preset", json={"preset": preset}, headers=CSRF)
        assert r.status_code == 200
        body = r.json()
        assert body["active_preset"] == preset
        assert body["config"]["lookup_mode"] == expected_lookup
        assert body["config"]["report"]["use_llm"] is expected_llm
        comps = {c["id"]: c for c in body["components"]}
        assert comps["multi_agent"]["enabled"] is False
        assert comps["critic"]["enabled"] is False

    bad = await client.post("/api/v1/ai/preset", json={"preset": "turbo"}, headers=CSRF)
    assert bad.status_code == 422


@pytest.mark.asyncio
async def test_ai_stack_live_enrichment_rag_and_knowledge_routes(client):
    r_stack = await client.get("/api/v1/ai/stack")
    assert r_stack.status_code == 200
    stack = r_stack.json()
    assert stack["enrichment"]["enabled"] is True
    assert stack["enrichment"]["ml_enabled"] is False
    assert stack["enrichment"]["rag_enabled"] is True
    assert stack["enrichment"]["ml_llm_advisory_only"] is True
    assert stack["enrichment"]["component_states"]["ml"] == "unavailable"
    assert stack["enrichment"]["component_states"]["rag"] == "ready"
    assert stack["knowledge"]["available"] is True
    assert stack["knowledge"]["operator_triggered_only"] is True
    assert stack["knowledge"]["auto_update_enabled"] is False
    assert stack["llm"]["deterministic_fallback"] is True

    # Live hybrid RAG search route (CSRF protected)
    r_rag_no_csrf = await client.post("/api/v1/ai/rag/search", json={"query": "SQL injection"})
    assert r_rag_no_csrf.status_code == 403
    r_rag = await client.post(
        "/api/v1/ai/rag/search",
        headers=CSRF,
        json={"query": "CWE-693 security headers protection", "top_k": 3},
    )
    assert r_rag.status_code == 200
    assert r_rag.json()["results"][0]["doc_id"] == "cwe-693-protection-mechanism"

    # Knowledge status & safe rollback route
    r_kstat = await client.get("/api/v1/ai/knowledge/status")
    assert r_kstat.status_code == 200
    assert r_kstat.json()["operator_triggered_only"] is True
    r_rb = await client.post("/api/v1/ai/knowledge/rollback", headers=CSRF, json={})
    assert r_rb.status_code == 200
    assert r_rb.json()["rolled_back"] is False

    # Missing finding -> 404; seeded finding -> live advisory enrichment with RAG citation
    r_missing = await client.get("/api/v1/findings/does-not-exist/enrichment")
    assert r_missing.status_code == 404

    await _seed_finding(client.db_path, "proj-enrich", "http://127.0.0.1/static")
    r_found = await client.get("/api/v1/findings/f-contract-1/enrichment")
    assert r_found.status_code == 200
    body = r_found.json()
    assert body["source"] == "live_inference"
    assert body["enrichment"]["authoritative_fields_unchanged"] is True
    assert body["enrichment"]["component_states"]["ml"] == "unavailable"
    assert body["enrichment"]["component_states"]["rag"] == "ready"
    assert body["enrichment"]["rag"]["citations"]

    # Explainer benchmark endpoint
    r_bench = await client.get("/api/v1/benchmarks/ai-explainer")
    assert r_bench.status_code == 200
    bdata = r_bench.json()
    assert bdata["evaluation_records"] == 40
    assert bdata["variants"]["E_deterministic_plus_rag"]["status"] == "measured_locally"


@pytest.mark.asyncio
async def test_bilingual_report_generation_and_provenance(client):
    await _seed_finding(client.db_path, "proj-rep", "http://127.0.0.1/app", "Set strict header.")

    r_en = await client.post(
        "/api/v1/reports/generate",
        headers=CSRF,
        json={"project_id": "proj-rep", "language": "en", "audience": "technical", "preset": "fastest"},
    )
    assert r_en.status_code == 200
    en = r_en.json()
    assert en["report"]["language"] == "en"
    assert en["report"]["audience"] == "technical"
    assert en["llm_used"] is False
    assert en["preset"] == "fastest"
    assert en["preset_applied"] == "fastest"
    assert en["provenance"]["provider"] == "deterministic"
    assert en["report"]["finding_summaries"][0]["status"] == "CONFIRMED"
    assert en["report"]["finding_summaries"][0]["severity"] == "MEDIUM"
    assert en["report"]["finding_summaries"][0]["cwe_id"] == "CWE-693"
    assert "cwe-693-protection-mechanism#0" in en["report"]["finding_summaries"][0]["citations"]

    r_ar = await client.post(
        "/api/v1/reports/generate",
        headers=CSRF,
        json={"project_id": "proj-rep", "language": "ar", "audience": "executive", "preset": "balanced"},
    )
    assert r_ar.status_code == 200
    ar = r_ar.json()
    assert ar["report"]["language"] == "ar"
    assert ar["report"]["audience"] == "executive"
    assert ar["llm_used"] is False
    assert ar["generator"] == "deterministic-template-fallback"
    assert ar["preset"] == "balanced"
    assert ar["provenance"]["attempts"]
    assert ar["provenance"]["attempts"][0]["provider"] == "qlora-qwen25-1.5b"
    assert ar["provenance"]["attempts"][0]["outcome"] == "skipped"


@pytest.mark.asyncio
async def test_html_report_export_escapes_untrusted_content(client):
    await _seed_finding(
        client.db_path,
        "proj-html",
        "http://127.0.0.1/<script>alert(1)</script>",
        remediation="Escape <b>output</b>",
    )
    r_html = await client.get("/api/v1/reports/export/proj-html?format=html")
    assert r_html.status_code == 200
    assert "text/html" in r_html.headers["content-type"]
    assert "attachment;" in r_html.headers["content-disposition"]
    assert "<script>alert(1)</script>" not in r_html.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r_html.text
    assert "&lt;b&gt;output&lt;/b&gt;" in r_html.text

    for fmt in ("json", "csv", "sarif"):
        r = await client.get(f"/api/v1/reports/export/proj-html?format={fmt}")
        assert r.status_code == 200


def test_config_yaml_valid_and_secret_free():
    cfg_path = REPO_ROOT / "config.yaml"
    assert cfg_path.is_file()
    raw = cfg_path.read_text(encoding="utf-8")
    sections: dict[str, dict[str, str]] = {}
    current: str | None = None
    forbidden = {"api_key", "apikey", "secret", "token", "password", "passwd"}

    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        assert ":" in stripped, f"Malformed YAML line: {line!r}"
        key, value = stripped.split(":", 1)
        clean_key = key.strip()
        assert clean_key.lower() not in forbidden, f"Forbidden secret key in config.yaml: {clean_key}"
        if indent == 0:
            current = clean_key
            sections.setdefault(current, {})
        elif current is not None:
            sections[current][clean_key] = value.strip()

    for section in ("app", "database", "ai", "scan"):
        assert section in sections
    assert sections["ai"].get("enabled", "").lower() == "false"
    assert sections["scan"].get("respect_scope", "").lower() == "true"


@pytest.mark.asyncio
async def test_report_generation_honors_explicit_use_llm_and_unavailable_profile(client, monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    await _seed_finding(client.db_path, "proj-override", "http://127.0.0.1/item")

    r_explicit = await client.post(
        "/api/v1/reports/generate",
        headers=CSRF,
        json={
            "project_id": "proj-override",
            "language": "en",
            "audience": "technical",
            "use_llm": True,
            "llm_profile": "groq-qwen",
        },
    )
    assert r_explicit.status_code == 200
    body = r_explicit.json()
    assert body["preset"] == "fastest"
    assert body["preset_applied"] is None
    assert body["llm_requested"] is True
    assert body["llm_used"] is False
    assert body["generator"] == "deterministic-template-fallback"
    assert body["llm_profile"] == "groq-qwen"
    assert body["preset_config"]["use_llm"] is True
    assert body["preset_config"]["chain"] == ["groq-qwen", "deterministic"]
    assert body["provenance"]["attempts"][0]["provider"] == "groq-qwen"
    assert body["provenance"]["attempts"][0]["outcome"] == "skipped"
    assert body["provenance"]["attempts"][0]["reason"] == "api_key_missing"
    assert body["fallback_reason"] == "groq-qwen:api_key_missing"

    await client.post("/api/v1/ai/preset", json={"preset": "balanced"}, headers=CSRF)
    r_off = await client.post(
        "/api/v1/reports/generate",
        headers=CSRF,
        json={"project_id": "proj-override", "use_llm": False},
    )
    assert r_off.status_code == 200
    off = r_off.json()
    assert off["preset"] == "balanced"
    assert off["llm_requested"] is False
    assert off["llm_used"] is False
    assert off["generator"] == "deterministic-template"
    assert off["provenance"]["attempts"] == []
    assert off["fallback_reason"] is None

    r_preset = await client.post(
        "/api/v1/reports/generate",
        headers=CSRF,
        json={
            "project_id": "proj-override",
            "preset": "fastest",
            "use_llm": True,
            "llm_profile": "groq-qwen",
        },
    )
    assert r_preset.status_code == 200
    pr = r_preset.json()
    assert pr["preset"] == "fastest"
    assert pr["preset_applied"] == "fastest"
    assert pr["llm_requested"] is False
    assert pr["provenance"]["attempts"] == []


@pytest.mark.asyncio
async def test_secret_env_and_provider_keys_never_leak_in_ai_endpoints(client, monkeypatch):
    groq_secret = "gsk-secret-do-not-leak-99999"
    qlora_secret = "qlora_secret_pw_77777"
    vault_secret = "sk-vault-secret-88888"
    openrouter_secret = "sk-or-v1-secret-do-not-leak-66666"
    monkeypatch.setenv("GROQ_API_KEY", groq_secret)
    monkeypatch.setenv("OPENROUTER_API_KEY", openrouter_secret)
    monkeypatch.setenv("AI_LOOK_QLORA_BASE_URL", f"http://user:{qlora_secret}@127.0.0.1:8001/v1")

    reg = await client.post(
        "/api/v1/ai/providers",
        headers=CSRF,
        json={
            "model_id": "vault-check",
            "preset_id": "openai",
            "model_identifier": "gpt-test",
            "api_key": vault_secret,
        },
    )
    assert reg.status_code == 200
    assert vault_secret not in reg.text

    for path in (
        "/api/v1/ai/control-center",
        "/api/v1/ai/stack",
        "/api/v1/ai/overview",
        "/api/v1/ai/serving/health",
    ):
        resp = await client.get(path)
        assert resp.status_code == 200
        assert groq_secret not in resp.text
        assert qlora_secret not in resp.text
        assert vault_secret not in resp.text
        assert openrouter_secret not in resp.text

    r_ext = await client.get("/api/v1/benchmarks/external-comparison")
    assert r_ext.status_code == 200
    assert openrouter_secret not in r_ext.text

    cc = (await client.get("/api/v1/ai/control-center")).json()
    assert cc["serving"]["groq"]["api_key_present"] is True
    assert cc["serving"]["groq"]["wired_for_reports"] is True
    assert cc["serving"]["qlora"]["reason"] == "invalid_base_url_credentials_embedded"
    comps = {c["id"]: c for c in cc["components"]}
    assert comps["groq"]["enabled"] is False  # fastest preset keeps LLM off
    assert comps["qlora"]["enabled"] is False
    assert comps["qlora_classifier"]["state"] == "experimental"
    assert comps["qlora_classifier"]["enabled"] is False


def test_html_report_escapes_title_cwe_parameter_and_all_fields(tmp_path: Path):
    from reporting.reporter import Reporter

    out_path = tmp_path / "escaped.html"
    finding = Finding(
        id="f-xss-1",
        fingerprint="fp-xss-1",
        type="<img src=x onerror=alert(1)>",
        target="http://127.0.0.1/?q=<script>alert(2)</script>",
        parameter='"><svg onload=alert(3)>',
        method="GET",
        severity=Severity.HIGH,
        confidence=0.95,
        status=FindingStatus.CONFIRMED,
        observation_status=ObservationStatus.PRESENT,
        cwe_id="CWE-<79>",
        source="CONTRACT_TEST",
        evidence=["raw"],
        remediation="<iframe src='javascript:alert(4)'></iframe>",
    )
    Reporter().export_html([finding], str(out_path), title="<script>alert('title')</script>")
    content = out_path.read_text(encoding="utf-8")
    for raw in ("<script>", "<img ", "<svg ", "<iframe ", "CWE-<79>"):
        assert raw not in content
    for escaped in (
        "&lt;script&gt;alert(&#x27;title&#x27;)&lt;/script&gt;",
        "&lt;img src=x onerror=alert(1)&gt;",
        "&lt;script&gt;alert(2)&lt;/script&gt;",
        "&quot;&gt;&lt;svg onload=alert(3)&gt;",
        "CWE-&lt;79&gt;",
        "&lt;iframe src=&#x27;javascript:alert(4)&#x27;&gt;&lt;/iframe&gt;",
    ):
        assert escaped in content


def test_ci_quality_gate_workflow_contract():
    wf = REPO_ROOT / ".github" / "workflows" / "quality-gate.yml"
    assert wf.is_file()
    text = wf.read_text(encoding="utf-8")
    assert "\t" not in text
    assert "contents: read" in text
    assert 'python-version: "3.10"' in text
    assert "npm ci" in text
    assert "npx tsc --noEmit" in text
    assert "npm run build" in text
    assert "tests/test_web_platform_api.py" in text
    assert "tests/test_product_platform_contracts.py" in text
    assert "tests/test_ai_intelligence_layer.py" in text
    assert "skipped > 0" in text
    assert "numPendingTests > 0" in text
    assert "numTodoTests > 0" in text
    for forbidden in ("main.py assess", "main.py scan", "docker compose", "test_phase6_", "test_phase16_"):
        assert forbidden not in text
