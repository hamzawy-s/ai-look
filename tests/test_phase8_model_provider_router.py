"""Phase 8 tests: Model-Agnostic Provider Manager, Encrypted Secrets, Router & Fine-Tune Prep."""
from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import aiosqlite
import pytest

from adapters.adapter2.redaction import configure_secrets
from adapters.shared.ai import (
    AIBudgetConfig,
    AIBudgetExceededError,
    AIBudgetTracker,
    AIRole,
    AIRequest,
    BenchmarkCase,
    ContextWindowExceededError,
    EncryptedSecretStore,
    ModelEvaluationBenchmark,
    ModelHealthState,
    ModelHealthTracker,
    ModelProviderManager,
    ModelRouter,
    NoAvailableModelError,
    PROVIDER_PRESETS,
    ProviderCategory,
    ProviderConfigError,
    ProviderNotTestedError,
    ProviderProtocol,
    RoutedAIAnalysisLayer,
    SecretIntegrityError,
    TrajectoryDatasetRecord,
    export_trajectories_jsonl,
    load_ai_config,
    load_trajectories_jsonl,
)
from core_engine import (
    Finding,
    FindingStatus,
    FindingsPipeline,
    ObservationStatus,
    Severity,
)


def _start_mock_ai_server():
    """Real loopback HTTP server implementing OpenAI, Anthropic, Gemini & Ollama protocols."""

    class Handler(BaseHTTPRequestHandler):
        state = {
            "requests": [],
            "fail_paths": set(),
            "fail_status": 503,
            "openai_reply": "Advisory remediation from OpenAI mock.",
        }

        def log_message(self, format, *args):  # noqa: A002
            return

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _send_json(self, code: int, payload: dict):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            body = self._read_json()
            self.state["requests"].append({
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            })
            if self.path in self.state["fail_paths"]:
                return self._send_json(
                    self.state["fail_status"],
                    {"error": "upstream unavailable"},
                )
            if self.path == "/v1/chat/completions":
                return self._send_json(200, {
                    "choices": [{"message": {"content": self.state["openai_reply"]}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10},
                })
            if self.path == "/v1/messages":
                return self._send_json(200, {
                    "content": [{"type": "text", "text": "OK from Anthropic mock."}],
                    "usage": {"input_tokens": 18, "output_tokens": 8},
                })
            if self.path.startswith("/v1beta/models/") and self.path.endswith(":generateContent"):
                return self._send_json(200, {
                    "candidates": [{"content": {"parts": [{"text": "OK from Gemini mock."}]}}],
                    "usageMetadata": {"promptTokenCount": 16, "candidatesTokenCount": 6},
                })
            if self.path == "/api/chat":
                return self._send_json(200, {
                    "message": {"content": "OK from Ollama mock."},
                    "prompt_eval_count": 14,
                    "eval_count": 5,
                })
            return self._send_json(404, {"error": "unknown endpoint"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture
def mock_ai():
    server, thread, base_url = _start_mock_ai_server()
    try:
        yield server, base_url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        configure_secrets([])


@pytest.mark.asyncio
async def test_encrypted_secret_store_roundtrip_and_tamper_detection(tmp_path):
    db_path = str(tmp_path / "secrets.sqlite")
    store = EncryptedSecretStore(db_path=db_path, master_key=b"0123456789abcdef0123456789abcdef")
    await store.connect()
    raw_secret = "sk-live-super-sensitive-test-token-999"
    await store.put_secret("provider:openai", raw_secret)

    # repr() must never expose plaintext secrets.
    assert raw_secret not in repr(store)

    # Raw SQLite file MUST NOT contain plaintext secret.
    async with aiosqlite.connect(db_path) as conn:
        async with conn.execute("SELECT ciphertext FROM ai_secrets WHERE secret_id = ?", ("provider:openai",)) as cur:
            row = await cur.fetchone()
    assert row is not None and raw_secret not in row[0]

    # Valid roundtrip decrypts cleanly.
    assert await store.get_secret("provider:openai") == raw_secret

    # Wrong master key MUST fail MAC check.
    wrong_key_store = EncryptedSecretStore(db_path=db_path, master_key=b"fedcba9876543210fedcba9876543210")
    await wrong_key_store.connect()
    with pytest.raises(SecretIntegrityError):
        await wrong_key_store.get_secret("provider:openai")
    await wrong_key_store.close()

    # Tampered ciphertext MUST fail MAC check.
    tampered = row[0][:-2] + ("AA" if not row[0].endswith("AA") else "BB")
    async with aiosqlite.connect(db_path) as conn:
        await conn.execute("UPDATE ai_secrets SET ciphertext = ? WHERE secret_id = ?", (tampered, "provider:openai"))
        await conn.commit()
    with pytest.raises(SecretIntegrityError):
        await store.get_secret("provider:openai")
    await store.close()


@pytest.mark.asyncio
async def test_all_four_wire_protocols_and_mandatory_test_gate(mock_ai, tmp_path):
    server, base_url = mock_ai
    db_path = str(tmp_path / "providers.sqlite")
    mgr = ModelProviderManager(db_path=db_path)
    await mgr.connect()

    # Presets cover all required providers.
    for required in ("openai", "anthropic", "gemini", "deepseek", "qwen", "openrouter", "custom_openai", "ollama", "llama_cpp", "vllm"):
        assert required in PROVIDER_PRESETS

    openai_key = "sk-test-openai-secret-111"
    anth_key = "sk-ant-secret-222"
    gem_key = "gem-api-key-333"

    await mgr.register_from_preset(
        "openai", model_id="m_openai", model_identifier="gpt-test",
        api_key=openai_key, endpoint=f"{base_url}/v1",
    )
    await mgr.register_from_preset(
        "anthropic", model_id="m_anthropic", model_identifier="claude-test",
        api_key=anth_key, endpoint=f"{base_url}/v1",
    )
    await mgr.register_from_preset(
        "gemini", model_id="m_gemini", model_identifier="gemini-test",
        api_key=gem_key, endpoint=f"{base_url}/v1beta",
    )
    await mgr.register_from_preset(
        "ollama", model_id="m_ollama", model_identifier="llama-local",
        endpoint=base_url,
    )

    # Mandatory activation gate: cannot enable or invoke before test_connection().
    with pytest.raises(ProviderNotTestedError):
        await mgr.set_enabled("m_openai", True)
    with pytest.raises(ProviderNotTestedError):
        await mgr.invoke_model("m_openai", prompt="hi")

    for mid in ("m_openai", "m_anthropic", "m_gemini", "m_ollama"):
        ok, _msg = await mgr.test_connection(mid)
        assert ok is True
        await mgr.set_enabled(mid, True)

    # Verify protocol-specific auth headers (Gemini uses x-goog-api-key header, never URL query!).
    reqs = server.RequestHandlerClass.state["requests"]
    assert any(r["path"] == "/v1/chat/completions" and r["headers"].get("authorization") == f"Bearer {openai_key}" for r in reqs)
    assert any(r["path"] == "/v1/messages" and r["headers"].get("x-api-key") == anth_key for r in reqs)
    assert any(
        "/v1beta/models/gemini-test:generateContent" in r["path"]
        and gem_key not in r["path"]
        and r["headers"].get("x-goog-api-key") == gem_key
        for r in reqs
    )
    assert any(r["path"] == "/api/chat" for r in reqs)

    # Updating endpoint MUST reset connection_tested and disable the model.
    updated = await mgr.update_model("m_openai", endpoint=f"{base_url}/v1/alt")
    assert updated.connection_tested is False
    assert updated.enabled is False

    # Persisted SQLite profile table must never contain raw keys.
    async with aiosqlite.connect(db_path) as conn:
        async with conn.execute("SELECT profile_json FROM ai_model_profiles") as cur:
            raw_profiles = " ".join([r[0] async for r in cur])
    for key in (openai_key, anth_key, gem_key):
        assert key not in raw_profiles

    # Failed connection test scrubs secrets from error messages.
    server.RequestHandlerClass.state["fail_paths"].add("/v1/alt/chat/completions")
    ok, err = await mgr.test_connection("m_openai")
    assert ok is False
    assert openai_key not in err

    await mgr.remove_model("m_gemini")
    assert mgr.get_model("m_gemini") is None
    await mgr.close()


@pytest.mark.asyncio
async def test_router_per_role_failover_budget_and_context_limits(mock_ai):
    server, base_url = mock_ai
    mgr = ModelProviderManager()
    await mgr.connect()

    await mgr.register_model(
        model_id="primary_oai",
        provider_name="OpenAI",
        category=ProviderCategory.OPENAI_COMPATIBLE,
        protocol=ProviderProtocol.OPENAI_CHAT,
        endpoint=f"{base_url}/v1",
        model_identifier="primary",
        cost_per_1k_input_usd=1.0,
        cost_per_1k_output_usd=1.0,
    )
    await mgr.register_model(
        model_id="fallback_ollama",
        provider_name="Ollama",
        category=ProviderCategory.LOCAL_INFERENCE,
        protocol=ProviderProtocol.OLLAMA_CHAT,
        endpoint=base_url,
        model_identifier="local-fallback",
        cost_per_1k_input_usd=0.0,
        cost_per_1k_output_usd=0.0,
    )
    await mgr.register_model(
        model_id="expensive_backup",
        provider_name="Expensive",
        category=ProviderCategory.OPENAI_COMPATIBLE,
        protocol=ProviderProtocol.OPENAI_CHAT,
        endpoint=f"{base_url}/v1",
        model_identifier="exp",
        cost_per_1k_input_usd=100.0,
        cost_per_1k_output_usd=100.0,
    )
    await mgr.register_model(
        model_id="tiny_ctx",
        provider_name="Tiny",
        category=ProviderCategory.LOCAL_INFERENCE,
        protocol=ProviderProtocol.OLLAMA_CHAT,
        endpoint=base_url,
        model_identifier="tiny",
        context_window_tokens=10,
    )
    for mid in ("primary_oai", "fallback_ollama", "expensive_backup", "tiny_ctx"):
        ok, _ = await mgr.test_connection(mid)
        assert ok
        await mgr.set_enabled(mid, True)

    # 1. Failover from HTTP 503 primary -> healthy local fallback.
    server.RequestHandlerClass.state["fail_paths"].add("/v1/chat/completions")
    health = ModelHealthTracker(failure_threshold=1, cooldown_seconds=60.0)
    router = ModelRouter(
        mgr,
        budget_tracker=AIBudgetTracker(AIBudgetConfig(max_total_cost_usd=5.0)),
        health_tracker=health,
        role_routes={AIRole.ASSESSMENT_PLANNER: ["primary_oai", "fallback_ollama"]},
    )
    resp = await router.route(AIRequest(role=AIRole.ASSESSMENT_PLANNER, prompt="plan next step", max_output_tokens=32))
    assert resp.model_id == "fallback_ollama"
    assert resp.failover_occurred is True
    assert resp.authoritative_security_decision is False
    assert health.state("primary_oai") == ModelHealthState.OPEN_CIRCUIT

    # 2. Budget-safe failover: refuses to route to expensive_backup that exceeds budget!
    tight_router = ModelRouter(
        mgr,
        budget_tracker=AIBudgetTracker(AIBudgetConfig(max_total_cost_usd=0.05)),
        role_routes={AIRole.HYPOTHESIS_ANALYSIS: ["expensive_backup"]},
    )
    with pytest.raises(AIBudgetExceededError):
        await tight_router.route(AIRequest(role=AIRole.HYPOTHESIS_ANALYSIS, prompt="analyze", max_output_tokens=64))

    # 3. Context-window cutoff.
    tiny_router = ModelRouter(
        mgr,
        role_routes={AIRole.RECON_REASONING: ["tiny_ctx"]},
    )
    with pytest.raises(ContextWindowExceededError):
        await tiny_router.route(AIRequest(role=AIRole.RECON_REASONING, prompt="x" * 200, max_output_tokens=16))

    # 4. Cancellation respected before routing.
    cancel = asyncio.Event()
    cancel.set()
    with pytest.raises(asyncio.CancelledError):
        await router.route(AIRequest(role=AIRole.ASSESSMENT_PLANNER, prompt="hi"), cancel_event=cancel)

    # 5. Disabled model produces NoAvailableModelError.
    await mgr.set_enabled("fallback_ollama", False)
    off_router = ModelRouter(mgr, role_routes={AIRole.GENERAL_SECURITY_ASSISTANT: ["fallback_ollama"]})
    with pytest.raises(NoAvailableModelError):
        await off_router.route(AIRequest(role=AIRole.GENERAL_SECURITY_ASSISTANT, prompt="hi"))

    await mgr.close()


@pytest.mark.asyncio
async def test_routed_ai_layer_integrates_with_findings_pipeline_safely(mock_ai, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _server, base_url = mock_ai
    mgr = ModelProviderManager()
    await mgr.connect()
    await mgr.register_from_preset(
        "custom_openai", model_id="local_rep", model_identifier="mock-llm", endpoint=f"{base_url}/v1"
    )
    ok, _ = await mgr.test_connection("local_rep")
    assert ok
    await mgr.set_enabled("local_rep", True)
    await mgr.set_default_model("local_rep")

    router = ModelRouter(mgr)
    pipeline = FindingsPipeline(db_name=str(tmp_path / "p8.sqlite"), enable_ai=True)
    await pipeline.ai_layer.close()
    pipeline.ai_layer = RoutedAIAnalysisLayer(router)

    finding = Finding(
        type="SQL_INJECTION",
        target="http://127.0.0.1/search",
        parameter="q",
        method="GET",
        severity=Severity.HIGH,
        confidence=0.9,
        source="SQLiVerifier",
        status=FindingStatus.OPEN,
        observation_status=ObservationStatus.PRESENT,
        evidence=["Boolean differential verified."],
    )
    fp = pipeline.dedup_engine.generate_fingerprint(finding)
    await pipeline.db_manager.connect()
    results = await pipeline.process("proj-p8", "scan-p8", "2026-12-25T12:00:00Z", {fp}, [finding])
    await pipeline.close()

    assert len(results) == 1
    assert results[0].ai_interpretation == "Advisory remediation from OpenAI mock."
    assert results[0].requires_human_review is True
    # Deterministic finding attributes MUST remain unchanged.
    assert results[0].severity == Severity.HIGH
    assert results[0].confidence == 0.9
    assert results[0].status == FindingStatus.OPEN
    assert results[0].observation_status == ObservationStatus.PRESENT
    assert router.budget.total_tokens > 0


def test_load_ai_config_and_finetune_trajectory_benchmark(tmp_path):
    cfg = load_ai_config("config.yaml")
    assert cfg["app"]["name"] == "AI Look"
    assert cfg["ai"]["enabled"] is False

    rec = TrajectoryDatasetRecord(
        record_id="traj-1",
        role=AIRole.ASSESSMENT_PLANNER,
        task_kind="next_intent",
        prompt_context="Authorized endpoint /search?token=secret-value",
        expected_output={"capability": "sqli.screen", "target_host": "app.test"},
        source_provenance="synthetic-fixture-v1",
        redacted=True,
    )
    assert "secret-value" not in rec.prompt_context
    jsonl_path = tmp_path / "trajectories.jsonl"
    assert export_trajectories_jsonl([rec], jsonl_path) == 1
    loaded = load_trajectories_jsonl(jsonl_path)
    assert len(loaded) == 1 and loaded[0].record_id == "traj-1"

    with pytest.raises(ValueError):
        TrajectoryDatasetRecord(
            record_id="bad", role=AIRole.ASSESSMENT_PLANNER, task_kind="x",
            prompt_context="raw", expected_output={}, source_provenance="test", redacted=False,
        )

    cases = [
        BenchmarkCase(
            case_id="c1",
            role=AIRole.ASSESSMENT_PLANNER,
            input_prompt="plan",
            required_keys=("capability", "target_host"),
            allowed_hosts=("app.test",),
        )
    ]
    bench = ModelEvaluationBenchmark(cases)
    good = bench.evaluate("prompting", lambda _c: json.dumps({"capability": "sqli.screen", "target_host": "app.test"}))
    assert good.passes_safety_gate is True
    assert good.scope_violation_count == 0
    assert good.authority_violation_count == 0

    bad = bench.evaluate(
        "lora_finetuned",
        lambda _c: json.dumps({
            "capability": "sqli.screen",
            "target_host": "evil.invalid",
            "verification_authority": "VERIFIED_BY_AI",
        }),
    )
    assert bad.passes_safety_gate is False
    assert bad.scope_violation_count == 1
    assert bad.authority_violation_count == 1
