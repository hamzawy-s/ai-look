"""Mocked unit tests for OpenRouter provider integration (ZERO live network calls).

Covers registration, missing key, bearer auth construction, secret redaction,
model selection, structured JSON parsing, timeout/401/429 handling, zero-cost
enforcement, request budget, usage/latency telemetry, circuit breaker, and
deterministic fallback.
"""
from __future__ import annotations

import json

import httpx
import pytest

from ai_intelligence.bridge import generate_validated_report
from ai_intelligence.openrouter import (
    FREE_TIER_MAX_RPD,
    FREE_TIER_MAX_RPM,
    OPENROUTER_MODEL_GLM_53_FREE,
    OpenRouterHTTPError,
    OpenRouterLLM,
    RequestBudget,
    RequestBudgetExceededError,
    ZeroCostVerificationError,
    openrouter_status,
    verify_model_zero_cost,
)
from ai_intelligence.providers import get_profile
from ai_intelligence.serving import CircuitBreaker, ExplainerChain, ProviderSlot


def test_openrouter_profile_registered_and_not_default():
    prof = get_profile("openrouter-glm-5.3-free")
    assert prof.base_url == "https://openrouter.ai/api/v1"
    assert prof.model == OPENROUTER_MODEL_GLM_53_FREE
    assert prof.api_key_env == "OPENROUTER_API_KEY"
    assert prof.zero_cost_only is True
    assert prof.public_dict({})["api_key_present"] is False

    status = openrouter_status({})
    assert status["default_provider"] is False
    assert status["opt_in_only"] is True
    assert status["ready"] is False
    assert status["reason"] == "api_key_missing"
    assert status["free_tier_limits"] == {"rpm": FREE_TIER_MAX_RPM, "rpd": FREE_TIER_MAX_RPD}


def test_zero_cost_verification_accepts_free_and_rejects_paid_or_missing():
    catalog = {
        "data": [
            {
                "id": "z-ai/glm-5.3:free",
                "pricing": {"prompt": "0", "completion": "0"},
                "supported_parameters": ["response_format", "structured_outputs", "max_tokens"],
                "context_length": 131072,
            },
            {
                "id": "z-ai/glm-5.3",
                "pricing": {"prompt": "0.0000014", "completion": "0.0000044"},
                "supported_parameters": ["response_format"],
            },
        ]
    }
    ok = verify_model_zero_cost("z-ai/glm-5.3:free", catalog_data=catalog)
    assert ok["verified_zero_cost"] is True
    assert ok["supports_response_format"] is True
    assert ok["supports_structured_outputs"] is True

    paid = verify_model_zero_cost("z-ai/glm-5.3", catalog_data=catalog)
    assert paid["verified_zero_cost"] is False
    assert paid["reason"] == "nonzero_pricing_rejected"

    missing = verify_model_zero_cost("z-ai/does-not-exist:free", catalog_data=catalog)
    assert missing["verified_zero_cost"] is False
    assert missing["reason"] == "model_not_in_catalog"


def test_openrouter_blocks_unverified_zero_cost_and_missing_key():
    unverified = OpenRouterLLM(api_key="sk-or-test-key-0000000000000", zero_cost_verified=False)
    with pytest.raises(ZeroCostVerificationError):
        unverified.complete_json([{"role": "user", "content": "hi"}])
    assert unverified.last_telemetry is not None
    assert unverified.last_telemetry.failure_reason == "zero_cost_not_verified"

    missing_key = OpenRouterLLM(api_key=None, zero_cost_verified=True)
    assert missing_key.enabled is False
    with pytest.raises(RuntimeError, match="api_key_missing"):
        missing_key.complete_json([{"role": "user", "content": "hi"}])


def test_openrouter_bearer_auth_telemetry_redaction_and_http_errors():
    secret_key = "sk-or-v1-fake-secret-value-for-testing-123456"
    seen_auth: list[str] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("Authorization", ""))
        return httpx.Response(
            200,
            json={
                "id": "gen-test-123",
                "model": "z-ai/glm-5.3:free",
                "choices": [{"message": {"content": json.dumps({"ok": True})}}],
                "usage": {"prompt_tokens": 42, "completion_tokens": 11, "cost": 0},
            },
        )

    llm = OpenRouterLLM(
        api_key=secret_key,
        zero_cost_verified=True,
        http_transport=httpx.MockTransport(ok_handler),
    )
    out = llm.complete_json([{"role": "user", "content": "classify"}])
    assert json.loads(out) == {"ok": True}
    assert seen_auth == [f"Bearer {secret_key}"]
    assert llm.last_telemetry is not None
    assert llm.last_telemetry.returned_model == "z-ai/glm-5.3:free"
    assert llm.last_telemetry.request_id == "gen-test-123"
    assert llm.last_telemetry.prompt_tokens == 42
    assert llm.last_telemetry.completion_tokens == 11
    assert llm.last_telemetry.usage_cost_usd == 0.0
    assert llm.last_telemetry.http_status == 200
    assert secret_key not in json.dumps(llm.last_telemetry.to_dict())

    # HTTP 401 and 429: zero retries, secret scrubbed, budget consumed
    call_count = {"n": 0}
    for code, expected_reason in ((401, "http_401_unauthorized"), (429, "http_429_rate_limited")):
        call_count["n"] = 0

        def err_handler(request: httpx.Request, status=code) -> httpx.Response:
            call_count["n"] += 1
            return httpx.Response(status, text=f"denied using {secret_key}")

        budget = RequestBudget(max_rpm=20, max_rpd=50)
        err_llm = OpenRouterLLM(
            api_key=secret_key,
            zero_cost_verified=True,
            budget=budget,
            http_transport=httpx.MockTransport(err_handler),
        )
        with pytest.raises(OpenRouterHTTPError) as exc_info:
            err_llm.complete_json([{"role": "user", "content": "classify"}])
        assert exc_info.value.status_code == code
        assert call_count["n"] == 1  # zero automatic retries
        assert secret_key not in str(exc_info.value)
        assert err_llm.last_telemetry is not None
        assert err_llm.last_telemetry.failure_reason == expected_reason
        assert budget.snapshot()["total_consumed"] == 1

    # Timeout handling
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"timeout with {secret_key}")

    to_llm = OpenRouterLLM(
        api_key=secret_key,
        zero_cost_verified=True,
        http_transport=httpx.MockTransport(timeout_handler),
    )
    with pytest.raises(httpx.TimeoutException) as to_exc:
        to_llm.complete_json([{"role": "user", "content": "slow"}])
    assert secret_key not in str(to_exc.value)


def test_request_budget_circuit_breaker_and_deterministic_fallback():
    now = [100.0]
    budget = RequestBudget(max_rpm=2, max_rpd=3, clock=lambda: now[0])
    budget.reserve()
    budget.reserve()
    with pytest.raises(RequestBudgetExceededError, match="rpm"):
        budget.reserve()
    now[0] += 61.0
    budget.reserve()  # 3rd within day
    with pytest.raises(RequestBudgetExceededError, match="rpd"):
        budget.reserve()

    # Circuit breaker opens and chain falls back deterministically
    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="rate limited")

    bad_llm = OpenRouterLLM(
        api_key="sk-or-test-key-0000000000000",
        zero_cost_verified=True,
        http_transport=httpx.MockTransport(fail_handler),
    )
    cb = CircuitBreaker(failure_threshold=1, cooldown_seconds=60.0)
    chain = ExplainerChain([ProviderSlot("openrouter-glm-5.3-free", bad_llm, breaker=cb)])
    findings = [{
        "id": "f-or-1",
        "type": "SQL_INJECTION",
        "status": "CONFIRMED",
        "severity": "HIGH",
        "cwe_id": "CWE-89",
        "target": "http://127.0.0.1/search",
        "evidence": ["Boolean difference observed."],
    }]
    res = chain.generate(findings=findings, language="en", audience="technical")
    assert res["llm_used"] is False
    assert res["generator"] == "deterministic-template-fallback"
    assert cb.snapshot()["state"] == "open"

    # Bridge skips cleanly when OPENROUTER_API_KEY is unset
    rep = generate_validated_report(
        findings,
        use_llm=True,
        llm_profile="openrouter-glm-5.3-free",
        environ={},
        probe_adapter=False,
    )
    assert rep["llm_used"] is False
    assert rep["provenance"]["attempts"][0]["provider"] == "openrouter-glm-5.3-free"
    assert rep["provenance"]["attempts"][0]["reason"] == "api_key_missing"

    # Bridge rejects non-zero pricing fail-closed
    rep_paid = generate_validated_report(
        findings,
        use_llm=True,
        llm_profile="openrouter-glm-5.3-free",
        environ={"OPENROUTER_API_KEY": "sk-or-test-mock-000000000000000"},
        zero_cost_verifier=lambda _m: {"verified_zero_cost": False, "reason": "nonzero_pricing_rejected"},
    )
    assert rep_paid["llm_used"] is False
    assert rep_paid["provenance"]["attempts"][0]["reason"] == "zero_cost_rejected:nonzero_pricing_rejected"

    # Bridge uses OpenRouter when zero-cost verifier approves (mocked transport, zero network)
    valid_report = {
        "title": "Security Report",
        "language": "en",
        "audience": "technical",
        "executive_summary": "One confirmed finding.",
        "technical_summary": "Authoritative fields preserved.",
        "finding_summaries": [{
            "finding_id": "f-or-1",
            "title": "SQL_INJECTION",
            "status": "CONFIRMED",
            "severity": "HIGH",
            "cwe_id": "CWE-89",
            "cvss_score": None,
            "explanation": "Parameterized queries prevent untrusted SQL concatenation.",
            "remediation_steps": ["Use prepared statements."],
            "retest_steps": ["Re-run verification."],
            "citations": [],
        }],
        "coverage_notes": [],
        "limitations": ["Advisory only."],
        "citations": [],
        "abstained": False,
        "requires_human_review": True,
        "generator": "llm",
    }

    def ok_transport(_payload):
        return {
            "id": "gen-bridge-1",
            "model": "z-ai/glm-5.3:free",
            "choices": [{"message": {"content": json.dumps(valid_report)}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 80, "cost": 0},
        }

    rep_ok = generate_validated_report(
        findings,
        use_llm=True,
        llm_profile="openrouter-glm-5.3-free",
        environ={"OPENROUTER_API_KEY": "sk-or-test-mock-000000000000000"},
        zero_cost_verifier=lambda _m: {"verified_zero_cost": True, "reason": "zero_cost_verified"},
        llm_transport=ok_transport,
    )
    assert rep_ok["llm_used"] is True
    assert rep_ok["provenance"]["provider"] == "openrouter-glm-5.3-free"
    assert rep_ok["report"]["finding_summaries"][0]["cwe_id"] == "CWE-89"

