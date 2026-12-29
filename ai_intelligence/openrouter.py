"""OpenRouter zero-cost provider helper built on OpenAICompatibleLLM.

Integrates cleanly with AI Look's existing ``ModelProviderManager`` preset
(``openrouter``) and ``ai_intelligence.providers`` without duplicating provider
registries or secret stores.

Safety & cost controls:
- Pinned default benchmark model: ``z-ai/glm-5.3:free`` (never ``openrouter/free``
  for primary reproducible comparisons).
- Mandatory zero-cost verification via OpenRouter's public ``/models`` catalog
  (``pricing.prompt == "0"`` and ``pricing.completion == "0"``).
- Hard request budget aligned with OpenRouter free-tier limits (20 RPM / 50 RPD);
  failed calls count against the budget; zero automatic retries on HTTP 401/429.
- Never logs, prints, or returns credentials or private prompt bodies.
"""
from __future__ import annotations

import os
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Tuple

import httpx

from .report_engine import OpenAICompatibleLLM
from .security import sanitize_endpoint_url, scrub_secrets

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
OPENROUTER_PROFILE_ID = "openrouter-glm-5.3-free"
OPENROUTER_MODEL_GLM_53_FREE = "z-ai/glm-5.3:free"
FREE_TIER_MAX_RPM = 20
FREE_TIER_MAX_RPD = 50


class ZeroCostVerificationError(RuntimeError):
    """Raised when a model is absent or not confirmed $0 prompt & completion cost."""


class RequestBudgetExceededError(RuntimeError):
    """Raised when the local RPM or daily request budget is exhausted."""


class OpenRouterHTTPError(RuntimeError):
    """Raised on non-2xx OpenRouter responses (no automatic retries on 401/429)."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = int(status_code)


def _is_zero_price(value: Any) -> bool:
    if value is None:
        return False
    try:
        return float(str(value).strip()) == 0.0
    except (TypeError, ValueError):
        return False


def verify_model_zero_cost(
    model_id: str = OPENROUTER_MODEL_GLM_53_FREE,
    *,
    base_url: str = OPENROUTER_BASE_URL,
    catalog_data: Optional[Dict[str, Any]] = None,
    transport: Optional[httpx.BaseTransport] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Verify via OpenRouter ``/models`` that ``model_id`` exists and costs $0/$0."""
    safe_base, had_creds = sanitize_endpoint_url(base_url)
    if had_creds or not safe_base:
        raise ZeroCostVerificationError("invalid_openrouter_base_url")
    payload = catalog_data
    if payload is None:
        with httpx.Client(timeout=timeout, trust_env=False, transport=transport) as client:
            resp = client.get(f"{safe_base}/models")
            resp.raise_for_status()
            payload = resp.json()
    models = payload.get("data") or []
    match = next((m for m in models if isinstance(m, dict) and m.get("id") == model_id), None)
    if match is None:
        return {
            "verified_zero_cost": False,
            "model_id": model_id,
            "present": False,
            "pricing": None,
            "supported_parameters": [],
            "supports_response_format": False,
            "supports_structured_outputs": False,
            "reason": "model_not_in_catalog",
        }
    pricing = match.get("pricing") or {}
    prompt_zero = _is_zero_price(pricing.get("prompt"))
    completion_zero = _is_zero_price(pricing.get("completion"))
    supported = [str(p) for p in (match.get("supported_parameters") or [])]
    zero_ok = bool(prompt_zero and completion_zero)
    return {
        "verified_zero_cost": zero_ok,
        "model_id": model_id,
        "present": True,
        "pricing": {
            "prompt": str(pricing.get("prompt")),
            "completion": str(pricing.get("completion")),
        },
        "context_length": match.get("context_length"),
        "supported_parameters": supported,
        "supports_response_format": "response_format" in supported,
        "supports_structured_outputs": "structured_outputs" in supported,
        "reason": "zero_cost_verified" if zero_ok else "nonzero_pricing_rejected",
    }


class RequestBudget:
    """Thread-safe RPM and daily request budget (failed calls consume quota)."""

    def __init__(
        self,
        *,
        max_rpm: int = FREE_TIER_MAX_RPM,
        max_rpd: int = FREE_TIER_MAX_RPD,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_rpm = max(1, int(max_rpm))
        self.max_rpd = max(1, int(max_rpd))
        self._clock = clock
        self._lock = threading.Lock()
        self._minute_window: Deque[float] = deque()
        self._day_window: Deque[float] = deque()
        self._total_consumed = 0

    def reserve(self) -> None:
        now = self._clock()
        with self._lock:
            while self._minute_window and now - self._minute_window[0] >= 60.0:
                self._minute_window.popleft()
            while self._day_window and now - self._day_window[0] >= 86400.0:
                self._day_window.popleft()
            if len(self._minute_window) >= self.max_rpm:
                raise RequestBudgetExceededError(
                    f"openrouter_rpm_limit_exceeded:{len(self._minute_window)}/{self.max_rpm}"
                )
            if len(self._day_window) >= self.max_rpd:
                raise RequestBudgetExceededError(
                    f"openrouter_rpd_limit_exceeded:{len(self._day_window)}/{self.max_rpd}"
                )
            self._minute_window.append(now)
            self._day_window.append(now)
            self._total_consumed += 1

    def snapshot(self) -> Dict[str, int]:
        now = self._clock()
        with self._lock:
            while self._minute_window and now - self._minute_window[0] >= 60.0:
                self._minute_window.popleft()
            while self._day_window and now - self._day_window[0] >= 86400.0:
                self._day_window.popleft()
            return {
                "max_rpm": self.max_rpm,
                "max_rpd": self.max_rpd,
                "used_last_minute": len(self._minute_window),
                "used_last_day": len(self._day_window),
                "total_consumed": self._total_consumed,
            }


@dataclass
class OpenRouterTelemetry:
    provider: str = OPENROUTER_PROFILE_ID
    requested_model: str = OPENROUTER_MODEL_GLM_53_FREE
    returned_model: Optional[str] = None
    request_id: Optional[str] = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    usage_cost_usd: Optional[float] = None
    latency_ms: float = 0.0
    http_status: Optional[int] = None
    failure_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class OpenRouterLLM(OpenAICompatibleLLM):
    """Zero-cost guarded OpenRouter chat-completions client."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        base_url: str = OPENROUTER_BASE_URL,
        model: str = OPENROUTER_MODEL_GLM_53_FREE,
        api_key: Optional[str] = None,
        timeout: float = 90.0,
        zero_cost_only: bool = True,
        zero_cost_verified: bool = False,
        budget: Optional[RequestBudget] = None,
        http_transport: Optional[httpx.BaseTransport] = None,
        transport: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        extra_payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        safe_url, had_creds = sanitize_endpoint_url(base_url)
        super().__init__(
            enabled=bool(enabled and not had_creds and (api_key or transport is not None)),
            base_url=safe_url or OPENROUTER_BASE_URL,
            model=model,
            timeout=timeout,
            trust_env=False,
            api_key=api_key,
            provider=OPENROUTER_PROFILE_ID,
            extra_payload=extra_payload,
            transport=transport,
        )
        self.url_had_credentials = had_creds
        self.zero_cost_only = bool(zero_cost_only)
        self.zero_cost_verified = bool(zero_cost_verified)
        self.budget = budget or RequestBudget()
        self._http_transport = http_transport
        self.telemetry_history: List[OpenRouterTelemetry] = []
        self.last_telemetry: Optional[OpenRouterTelemetry] = None

    def _record(self, entry: OpenRouterTelemetry) -> None:
        self.last_telemetry = entry
        self.telemetry_history.append(entry)

    def complete_json(
        self,
        messages: List[Dict[str, str]],
        *,
        trace_id: Optional[str] = None,
        max_tokens: int = 1024,
        response_format_json: bool = True,
    ) -> str:
        tid = trace_id or uuid.uuid4().hex[:12]
        if not self.enabled:
            reason = "url_credentials_embedded" if self.url_had_credentials else "api_key_missing_or_disabled"
            self._record(OpenRouterTelemetry(requested_model=self.model, request_id=tid, failure_reason=reason))
            raise RuntimeError(reason)
        if self.zero_cost_only and not self.zero_cost_verified:
            self._record(OpenRouterTelemetry(
                requested_model=self.model, request_id=tid, failure_reason="zero_cost_not_verified"
            ))
            raise ZeroCostVerificationError(f"Refusing unverified OpenRouter model {self.model!r}")

        # Reserve budget BEFORE calling so failed calls count honestly against quota.
        try:
            self.budget.reserve()
        except RequestBudgetExceededError as exc:
            self._record(OpenRouterTelemetry(
                requested_model=self.model, request_id=tid, failure_reason=str(exc)
            ))
            raise

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.0,
            "max_tokens": int(max_tokens),
            **self.extra_payload,
        }
        if response_format_json:
            payload["response_format"] = {"type": "json_object"}

        started = time.perf_counter()
        status_code: Optional[int] = None
        try:
            if self.transport is not None:
                data = self.transport(payload)
                status_code = 200
            else:
                headers = {
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "X-Request-ID": tid,
                    "X-Title": "AI Look Security Platform",
                }
                if self.api_key:
                    headers["Authorization"] = f"Bearer {self.api_key}"
                with httpx.Client(
                    timeout=self.timeout,
                    trust_env=False,
                    headers=headers,
                    transport=self._http_transport,
                ) as client:
                    response = client.post(f"{self.base_url}/chat/completions", json=payload)
                status_code = response.status_code
                if status_code >= 400:
                    safe_detail = scrub_secrets(response.text[:300], [self.api_key])
                    if status_code == 401:
                        reason = "http_401_unauthorized"
                    elif status_code == 429:
                        reason = "http_429_rate_limited"
                    else:
                        reason = f"http_{status_code}:{safe_detail}"
                    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                    self._record(OpenRouterTelemetry(
                        requested_model=self.model,
                        request_id=response.headers.get("x-request-id") or tid,
                        latency_ms=latency_ms,
                        http_status=status_code,
                        failure_reason=reason,
                    ))
                    raise OpenRouterHTTPError(status_code, reason)
                data = response.json()
        except (OpenRouterHTTPError, RequestBudgetExceededError, ZeroCostVerificationError):
            raise
        except Exception as exc:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            safe_exc = scrub_secrets(str(exc), [self.api_key])
            reason = f"{type(exc).__name__}:{safe_exc}"
            self._record(OpenRouterTelemetry(
                requested_model=self.model,
                request_id=tid,
                latency_ms=latency_ms,
                http_status=status_code,
                failure_reason=reason,
            ))
            raise type(exc)(safe_exc) if isinstance(exc, httpx.TimeoutException) else RuntimeError(reason) from None

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        usage = data.get("usage") or {}
        cost_val = usage.get("cost")
        try:
            cost_usd = float(cost_val) if cost_val is not None else 0.0
        except (TypeError, ValueError):
            cost_usd = None

        choices = data.get("choices") or []
        if not choices:
            self._record(OpenRouterTelemetry(
                requested_model=self.model,
                returned_model=data.get("model"),
                request_id=data.get("id") or tid,
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
                usage_cost_usd=cost_usd,
                latency_ms=latency_ms,
                http_status=status_code,
                failure_reason="empty_choices",
            ))
            raise ValueError("OpenRouter returned no choices")
        message = choices[0].get("message") or {}
        if message.get("tool_calls") or message.get("function_call"):
            self._record(OpenRouterTelemetry(
                requested_model=self.model,
                returned_model=data.get("model"),
                request_id=data.get("id") or tid,
                latency_ms=latency_ms,
                http_status=status_code,
                failure_reason="forbidden_tool_calls",
            ))
            raise ValueError("LLM tool calls are forbidden")
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            self._record(OpenRouterTelemetry(
                requested_model=self.model,
                returned_model=data.get("model"),
                request_id=data.get("id") or tid,
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
                usage_cost_usd=cost_usd,
                latency_ms=latency_ms,
                http_status=status_code,
                failure_reason="empty_content",
            ))
            raise ValueError("OpenRouter returned empty content")

        self._record(OpenRouterTelemetry(
            requested_model=self.model,
            returned_model=str(data.get("model") or self.model),
            request_id=str(data.get("id") or tid),
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            usage_cost_usd=cost_usd,
            latency_ms=latency_ms,
            http_status=status_code,
            failure_reason=None,
        ))
        return content


def openrouter_status(
    environ: Optional[Mapping[str, str]] = None,
    *,
    manager: Any = None,
    model_id: str = OPENROUTER_MODEL_GLM_53_FREE,
) -> Dict[str, Any]:
    """Secret-free status snapshot for OpenRouter integration."""
    env = os.environ if environ is None else environ
    env_key_present = bool((env.get("OPENROUTER_API_KEY") or "").strip())
    vault_profile_present = False
    vault_tested = False
    if manager is not None:
        try:
            for prof in manager.list_models(enabled_only=False):
                if "openrouter" in str(getattr(prof, "provider_name", "")).lower() or "openrouter.ai" in str(
                    getattr(prof, "endpoint", "")
                ).lower():
                    vault_profile_present = True
                    if getattr(prof, "connection_tested", False) and getattr(prof, "enabled", False):
                        vault_tested = True
        except Exception:
            pass
    credential_source = (
        "vault"
        if vault_tested
        else ("env:OPENROUTER_API_KEY" if env_key_present else "none")
    )
    return {
        "provider": OPENROUTER_PROFILE_ID,
        "base_url": OPENROUTER_BASE_URL,
        "model": model_id,
        "default_provider": False,
        "opt_in_only": True,
        "zero_cost_only": True,
        "free_tier_limits": {"rpm": FREE_TIER_MAX_RPM, "rpd": FREE_TIER_MAX_RPD},
        "env_key_present": env_key_present,
        "vault_profile_present": vault_profile_present,
        "vault_tested_and_enabled": vault_tested,
        "credential_source": credential_source,
        "ready": bool(env_key_present or vault_tested),
        "reason": "ready_opt_in" if (env_key_present or vault_tested) else "api_key_missing",
    }
