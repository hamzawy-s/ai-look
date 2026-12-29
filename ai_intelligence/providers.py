"""Replaceable OpenAI-compatible LLM provider profiles.

Profiles contain endpoints and model names only. Secrets are read from the
environment variable named by each profile and are never stored in config or
echoed in status snapshots.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterable, Mapping, Optional

from .security import sanitize_endpoint_url


@dataclass(frozen=True)
class LLMProviderProfile:
    name: str
    base_url: str
    model: str
    api_key_env: Optional[str] = None
    enabled: bool = True
    timeout_seconds: float = 60.0
    extra_payload: Dict[str, Any] = field(default_factory=dict)
    zero_cost_only: bool = False
    purpose: str = ""
    notes: str = ""

    @property
    def requires_api_key(self) -> bool:
        return self.api_key_env is not None

    def api_key(self, environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
        if not self.api_key_env:
            return None
        env = os.environ if environ is None else environ
        return (env.get(self.api_key_env) or "").strip() or None

    def public_dict(self, environ: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        safe_url, had_creds = sanitize_endpoint_url(self.base_url)
        return {
            "name": self.name,
            "enabled": self.enabled,
            "base_url": safe_url or "",
            "url_had_embedded_credentials": had_creds,
            "model": self.model,
            "api_key_env": self.api_key_env,
            "api_key_present": bool(self.api_key(environ)) if self.requires_api_key else None,
            "timeout_seconds": self.timeout_seconds,
            "zero_cost_only": self.zero_cost_only,
            "purpose": self.purpose,
            "notes": self.notes,
        }


PROFILES: Dict[str, LLMProviderProfile] = {
    "deterministic": LLMProviderProfile(
        name="deterministic",
        base_url="http://127.0.0.1:8080/v1",
        model="none",
        enabled=False,
        purpose="Offline fallback; no LLM call.",
        notes="Always available and authoritative fields remain deterministic.",
    ),
    "local-small": LLMProviderProfile(
        name="local-small",
        base_url="http://127.0.0.1:8080/v1",
        model="qwen3.5-2b-q4_k_m",
        timeout_seconds=300.0,
        purpose="Optional small llama.cpp/Ollama-compatible local server.",
        notes="Optional local serving endpoint; disabled unless configured and reachable.",
    ),
    "groq-qwen": LLMProviderProfile(
        name="groq-qwen",
        base_url="https://api.groq.com/openai/v1",
        model="qwen/qwen3.8-27b",
        api_key_env="GROQ_API_KEY",
        timeout_seconds=60.0,
        extra_payload={"reasoning_effort": "none"},
        purpose="Optional remote profile for Arabic/English structured reports.",
        notes="Requires GROQ_API_KEY in backend environment only. Contract accuracy unmeasured on heldout.",
    ),
    "groq-gpt-oss": LLMProviderProfile(
        name="groq-gpt-oss",
        base_url="https://api.groq.com/openai/v1",
        model="openai/gpt-oss-120b",
        api_key_env="GROQ_API_KEY",
        timeout_seconds=60.0,
        extra_payload={"reasoning_effort": "low"},
        purpose="Alternative reasoning/structured-output profile on Groq.",
        notes="Validate Arabic quality before selecting as default.",
    ),
    "openrouter-glm-5.3-free": LLMProviderProfile(
        name="openrouter-glm-5.3-free",
        base_url="https://openrouter.ai/api/v1",
        model="z-ai/glm-5.3:free",
        api_key_env="OPENROUTER_API_KEY",
        timeout_seconds=90.0,
        zero_cost_only=True,
        purpose="Optional pinned zero-cost external benchmark model via OpenRouter.",
        notes="Requires a freshly rotated OPENROUTER_API_KEY (Vault or env). Enforces $0 pricing, 20 RPM / 50 RPD budget, zero retries on 401/429. Not default.",
    ),
    "openrouter-free": LLMProviderProfile(
        name="openrouter-free",
        base_url="https://openrouter.ai/api/v1",
        model="openrouter/free",
        api_key_env="OPENROUTER_API_KEY",
        timeout_seconds=90.0,
        zero_cost_only=True,
        purpose="Optional free-router fallback; model selection varies by request.",
        notes="Free variants are rate-limited and not suitable for reproducible primary benchmarks.",
    ),
    "huggingface": LLMProviderProfile(
        name="huggingface",
        base_url="https://router.huggingface.co/v1",
        model="openai/gpt-oss-120b:fastest",
        api_key_env="HF_TOKEN",
        timeout_seconds=90.0,
        purpose="Pay-as-you-go Inference Providers router.",
        notes="Free HF accounts have no included Inference Providers credits.",
    ),
    "ollama-cloud": LLMProviderProfile(
        name="ollama-cloud",
        base_url="https://ollama.com/v1",
        model="gpt-oss:120b",
        api_key_env="OLLAMA_API_KEY",
        timeout_seconds=90.0,
        purpose="Low-cost pay-as-you-go Ollama Cloud profile.",
        notes="Cloud usage is billed per token; no free production quota is assumed.",
    ),
    "qlora-qwen25-1.5b": LLMProviderProfile(
        name="qlora-qwen25-1.5b",
        base_url="http://127.0.0.1:8001/v1",
        model="ai-look-qlora-qwen2.5-1.5b",
        enabled=False,
        timeout_seconds=60.0,
        purpose="QLoRA adapter (Qwen2.5-1.5B-Instruct, Apache-2.0) explainer.",
        notes="Weights are excluded from Git. Disabled until AI_LOOK_QLORA_BASE_URL points at a ready OpenAI-compatible endpoint.",
    ),
}


def list_profiles() -> Iterable[LLMProviderProfile]:
    return PROFILES.values()


def get_profile(name: Optional[str]) -> LLMProviderProfile:
    key = (name or "deterministic").strip().lower()
    try:
        return PROFILES[key]
    except KeyError as exc:
        choices = ", ".join(sorted(PROFILES))
        raise ValueError(f"Unknown LLM profile '{name}'. Choices: {choices}") from exc


def _truthy(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def resolve_profile(name: Optional[str], environ: Optional[Mapping[str, str]] = None) -> LLMProviderProfile:
    """Resolve profile with environment overrides; strips unsafe URL credentials."""
    env = os.environ if environ is None else environ
    profile = get_profile(name)
    if profile.name == "qlora-qwen25-1.5b":
        raw_base = (env.get("AI_LOOK_QLORA_BASE_URL") or "").strip()
        safe_url, had_creds = sanitize_endpoint_url(raw_base)
        model = (env.get("AI_LOOK_QLORA_MODEL") or "").strip()
        timeout_raw = (env.get("AI_LOOK_QLORA_TIMEOUT_SECONDS") or "").strip()
        overrides: Dict[str, Any] = {}
        if had_creds:
            overrides["base_url"] = safe_url or ""
            overrides["enabled"] = False
        elif safe_url:
            overrides["base_url"] = safe_url
            overrides["enabled"] = True
        elif _truthy(env.get("AI_LOOK_QLORA_ENABLED")):
            overrides["enabled"] = True
        if model:
            overrides["model"] = model
        if timeout_raw:
            try:
                overrides["timeout_seconds"] = min(max(float(timeout_raw), 1.0), 600.0)
            except ValueError:
                pass
        key_env = (env.get("AI_LOOK_QLORA_API_KEY_ENV") or "").strip()
        if key_env:
            overrides["api_key_env"] = key_env
        if overrides:
            profile = replace(profile, **overrides)
    elif profile.name == "groq-qwen":
        timeout_raw = (env.get("AI_LOOK_GROQ_TIMEOUT_SECONDS") or "").strip()
        if timeout_raw:
            try:
                profile = replace(
                    profile,
                    timeout_seconds=min(max(float(timeout_raw), 1.0), 600.0),
                )
            except ValueError:
                pass
    return profile
