"""Model-agnostic AI Provider Manager with mandatory connection test gate (Phase 8)."""
from __future__ import annotations

import json
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import aiosqlite
import httpx

from .models import (
    ModelProfile,
    PROVIDER_PRESETS,
    ProviderCategory,
    ProviderProtocol,
)
from .secrets import EncryptedSecretStore


class ProviderConfigError(ValueError):
    """Raised when a model provider configuration is invalid."""


class ProviderNotTestedError(RuntimeError):
    """Raised when attempting to enable or invoke a model before test_connection() passes."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _validate_endpoint(endpoint: str) -> str:
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ProviderConfigError("endpoint must be a non-empty URL")
    cleaned = endpoint.strip().rstrip("/")
    parts = urlsplit(cleaned)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ProviderConfigError(f"invalid provider endpoint URL: {cleaned!r}")
    if parts.username or parts.password or "@" in (parts.netloc or ""):
        raise ProviderConfigError("provider endpoint must not embed credentials in URL")
    return cleaned


def _scrub_error(text: str, secret: Optional[str]) -> str:
    cleaned = str(text)[:300]
    if secret:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _build_wire_request(
    profile: ModelProfile,
    api_key: Optional[str],
    *,
    prompt: str,
    system_prompt: str,
    max_output_tokens: int,
    temperature: float,
    extra_parameters: Optional[Dict[str, Any]] = None,
) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
    endpoint = profile.endpoint.rstrip("/")
    headers: Dict[str, str] = {"Content-Type": "application/json"}
    params = dict(profile.parameters_dict())
    if extra_parameters:
        params.update(extra_parameters)

    if profile.protocol == ProviderProtocol.OPENAI_CHAT:
        url = f"{endpoint}/chat/completions"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        messages: List[Dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        body: Dict[str, Any] = {
            "model": profile.model_identifier,
            "messages": messages,
            "max_tokens": int(max_output_tokens),
            "temperature": float(temperature),
        }
        body.update(params)
        return url, headers, body

    if profile.protocol == ProviderProtocol.ANTHROPIC_MESSAGES:
        url = f"{endpoint}/messages"
        if api_key:
            headers["x-api-key"] = api_key
        headers.setdefault("anthropic-version", "2023-06-01")
        body = {
            "model": profile.model_identifier,
            "max_tokens": int(max_output_tokens),
            "temperature": float(temperature),
            "messages": [{"role": "user", "content": prompt}],
        }
        if system_prompt:
            body["system"] = system_prompt
        body.update(params)
        return url, headers, body

    if profile.protocol == ProviderProtocol.GEMINI_GENERATE_CONTENT:
        model_name = profile.model_identifier.removeprefix("models/")
        url = f"{endpoint}/models/{model_name}:generateContent"
        if api_key:
            headers["x-goog-api-key"] = api_key
        body = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {
                "maxOutputTokens": int(max_output_tokens),
                "temperature": float(temperature),
            },
        }
        if system_prompt:
            body["systemInstruction"] = {"parts": [{"text": system_prompt}]}
        body.update(params)
        return url, headers, body

    if profile.protocol == ProviderProtocol.OLLAMA_CHAT:
        url = f"{endpoint}/api/chat"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        body = {
            "model": profile.model_identifier,
            "messages": messages,
            "stream": False,
            "options": {
                "num_predict": int(max_output_tokens),
                "temperature": float(temperature),
            },
        }
        body.update(params)
        return url, headers, body

    raise ProviderConfigError(f"unsupported protocol: {profile.protocol}")


def _parse_wire_response(
    protocol: ProviderProtocol,
    data: Dict[str, Any],
    fallback_input_tokens: int,
) -> Tuple[str, int, int]:
    if protocol == ProviderProtocol.OPENAI_CHAT:
        choices = data.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise ValueError("OpenAI-compatible response missing choices[0]")
        content = choices[0].get("message", {}).get("content")
        if not isinstance(content, str):
            raise ValueError("OpenAI-compatible response missing message.content")
        usage = data.get("usage") or {}
        in_tok = int(usage.get("prompt_tokens", fallback_input_tokens))
        out_tok = int(usage.get("completion_tokens", max(1, len(content) // 4)))
        return content, in_tok, out_tok

    if protocol == ProviderProtocol.ANTHROPIC_MESSAGES:
        blocks = data.get("content") or []
        texts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        if not texts:
            raise ValueError("Anthropic response missing text content block")
        content = "".join(texts)
        usage = data.get("usage") or {}
        in_tok = int(usage.get("input_tokens", fallback_input_tokens))
        out_tok = int(usage.get("output_tokens", max(1, len(content) // 4)))
        return content, in_tok, out_tok

    if protocol == ProviderProtocol.GEMINI_GENERATE_CONTENT:
        candidates = data.get("candidates") or []
        if not candidates or not isinstance(candidates[0], dict):
            raise ValueError("Gemini response missing candidates[0]")
        parts = candidates[0].get("content", {}).get("parts") or []
        texts = [p.get("text", "") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
        if not texts:
            raise ValueError("Gemini response missing candidate text part")
        content = "".join(texts)
        meta = data.get("usageMetadata") or {}
        in_tok = int(meta.get("promptTokenCount", fallback_input_tokens))
        out_tok = int(meta.get("candidatesTokenCount", max(1, len(content) // 4)))
        return content, in_tok, out_tok

    if protocol == ProviderProtocol.OLLAMA_CHAT:
        message = data.get("message") or {}
        content = message.get("content")
        if not isinstance(content, str):
            raise ValueError("Ollama response missing message.content")
        in_tok = int(data.get("prompt_eval_count", fallback_input_tokens))
        out_tok = int(data.get("eval_count", max(1, len(content) // 4)))
        return content, in_tok, out_tok

    raise ProviderConfigError(f"unsupported protocol: {protocol}")


class ModelProviderManager:
    """CRUD registry, SQLite persistence, secret integration & live connection probe."""

    def __init__(
        self,
        *,
        db_path: Optional[str] = None,
        secret_store: Optional[EncryptedSecretStore] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.db_path = db_path
        self.secret_store = secret_store or EncryptedSecretStore(db_path=db_path)
        self._transport = transport
        self._conn: Optional[aiosqlite.Connection] = None
        self._profiles: Dict[str, ModelProfile] = {}
        self._default_model_id: Optional[str] = None
        self._fallback_model_ids: List[str] = []
        self._client: Optional[httpx.AsyncClient] = None

    async def connect(self) -> None:
        await self.secret_store.connect()
        if self.db_path is None or self._conn is not None:
            return
        self._conn = await aiosqlite.connect(self.db_path)
        await self._conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_model_profiles (
                model_id TEXT PRIMARY KEY,
                profile_json TEXT NOT NULL
            )
        """)
        await self._conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_router_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            )
        """)
        await self._conn.commit()
        async with self._conn.execute("SELECT profile_json FROM ai_model_profiles") as cur:
            async for (profile_json,) in cur:
                prof = ModelProfile.from_dict(json.loads(profile_json))
                self._profiles[prof.model_id] = prof
        async with self._conn.execute(
            "SELECT key, value_json FROM ai_router_settings"
        ) as cur:
            async for key, value_json in cur:
                val = json.loads(value_json)
                if key == "default_model_id":
                    self._default_model_id = val
                elif key == "fallback_model_ids":
                    self._fallback_model_ids = list(val or [])

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        if self._conn is not None:
            await self._conn.close()
            self._conn = None
        await self.secret_store.close()

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                trust_env=False,
                follow_redirects=False,
                transport=self._transport,
            )
        return self._client

    async def _persist_profile(self, profile: ModelProfile) -> None:
        if self._conn is None:
            return
        await self._conn.execute(
            """
            INSERT INTO ai_model_profiles (model_id, profile_json)
            VALUES (?, ?)
            ON CONFLICT(model_id) DO UPDATE SET profile_json = excluded.profile_json
            """,
            (profile.model_id, json.dumps(profile.to_dict(), ensure_ascii=False)),
        )
        await self._conn.commit()

    async def _persist_setting(self, key: str, value: Any) -> None:
        if self._conn is None:
            return
        await self._conn.execute(
            """
            INSERT INTO ai_router_settings (key, value_json)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json
            """,
            (key, json.dumps(value, ensure_ascii=False)),
        )
        await self._conn.commit()

    async def register_model(
        self,
        *,
        model_id: str,
        provider_name: str,
        category: ProviderCategory,
        protocol: ProviderProtocol,
        endpoint: str,
        model_identifier: str,
        api_key: Optional[str] = None,
        context_window_tokens: int = 8192,
        max_output_tokens: int = 1024,
        cost_per_1k_input_usd: float = 0.0,
        cost_per_1k_output_usd: float = 0.0,
        rate_limit_rpm: int = 60,
        timeout_seconds: float = 30.0,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> ModelProfile:
        if not model_id or not isinstance(model_id, str):
            raise ProviderConfigError("model_id must be a non-empty string")
        if not model_identifier or not isinstance(model_identifier, str):
            raise ProviderConfigError("model_identifier must be a non-empty string")
        clean_endpoint = _validate_endpoint(endpoint)
        secret_id: Optional[str] = None
        if api_key:
            secret_id = f"ai_model:{model_id}"
            await self.secret_store.put_secret(secret_id, api_key)
        profile = ModelProfile(
            model_id=model_id.strip(),
            provider_name=provider_name.strip(),
            category=category,
            protocol=protocol,
            endpoint=clean_endpoint,
            model_identifier=model_identifier.strip(),
            secret_id=secret_id,
            enabled=False,
            connection_tested=False,
            context_window_tokens=int(context_window_tokens),
            max_output_tokens=int(max_output_tokens),
            cost_per_1k_input_usd=float(cost_per_1k_input_usd),
            cost_per_1k_output_usd=float(cost_per_1k_output_usd),
            rate_limit_rpm=int(rate_limit_rpm),
            timeout_seconds=float(timeout_seconds),
            parameters=tuple(sorted((parameters or {}).items())),
        )
        self._profiles[profile.model_id] = profile
        await self._persist_profile(profile)
        return profile

    async def register_from_preset(
        self,
        preset_id: str,
        *,
        model_id: str,
        model_identifier: str,
        api_key: Optional[str] = None,
        endpoint: Optional[str] = None,
        **kwargs: Any,
    ) -> ModelProfile:
        preset = PROVIDER_PRESETS.get(preset_id.lower())
        if preset is None:
            raise ProviderConfigError(f"unknown provider preset: {preset_id!r}")
        return await self.register_model(
            model_id=model_id,
            provider_name=preset.provider_name,
            category=preset.category,
            protocol=preset.protocol,
            endpoint=endpoint or preset.default_endpoint,
            model_identifier=model_identifier,
            api_key=api_key,
            **kwargs,
        )

    async def update_model(
        self,
        model_id: str,
        *,
        endpoint: Optional[str] = None,
        protocol: Optional[ProviderProtocol] = None,
        model_identifier: Optional[str] = None,
        api_key: Optional[str] = None,
        context_window_tokens: Optional[int] = None,
        max_output_tokens: Optional[int] = None,
        cost_per_1k_input_usd: Optional[float] = None,
        cost_per_1k_output_usd: Optional[float] = None,
        rate_limit_rpm: Optional[int] = None,
        timeout_seconds: Optional[float] = None,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> ModelProfile:
        profile = self._profiles.get(model_id)
        if profile is None:
            raise KeyError(f"model not found: {model_id!r}")
        requires_retest = False
        new_endpoint = profile.endpoint
        if endpoint is not None:
            new_endpoint = _validate_endpoint(endpoint)
            if new_endpoint != profile.endpoint:
                requires_retest = True
        new_protocol = profile.protocol
        if protocol is not None and protocol != profile.protocol:
            new_protocol = protocol
            requires_retest = True
        new_identifier = profile.model_identifier
        if model_identifier is not None and model_identifier.strip() != profile.model_identifier:
            new_identifier = model_identifier.strip()
            requires_retest = True
        new_secret_id = profile.secret_id
        if api_key is not None:
            new_secret_id = f"ai_model:{model_id}"
            await self.secret_store.put_secret(new_secret_id, api_key)
            requires_retest = True

        updated = replace(
            profile,
            endpoint=new_endpoint,
            protocol=new_protocol,
            model_identifier=new_identifier,
            secret_id=new_secret_id,
            enabled=False if requires_retest else profile.enabled,
            connection_tested=False if requires_retest else profile.connection_tested,
            context_window_tokens=(
                int(context_window_tokens) if context_window_tokens is not None else profile.context_window_tokens
            ),
            max_output_tokens=(
                int(max_output_tokens) if max_output_tokens is not None else profile.max_output_tokens
            ),
            cost_per_1k_input_usd=(
                float(cost_per_1k_input_usd) if cost_per_1k_input_usd is not None else profile.cost_per_1k_input_usd
            ),
            cost_per_1k_output_usd=(
                float(cost_per_1k_output_usd) if cost_per_1k_output_usd is not None else profile.cost_per_1k_output_usd
            ),
            rate_limit_rpm=int(rate_limit_rpm) if rate_limit_rpm is not None else profile.rate_limit_rpm,
            timeout_seconds=float(timeout_seconds) if timeout_seconds is not None else profile.timeout_seconds,
            parameters=tuple(sorted(parameters.items())) if parameters is not None else profile.parameters,
        )
        self._profiles[model_id] = updated
        await self._persist_profile(updated)
        return updated

    async def remove_model(self, model_id: str) -> None:
        profile = self._profiles.pop(model_id, None)
        if profile is None:
            return
        if profile.secret_id:
            await self.secret_store.delete_secret(profile.secret_id)
        if self._default_model_id == model_id:
            self._default_model_id = None
            await self._persist_setting("default_model_id", None)
        if model_id in self._fallback_model_ids:
            self._fallback_model_ids = [m for m in self._fallback_model_ids if m != model_id]
            await self._persist_setting("fallback_model_ids", self._fallback_model_ids)
        if self._conn is not None:
            await self._conn.execute("DELETE FROM ai_model_profiles WHERE model_id = ?", (model_id,))
            await self._conn.commit()

    async def set_enabled(self, model_id: str, enabled: bool) -> ModelProfile:
        profile = self._profiles.get(model_id)
        if profile is None:
            raise KeyError(f"model not found: {model_id!r}")
        if enabled and not profile.connection_tested:
            raise ProviderNotTestedError(
                f"model {model_id!r} cannot be enabled before test_connection() succeeds"
            )
        updated = replace(profile, enabled=bool(enabled))
        self._profiles[model_id] = updated
        await self._persist_profile(updated)
        return updated

    async def set_default_model(self, model_id: Optional[str]) -> None:
        if model_id is not None and model_id not in self._profiles:
            raise KeyError(f"model not found: {model_id!r}")
        self._default_model_id = model_id
        await self._persist_setting("default_model_id", model_id)

    async def set_fallback_models(self, model_ids: List[str]) -> None:
        for mid in model_ids:
            if mid not in self._profiles:
                raise KeyError(f"fallback model not found: {mid!r}")
        self._fallback_model_ids = list(dict.fromkeys(model_ids))
        await self._persist_setting("fallback_model_ids", self._fallback_model_ids)

    @property
    def default_model_id(self) -> Optional[str]:
        return self._default_model_id

    @property
    def fallback_model_ids(self) -> List[str]:
        return list(self._fallback_model_ids)

    def get_model(self, model_id: str) -> Optional[ModelProfile]:
        return self._profiles.get(model_id)

    def list_models(self, *, enabled_only: bool = False) -> List[ModelProfile]:
        models = sorted(self._profiles.values(), key=lambda m: m.model_id)
        return [m for m in models if not enabled_only or m.enabled]

    async def _send_raw(
        self,
        profile: ModelProfile,
        *,
        prompt: str,
        system_prompt: str,
        max_output_tokens: int,
        temperature: float,
        extra_parameters: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, int, int, float]:
        api_key = await self.secret_store.get_secret(profile.secret_id) if profile.secret_id else None
        url, headers, body = _build_wire_request(
            profile,
            api_key,
            prompt=prompt,
            system_prompt=system_prompt,
            max_output_tokens=max_output_tokens,
            temperature=temperature,
            extra_parameters=extra_parameters,
        )
        client = self._get_client()
        started = time.monotonic()
        try:
            resp = await client.post(
                url,
                headers=headers,
                json=body,
                timeout=profile.timeout_seconds,
            )
            elapsed_ms = (time.monotonic() - started) * 1000.0
            if resp.status_code >= 400:
                raise RuntimeError(
                    f"provider {profile.model_id!r} returned HTTP {resp.status_code}: "
                    f"{_scrub_error(resp.text, api_key)}"
                )
            data = resp.json()
            est_in = max(1, (len(system_prompt) + len(prompt) + 3) // 4)
            content, in_tok, out_tok = _parse_wire_response(profile.protocol, data, est_in)
            return content, in_tok, out_tok, elapsed_ms
        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"provider {profile.model_id!r} transport error: {_scrub_error(str(exc), api_key)}"
            ) from None

    async def test_connection(self, model_id: str) -> Tuple[bool, str]:
        """Execute a minimal live handshake probe before enabling the model."""
        profile = self._profiles.get(model_id)
        if profile is None:
            raise KeyError(f"model not found: {model_id!r}")
        now = _utc_now_iso()
        try:
            content, _in_tok, _out_tok, elapsed_ms = await self._send_raw(
                profile,
                prompt="Reply with OK.",
                system_prompt="Connection health probe.",
                max_output_tokens=16,
                temperature=0.0,
            )
            if not content.strip():
                raise ValueError("empty response content from provider")
            updated = replace(
                profile,
                connection_tested=True,
                last_tested_at=now,
                last_test_error=None,
            )
            self._profiles[model_id] = updated
            await self._persist_profile(updated)
            return True, f"connection verified in {elapsed_ms:.0f}ms"
        except Exception as exc:
            err = str(exc)[:240]
            updated = replace(
                profile,
                connection_tested=False,
                enabled=False,
                last_tested_at=now,
                last_test_error=err,
            )
            self._profiles[model_id] = updated
            await self._persist_profile(updated)
            return False, err

    async def invoke_model(
        self,
        model_id: str,
        *,
        prompt: str,
        system_prompt: str = "",
        max_output_tokens: int = 512,
        temperature: float = 0.2,
        extra_parameters: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, int, int, float]:
        profile = self._profiles.get(model_id)
        if profile is None:
            raise KeyError(f"model not found: {model_id!r}")
        if not profile.connection_tested:
            raise ProviderNotTestedError(
                f"model {model_id!r} cannot be invoked before test_connection() succeeds"
            )
        if not profile.enabled:
            raise ProviderConfigError(f"model {model_id!r} is disabled")
        return await self._send_raw(
            profile,
            prompt=prompt,
            system_prompt=system_prompt,
            max_output_tokens=max_output_tokens,
            temperature=temperature,
            extra_parameters=extra_parameters,
        )


def _parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Minimal safe subset YAML parser (nested mappings & scalars, no tags/exec)."""
    root: Dict[str, Any] = {}
    stack: List[Tuple[int, Dict[str, Any]]] = [(-1, root)]
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if ":" not in line:
            continue
        key, raw_val = line.strip().split(":", 1)
        key = key.strip()
        raw_val = raw_val.strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        if raw_val == "":
            child: Dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        else:
            lowered = raw_val.lower()
            if lowered == "true":
                val: Any = True
            elif lowered == "false":
                val = False
            elif lowered in ("null", "none", "~"):
                val = None
            else:
                if (raw_val.startswith('"') and raw_val.endswith('"')) or (
                    raw_val.startswith("'") and raw_val.endswith("'")
                ):
                    val = raw_val[1:-1]
                else:
                    try:
                        val = int(raw_val)
                    except ValueError:
                        try:
                            val = float(raw_val)
                        except ValueError:
                            val = raw_val
            parent[key] = val
    return root


def load_ai_config(path: str | Path) -> Dict[str, Any]:
    """Safely load AI configuration from JSON, TOML, or simple YAML without unsafe eval."""
    cfg_path = Path(path)
    text = cfg_path.read_text(encoding="utf-8")
    suffix = cfg_path.suffix.lower()
    if suffix == ".json":
        return dict(json.loads(text))
    if suffix == ".toml":
        import tomli

        return dict(tomli.loads(text))
    return _parse_simple_yaml(text)
