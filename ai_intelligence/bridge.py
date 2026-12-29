"""Bridge between AI Intelligence Layer and existing ModelProviderManager vault.

Avoids duplicating provider registries or encrypted credential stores:
- Reads/writes secrets exclusively through ``adapters.shared.ai.manager``.
- Allows validated report generation to route through QLoRA -> Groq -> any
  enabled & connection-tested Vault provider -> deterministic EN/AR template.
"""
from __future__ import annotations

import asyncio
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from .enrichment import FindingEnricher, default_enricher
from .ml_rag_pipeline import run_ml_rag_pipeline
from .providers import list_profiles, resolve_profile
from .report_engine import OpenAICompatibleLLM
from .security import scrub_secrets
from .serving import ProviderSlot, build_explainer_chain, serving_status

ROUTABLE_PROFILES = (
    "groq-qwen",
    "groq-gpt-oss",
    "openrouter-glm-5.3-free",
    "openrouter-free",
    "huggingface",
    "ollama-cloud",
    "local-small",
)


class ManagerBackedLLM(OpenAICompatibleLLM):
    """OpenAICompatibleLLM adapter delegating calls to ModelProviderManager."""

    def __init__(
        self,
        manager: Any,
        model_id: str,
        *,
        model_name: str,
        enabled: bool = True,
        timeout: float = 60.0,
        runner: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        super().__init__(
            enabled=enabled,
            base_url="vault://model-provider-manager",
            model=model_name,
            timeout=timeout,
            provider=f"vault:{model_id}",
        )
        self._manager = manager
        self._model_id = model_id
        self._runner = runner

    def complete_json(
        self, messages: List[Dict[str, str]], *, trace_id: Optional[str] = None
    ) -> str:
        if not self.enabled:
            raise RuntimeError("LLM is disabled")
        system_prompt = "\n".join(m["content"] for m in messages if m.get("role") == "system")
        user_prompt = "\n".join(m["content"] for m in messages if m.get("role") != "system")
        coro = self._manager.invoke_model(
            self._model_id,
            prompt=user_prompt,
            system_prompt=system_prompt,
            max_output_tokens=2500,
            temperature=0.1,
        )
        try:
            if self._runner is not None:
                content, _in_tok, _out_tok, _ms = self._runner(coro)
            else:
                try:
                    asyncio.get_running_loop()
                except RuntimeError:
                    content, _in_tok, _out_tok, _ms = asyncio.run(coro)
                else:
                    raise RuntimeError(
                        "ManagerBackedLLM invoked inside active event loop without sync runner"
                    )
        except Exception as exc:
            raise RuntimeError(f"vault_provider_error:{scrub_secrets(str(exc))}") from None
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Vault provider returned empty content")
        return content


def vault_provider_slots(
    manager: Any,
    *,
    runner: Optional[Callable[[Any], Any]] = None,
) -> List[ProviderSlot]:
    """Build ProviderSlots for enabled & tested providers in ModelProviderManager."""
    if manager is None:
        return []
    slots: List[ProviderSlot] = []
    for profile in manager.list_models(enabled_only=True):
        if not getattr(profile, "connection_tested", False):
            continue
        llm = ManagerBackedLLM(
            manager,
            profile.model_id,
            model_name=profile.model_identifier,
            enabled=True,
            timeout=profile.timeout_seconds,
            runner=runner,
        )
        slots.append(ProviderSlot(f"vault:{profile.model_id}", llm))
    return slots


def llm_status(environ: Optional[Mapping[str, str]] = None, *, probe: bool = False) -> Dict[str, Any]:
    """Secret-safe public status of every LLM profile and serving chain."""
    return {
        "profiles": [resolve_profile(p.name, environ).public_dict(environ) for p in list_profiles()],
        "default_profile": "deterministic",
        "llm_opt_in": True,
        "deterministic_fallback": True,
        "validator": "structured_report+citation_allowlist+citation_cwe_filter",
        "serving": serving_status(environ, probe=probe),
    }


def generate_validated_report(
    findings: Sequence[Dict[str, Any]],
    *,
    coverage: Optional[Sequence[Dict[str, Any]]] = None,
    language: str = "en",
    audience: str = "technical",
    use_llm: bool = False,
    llm_profile: Optional[str] = None,
    enricher: Optional[FindingEnricher] = None,
    batch_size: Optional[int] = None,
    project_id: Optional[str] = None,
    environ: Optional[Mapping[str, str]] = None,
    probe_adapter: bool = True,
    extra_slots: Optional[Sequence[ProviderSlot]] = None,
    zero_cost_verifier: Optional[Callable[[str], Dict[str, Any]]] = None,
    llm_transport: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run ML (when ready) -> RAG -> authoritative lookup -> validated report."""
    active_enricher = enricher or default_enricher()
    llm = OpenAICompatibleLLM(enabled=False)
    llm_chain = None
    profile_name: Optional[str] = None

    if use_llm and not llm_profile:
        llm_chain = build_explainer_chain(
            environ=environ,
            probe_adapter=probe_adapter,
            extra_slots=extra_slots,
            batch_size=batch_size,
        )
        chain_names = [s.name for s in llm_chain.slots] + ["deterministic"]
        profile_name = "chain:" + ">".join(chain_names)
    elif use_llm:
        profile = resolve_profile(llm_profile, environ)
        profile_name = profile.name
        if profile.name == "openrouter-glm-5.3-free":
            from .openrouter import OpenRouterLLM, verify_model_zero_cost

            vault_or_slot = next(
                (
                    s for s in (extra_slots or ())
                    if s.usable and "openrouter" in str(getattr(s.llm, "model", "") or s.name).lower()
                ),
                None,
            )
            key = profile.api_key(environ)
            if vault_or_slot is not None:
                llm_chain = build_explainer_chain(environ={}, probe_adapter=False)
                llm_chain.slots = [vault_or_slot]
            elif not key and llm_transport is None:
                llm_chain = build_explainer_chain(environ={}, probe_adapter=False)
                llm_chain.slots = [ProviderSlot(profile.name, None, skip_reason="api_key_missing")]
            elif not probe_adapter and zero_cost_verifier is None and llm_transport is None:
                llm_chain = build_explainer_chain(environ={}, probe_adapter=False)
                llm_chain.slots = [ProviderSlot(profile.name, None, skip_reason="offline_zero_cost_unprobed")]
            else:
                try:
                    zc = (zero_cost_verifier or verify_model_zero_cost)(profile.model)
                except Exception as exc:
                    zc = {"verified_zero_cost": False, "reason": f"probe_error:{type(exc).__name__}"}
                if not zc.get("verified_zero_cost"):
                    llm_chain = build_explainer_chain(environ={}, probe_adapter=False)
                    llm_chain.slots = [ProviderSlot(
                        profile.name, None, skip_reason=f"zero_cost_rejected:{zc.get('reason')}"
                    )]
                else:
                    llm = OpenRouterLLM(
                        enabled=True,
                        base_url=profile.base_url,
                        model=profile.model,
                        api_key=key,
                        timeout=profile.timeout_seconds,
                        zero_cost_only=True,
                        zero_cost_verified=True,
                        transport=llm_transport,
                        extra_payload=dict(profile.extra_payload),
                    )
        else:
            llm = OpenAICompatibleLLM(
                enabled=bool(profile.enabled and (profile.api_key(environ) or not profile.requires_api_key)),
                base_url=profile.base_url,
                model=profile.model,
                api_key=profile.api_key(environ),
                extra_payload=dict(profile.extra_payload),
                provider=profile.name,
                timeout=profile.timeout_seconds,
            )
            # If profile wasn't usable (e.g., missing API key or disabled), record explicit skip reason.
            if not llm.enabled:
                if profile.name == "qlora-qwen25-1.5b":
                    skip_reason = "adapter_absent:not_configured"
                elif profile.requires_api_key and not profile.api_key(environ):
                    skip_reason = "api_key_missing"
                else:
                    skip_reason = "disabled"
                llm_chain = build_explainer_chain(environ={}, probe_adapter=False)
                llm_chain.slots = [ProviderSlot(profile.name, None, skip_reason=skip_reason)]

    result = run_ml_rag_pipeline(
        list(findings),
        coverage=list(coverage or []),
        rag_index=active_enricher.rag,
        knowledge=active_enricher.knowledge,
        llm=llm,
        llm_chain=llm_chain,
        ml_triage=active_enricher.ml,
        use_ml=active_enricher.ml is not None,
        use_rag=active_enricher.rag is not None,
        enrich=active_enricher.knowledge is not None,
        language=language,
        audience=audience,
        top_k=active_enricher.options.top_k,
        project_id=project_id,
    )
    envelope = result.get("report") or {}
    if isinstance(envelope, dict) and "report" in envelope:
        result["report"] = envelope.get("report") or {}
        result["generator"] = envelope.get("generator")
        result["llm_used"] = bool(envelope.get("llm_used"))
        result["validation_error"] = envelope.get("validation_error")
        result["fallback_reason"] = envelope.get("fallback_reason")
        result["latency_ms"] = envelope.get("latency_ms")
        result["provenance"] = envelope.get("provenance")
        result["injection_flags"] = envelope.get("injection_flags") or []
        result["citation_filter"] = envelope.get("citation_filter") or {"dropped": []}
    result.setdefault("citation_filter", {"dropped": []})
    result["batch_size"] = batch_size
    result["llm_profile"] = profile_name
    result["llm_requested"] = bool(use_llm)
    return result
