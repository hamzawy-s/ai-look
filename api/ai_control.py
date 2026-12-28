"""AI Control Center: honest runtime presets and component states for AI Look.

A preset updates the backend's active runtime reporting/lookup configuration
state (``fastest``, ``balanced``, ``highest_accuracy``). Presets NEVER enable
multi-agent orchestration or the independent critic, and never fabricate
readiness for components that are not integrated or configured in this build.

Note: In this non-scanning product/platform integration build, ML triage,
hybrid RAG, authoritative CVE/CWE/KEV/EPSS/OSV lookup, knowledge updater, and
live report LLM execution remain unintegrated/unavailable and are reported as
such. Deterministic verification remains the sole authority for security
decisions.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

PRESET_IDS = ("fastest", "balanced", "highest_accuracy")
DEFAULT_PRESET = "fastest"

_CHAIN = ["qlora-qwen25-1.5b", "groq-qwen", "deterministic"]

PRESETS: Dict[str, Dict[str, Any]] = {
    "fastest": {
        "preset": "fastest",
        "name": "Fastest",
        "lookup_mode": "cache",
        "report": {"use_llm": False, "llm_profile": None, "chain": ["deterministic"]},
        "batch_size": 8,
        "summary": (
            "Deterministic bilingual EN/AR template report, cache-only lookup "
            "preference, no LLM calls, and no outbound network egress."
        ),
        "warnings": [
            "No LLM explanation: report text uses the deterministic template.",
            "Advisory ML/RAG/lookup pipeline is not integrated in this primary build.",
        ],
    },
    "balanced": {
        "preset": "balanced",
        "name": "Balanced",
        "lookup_mode": "cache",
        "report": {"use_llm": True, "llm_profile": None, "chain": list(_CHAIN)},
        "batch_size": 8,
        "summary": (
            "Target single-LLM explainer chain QLoRA (batch=8 serving hint) -> "
            "Groq -> deterministic fallback, with cache-only lookup preference."
        ),
        "warnings": [
            "QLoRA adapter weights/endpoint are not configured; skipped with an explicit reason.",
            "Live report LLM wiring is not integrated in this primary build; reports fall back to deterministic templates.",
            "Batch=8 is a serving-side latency hint with no accuracy effect.",
        ],
    },
    "highest_accuracy": {
        "preset": "highest_accuracy",
        "name": "Highest accuracy",
        "lookup_mode": "network",
        "report": {"use_llm": True, "llm_profile": None, "chain": list(_CHAIN)},
        "batch_size": 8,
        "summary": (
            "Target single-LLM explainer chain plus live network authoritative "
            "lookup preference (CVE/CWE/KEV/EPSS/OSV) for explicit finding IDs only."
        ),
        "warnings": [
            "Authoritative lookup service is not integrated in this primary build; no outbound lookup occurs.",
            "Live report LLM wiring and QLoRA serving are unavailable here; reports fall back to deterministic templates.",
            "Batch=8 does not change accuracy (measured identical quality vs single-item in source experiments). It is a latency knob, not an accuracy knob.",
        ],
    },
}


def preset_config(preset: str) -> Dict[str, Any]:
    """Return a defensive copy of a preset configuration."""
    cfg = PRESETS.get(preset)
    if cfg is None:
        raise ValueError(f"unknown preset: {preset}")
    return {
        **cfg,
        "report": {**cfg["report"], "chain": list(cfg["report"]["chain"])},
        "warnings": list(cfg["warnings"]),
    }


def _component(
    cid: str,
    name: str,
    state: str,
    enabled: bool,
    health: str,
    detail: str,
    enable_steps: Optional[List[str]] = None,
    evidence: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "id": cid,
        "name": name,
        "state": state,  # default | optional | experimental | disabled | unavailable
        "enabled": bool(enabled),
        "health": health,
        "readiness": health,
        "detail": detail,
        "enable_steps": enable_steps or [],
        "evidence": evidence,
    }


def serving_snapshot(preset: str) -> Dict[str, Any]:
    """Secret-free serving chain metadata reflecting actual primary-build status."""
    cfg = preset_config(preset)
    qlora_url_set = bool((os.environ.get("AI_LOOK_QLORA_BASE_URL") or "").strip())
    groq_key_set = bool((os.environ.get("GROQ_API_KEY") or "").strip())
    return {
        "chain": list(_CHAIN),
        "qlora": {
            "provider": "qlora-qwen25-1.5b",
            "ready": False,
            "adapter_present": False,
            "endpoint_configured": qlora_url_set,
            "reason": "endpoint_not_wired_in_primary" if qlora_url_set else "not_configured",
        },
        "groq": {
            "provider": "groq-qwen",
            "model": "qwen/qwen3.8-27b",
            "api_key_present": groq_key_set,
            "wired_for_reports": False,
            "reason": "live_report_llm_not_integrated" if groq_key_set else "api_key_missing",
        },
        "batch_size": cfg["batch_size"],
        "deterministic_fallback": True,
        "production_claim": (
            "deterministic template only; no QLoRA adapter or live report LLM wired in primary build"
        ),
    }


def build_components(
    *,
    preset: str,
    registered_providers: int,
    enabled_providers: int,
    license_present: bool,
) -> List[Dict[str, Any]]:
    """Build honest AI Control Center component rows without exposing secrets."""
    cfg = preset_config(preset)
    qlora_url_set = bool((os.environ.get("AI_LOOK_QLORA_BASE_URL") or "").strip())
    groq_key_set = bool((os.environ.get("GROQ_API_KEY") or "").strip())
    use_llm = bool(cfg["report"]["use_llm"])

    return [
        _component(
            "deterministic_verifier",
            "Deterministic verifier",
            "default",
            True,
            "ready",
            "Sole authority for finding status, severity, CWE, CVSS, and fingerprint. "
            "AI, ML, RAG, and LLM outputs can never confirm or promote a finding.",
            evidence="authoritative_security_decision=false is enforced across orchestration and API.",
        ),
        _component(
            "rules_planner",
            "Rules planner (governed routing)",
            "default",
            True,
            "ready",
            "Governed deterministic AutonomousPlanner + ToolRegistry routing inside Adapter 2.",
            evidence="Source routing evaluation: rules 36/40 (90%, recall 28/28) vs single ML 30/40 and multi ML+RAG 31/40.",
        ),
        _component(
            "provider_vault",
            "Model Provider Manager & Encrypted Vault",
            "default",
            True,
            "ready",
            f"Shared backend provider registry with Encrypt-then-MAC secret storage "
            f"({registered_providers} registered, {enabled_providers} enabled). "
            "Connection test gate required before enabling any provider.",
            ["Register a provider profile below and pass Test Connection before enabling."],
        ),
        _component(
            "deterministic_report",
            "Deterministic bilingual report template",
            "default",
            True,
            "ready",
            "Always-available EN/AR technical and executive report generator plus "
            "JSON, CSV, SARIF 2.1.0, and HTML exporters.",
        ),
        _component(
            "ml_triage",
            "Classical ML triage (advisory)",
            "unavailable",
            False,
            "not_integrated",
            "Not integrated in this non-scanning product build. Source TF-IDF+SGD artifact "
            "classifies known finding-text descriptions only (not general vulnerability detection).",
            [
                "Complete separately authorized AI/core integration review.",
                "Resolve licensing/attribution review (pwn-scenarios CC-BY-4.0, NVD notice, OffsecCyber sources).",
            ],
            evidence="Source finding-text corpus metrics (n=19,342): acc 0.807 / macro-F1 0.713; cross-source macro-F1 0.369-0.433.",
        ),
        _component(
            "rag",
            "Hybrid RAG citation retrieval",
            "unavailable",
            False,
            "not_integrated",
            "Hybrid BM25 + TF-IDF + RRF retrieval index is not yet integrated in the primary repository.",
            ["Complete separately authorized advisory AI layer integration and index packaging."],
        ),
        _component(
            "authoritative_lookup",
            "Authoritative lookup (CVE/CWE/KEV/EPSS/OSV)",
            "unavailable",
            False,
            "not_integrated",
            f"Active preset lookup preference is '{cfg['lookup_mode']}', "
            "but the lookup client is not integrated in this primary build (zero outbound calls).",
            ["Integrate cache-first KnowledgeService behind explicit operator policy."],
        ),
        _component(
            "knowledge_updater",
            "Knowledge updater",
            "unavailable",
            False,
            "not_integrated",
            "Incremental feed updater with atomic publish/rollback is not integrated in this build.",
            ["Complete knowledge-layer integration and decide CLI-only vs UI-triggered policy."],
        ),
        _component(
            "qlora",
            "QLoRA explainer (Qwen2.5-1.5B adapter)",
            "unavailable",
            False,
            "not_ready:endpoint_not_wired_in_primary" if qlora_url_set else "not_ready:not_configured",
            "Adapter weights are not stored in this repository and no serving endpoint is wired here.",
            [
                "Deploy the adapter behind an OpenAI-compatible GPU endpoint (e.g., vLLM --enable-lora).",
                "Wire llm_serving.py in an authorized AI-layer integration phase and set AI_LOOK_QLORA_BASE_URL.",
            ],
            evidence="Source private heldout n=124 (contract compliance, NOT detection): QLoRA+RAG auth 0.976, single p50 20.07s, batch=8 p50 3.90s/item.",
        ),
        _component(
            "groq",
            "Groq explainer (interactive fallback)",
            "optional" if groq_key_set else "unavailable",
            False,
            "env_key_present_unwired" if groq_key_set else "not_ready:api_key_missing",
            (
                "GROQ_API_KEY detected in backend environment (value never exposed), "
                "but live report LLM invocation is not wired in this build."
                if groq_key_set
                else "No GROQ_API_KEY in backend environment and live report LLM invocation is not wired in this build."
            ),
            [
                "Set GROQ_API_KEY in backend environment only (never in the browser).",
                "Complete separately authorized report-LLM integration with strict validator fallback.",
            ],
            evidence="Groq quality on the source n=124 heldout remains unmeasured.",
        ),
        _component(
            "single_llm",
            "Single-LLM report explainer chain",
            "optional",
            False,
            "deterministic_fallback_only" if use_llm else "disabled_by_preset",
            (
                "Selected preset prefers the single-LLM chain, but this primary build executes "
                "only the deterministic fallback template and records skipped attempts honestly."
                if use_llm
                else "Disabled under the Fastest preset (deterministic template only)."
            ),
            ["Switch preset to Balanced or Highest accuracy once report-LLM integration is approved."],
        ),
        _component(
            "multi_agent",
            "Multi-agent orchestration",
            "experimental",
            False,
            "disabled",
            "Experimental only. Presets never enable it: did not outperform rules/single on source benchmarks and increases token/latency cost.",
            ["Complete matched live calibration at equal budget before considering default enablement."],
            evidence="Source routing: multi ML+RAG 31/40 vs rules 36/40. Live n=6: multi 6/6 = single 6/6 at ~2.4x tokens / ~3.3x latency.",
        ),
        _component(
            "critic",
            "Independent critic",
            "experimental",
            False,
            "disabled",
            "Experimental; presets never enable it. Source structural axis repair exists, but live calibration aborted on HTTP 429.",
            ["Complete live critic calibration (old vs repaired vs rules/single) when quota permits."],
            evidence="Pre-repair live multi+critic 1/6; calibration n=20 stopped at HTTP 429 before measuring repaired critic.",
        ),
        _component(
            "fp_model_new",
            "False-positive model (new, evidence twins)",
            "disabled",
            False,
            "not_shipped",
            "Explicitly rejected in source experiments: improved Brier calibration but lost prioritization vs confidence-only.",
            [
                "Collect real labeled triage feedback from authorized labs/human review.",
                "Ship only if held-out prioritization beats confidence-only baseline.",
            ],
            evidence="Source evidence-twin eval (n=189 candidates): new AUC 0.657 / P@20 0.25 vs confidence-only AUC 0.704 / P@20 1.00.",
        ),
        _component(
            "licensing",
            "Licensing / ownership",
            "default" if license_present else "disabled",
            license_present,
            "ready" if license_present else "pending_team_decision",
            (
                "A LICENSE file is present in the repository root."
                if license_present
                else "No LICENSE file exists yet; default copyright applies pending team ownership/license decision."
            ),
            []
            if license_present
            else [
                "Choose project license and document ownership/CLA.",
                "Add LICENSE, NOTICE, and Python/npm SBOM before any public or commercial release.",
            ],
        ),
    ]
