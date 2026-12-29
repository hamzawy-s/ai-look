"""AI Control Center: dynamic, honest runtime presets and component states.

Presets update the backend's active runtime reporting/lookup configuration
(``fastest``, ``balanced``, ``highest_accuracy``). Presets NEVER enable
multi-agent orchestration or the independent critic, and never fabricate
readiness for missing model artifacts, endpoints, or API keys.

Deterministic verification remains the sole authority for security decisions.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ai_intelligence.serving import adapter_readiness, serving_status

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
            "Deterministic bilingual EN/AR template report with hybrid RAG CWE-filtered "
            "citations, cache-only authoritative lookup, no LLM calls, and no outbound egress."
        ),
        "warnings": [
            "No LLM explanation: report text uses the deterministic EN/AR template.",
            "Classical ML triage runs only when a validated models/ml_triage.json artifact is present locally.",
        ],
    },
    "balanced": {
        "preset": "balanced",
        "name": "Balanced",
        "lookup_mode": "cache",
        "report": {"use_llm": True, "llm_profile": None, "chain": list(_CHAIN)},
        "batch_size": 8,
        "summary": (
            "Opt-in single-LLM explainer chain QLoRA (batch=8 serving hint) -> "
            "Groq -> deterministic fallback, plus hybrid RAG and cache-only lookup."
        ),
        "warnings": [
            "QLoRA adapter weights are excluded from Git; skipped unless AI_LOOK_QLORA_BASE_URL serves the model.",
            "Unavailable providers fall back cleanly to the deterministic EN/AR template with explicit provenance.",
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
            "Opt-in single-LLM explainer chain plus hybrid RAG and live network authoritative "
            "lookup preference (CVE/CWE/KEV/EPSS/OSV) for explicit finding IDs only."
        ),
        "warnings": [
            "Network lookup activates only for explicit authoritative IDs on findings during report generation.",
            "QLoRA serving and Groq remain optional and fall back to deterministic templates if unconfigured.",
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


def serving_snapshot(preset: str, *, probe: bool = False) -> Dict[str, Any]:
    """Secret-free serving chain snapshot derived from live ai_intelligence.serving."""
    cfg = preset_config(preset)
    return serving_status(os.environ, probe=probe, batch_size=cfg["batch_size"])


def build_components(
    *,
    preset: str,
    registered_providers: int,
    enabled_providers: int,
    license_present: bool,
    enrichment_status: Optional[Dict[str, Any]] = None,
    knowledge_status: Optional[Dict[str, Any]] = None,
    serving_info: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Build honest AI Control Center component rows without exposing secrets."""
    cfg = preset_config(preset)
    use_llm = bool(cfg["report"]["use_llm"])
    serving = serving_info or serving_snapshot(preset, probe=False)
    qlora = serving.get("qlora") or {}
    groq = serving.get("groq") or {}
    openrouter = serving.get("openrouter") or {}

    qlora_configured = bool(qlora.get("endpoint_configured"))
    qlora_ready = bool(qlora.get("ready"))
    qlora_reason = str(qlora.get("reason") or "not_configured")
    groq_key_set = bool(groq.get("api_key_present"))
    openrouter_ready = bool(openrouter.get("ready"))
    any_llm_ready = qlora_ready or groq_key_set or enabled_providers > 0

    enrich = enrichment_status or {}
    ml_meta = enrich.get("model") or {}
    ml_state_raw = str(ml_meta.get("state") or "unavailable")
    if ml_state_raw == "ready":
        ml_row = _component(
            "ml_triage",
            "Classical ML triage (advisory)",
            "optional",
            True,
            f"ready:{ml_meta.get('version') or 'loaded'}",
            "Stdlib JSON TF-IDF+linear advisory triage loaded locally. "
            "Classifies finding-text descriptions only; never alters authoritative fields.",
            evidence="Advisory only; bounded priority adjustment [-5, +5]; confirmed findings never demoted.",
        )
    elif ml_state_raw == "failed":
        ml_row = _component(
            "ml_triage",
            "Classical ML triage (advisory)",
            "unavailable",
            False,
            f"failed:{ml_meta.get('error') or ml_meta.get('reason') or 'load_error'}",
            "A local models/ml_triage.json artifact was found but failed validation.",
            ["Replace models/ml_triage.json with a valid schema_version=1 artifact."],
        )
    else:
        ml_row = _component(
            "ml_triage",
            "Classical ML triage (advisory)",
            "unavailable",
            False,
            "unavailable:model_artifact_missing",
            "Stdlib MLTriage runtime is integrated, but no local models/ml_triage.json artifact is installed "
            "(external training artifacts are excluded from Git pending licensing/attribution review).",
            [
                "Review licensing/attribution (pwn-scenarios CC-BY-4.0, NVD notice, OffsecCyber underlying sources).",
                "Place a validated schema_version=1 artifact at models/ml_triage.json (gitignored).",
            ],
            evidence="Source finding-text corpus metrics (n=19,342, NOT detection accuracy): acc 0.807 / macro-F1 0.713.",
        )

    rag_idx = enrich.get("rag_index") or {}
    rag_enabled = bool(enrich.get("rag_enabled", True))
    rag_source = str(rag_idx.get("source") or enrich.get("rag_source") or "seed_documents")
    rag_docs = rag_idx.get("documents", 20)
    rag_chunks = rag_idx.get("chunks", 20)

    k_info = knowledge_status or {}
    k_stored = int(k_info.get("stored_documents") or 0)
    k_last = k_info.get("last_run")
    k_last_label = (
        k_last.get("finished_at") or k_last.get("started_at")
        if isinstance(k_last, dict)
        else ("never" if not k_last else str(k_last))
    )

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
            "Always-available EN/AR technical and executive report generator with fail-closed "
            "CWE citation filtering plus JSON, CSV, SARIF 2.1.0, and HTML exporters.",
        ),
        ml_row,
        _component(
            "rag",
            "Hybrid RAG citation retrieval",
            "default" if rag_enabled else "unavailable",
            rag_enabled,
            "ready" if rag_enabled else "failed",
            f"BM25 + TF-IDF + RRF + rerank index active ({rag_source}: {rag_docs} docs, {rag_chunks} chunks). "
            "All retrieved chunks are tagged untrusted and filtered by explicit CWE metadata.",
            evidence="See docs/ai-explainer-benchmark.md for measured 28-query seed retrieval metrics.",
        ),
        _component(
            "authoritative_lookup",
            "Authoritative lookup (CVE/CWE/KEV/EPSS/OSV)",
            "default",
            True,
            f"ready:{cfg['lookup_mode']}",
            f"Cache-first KnowledgeService active with mode='{cfg['lookup_mode']}'. "
            "Cache-only offline under Fastest/Balanced; explicit-ID network preference under Highest accuracy.",
            evidence="Records carry source_url, fetched_at, cache_status, license, and authoritative=true provenance.",
        ),
        _component(
            "knowledge_updater",
            "Knowledge updater (operator-triggered)",
            "optional",
            True,
            "ready:operator_triggered",
            f"Incremental feed updater with quarantine, validation, atomic publish, and rollback "
            f"({k_stored} stored docs, last run: {k_last_label}). Zero silent background updates.",
            ["Trigger dry-run or live update explicitly via POST /api/v1/ai/knowledge/update."],
        ),
        _component(
            "qlora",
            "QLoRA explainer (Qwen2.5-1.5B-Instruct adapter)",
            "optional" if qlora_configured else "unavailable",
            bool(use_llm and qlora_ready),
            "ready" if qlora_ready else f"not_ready:{qlora_reason}",
            "Reproducible QLoRA pipeline integrated (ai_intelligence/qlora_pipeline.py). "
            "QLoRA v1 remains the bilingual EN/AR report-explainer baseline; adapter weights are excluded from Git "
            "and require an OpenAI-compatible serving endpoint.",
            [
                "Install optional requirements-qlora.txt on a CUDA host with Qwen/Qwen2.5-1.5B-Instruct.",
                "Serve the verified adapter behind an OpenAI-compatible API (e.g., vLLM --enable-lora).",
                "Set AI_LOOK_QLORA_BASE_URL (without embedded credentials) in the backend environment.",
            ],
            evidence="Local RTX 3060 GPU n=40 contract metrics (NOT detection) in docs/ai-explainer-benchmark.md. Historical source private heldout n=124: QLoRA+RAG auth 0.976, batch=8 p50 3.90s/item.",
        ),
        _component(
            "qlora_classifier",
            "QLoRA Security Classifier (OffsecCyber, advisory)",
            "experimental",
            False,
            "not_ready:stage1_ablation_offline_only",
            "Separate English-focused advisory classification adapter trained via Stage-1 weak-label ablation "
            "on leakage-free PentesterFlow/OffsecCyber splits (verified+weak selected on valid_verified loss: "
            "0.0138 vs 0.0163). Disabled by default; never replaces QLoRA v1 bilingual reporting or Core verification.",
            [
                "Review docs/offseccyber-classifier-dataset-audit.md and docs/qlora-classifier-evaluation.md.",
                "Complete full-dataset staged training on a higher-VRAM GPU before any production opt-in.",
            ],
            evidence="Stage-1 stratified ablation (NOT full 23k/38k dataset; NOT general vulnerability detection accuracy).",
        ),
        _component(
            "groq",
            "Groq explainer (interactive fallback)",
            "optional" if groq_key_set else "unavailable",
            bool(use_llm and groq_key_set),
            (
                "ready:opt_in_active" if use_llm else "available:disabled_by_fastest_preset"
            ) if groq_key_set else "not_ready:api_key_missing",
            (
                "GROQ_API_KEY detected in backend environment (value never exposed); "
                "wired into ExplainerChain and validated report generation."
                if groq_key_set
                else "No GROQ_API_KEY in backend environment. Wired into ExplainerChain; skipped cleanly when absent."
            ),
            [
                "Set GROQ_API_KEY in backend environment only (never in the browser).",
                "Switch preset to Balanced or Highest accuracy to opt in.",
            ],
            evidence="Groq quality on the heldout remains unmeasured without live credentials.",
        ),
        _component(
            "openrouter",
            "OpenRouter (z-ai/glm-5.3:free, external benchmark)",
            "optional" if openrouter_ready else "unavailable",
            False,
            (
                f"ready:opt_in_only({openrouter.get('credential_source')})"
                if openrouter_ready
                else "not_ready:api_key_missing"
            ),
            (
                "Freshly rotated OPENROUTER_API_KEY detected (value never exposed). "
                "Zero-cost ($0/$0) pinned model z-ai/glm-5.3:free with 20 RPM / 50 RPD budget; "
                "opt-in external benchmark only (never default)."
                if openrouter_ready
                else "No rotated OPENROUTER_API_KEY configured in backend environment or encrypted Vault. "
                "Optional external benchmark provider (never default); zero-cost $0/$0 check enforced before any live call."
            ),
            [
                "Rotate any previously exposed key at https://openrouter.ai/keys.",
                "Store the new key in the encrypted ModelProviderManager Vault or set OPENROUTER_API_KEY in backend env only.",
                "Select profile 'openrouter-glm-5.3-free' explicitly; never send private findings or secrets.",
            ],
            evidence="Public /models catalog confirms z-ai/glm-5.3:free pricing $0 prompt / $0 completion (20 RPM / 50 RPD free-tier limits).",
        ),
        _component(
            "single_llm",
            "Single-LLM report explainer chain",
            "optional",
            bool(use_llm and any_llm_ready),
            (
                "disabled_by_preset"
                if not use_llm
                else ("ready" if any_llm_ready else "deterministic_fallback_only")
            ),
            (
                "Disabled under the Fastest preset (deterministic EN/AR template + RAG only)."
                if not use_llm
                else (
                    "Opt-in chain active with validated structured output, CWE citation filter, and fallback."
                    if any_llm_ready
                    else "Selected preset prefers single-LLM chain, but no QLoRA endpoint, Groq key, or tested Vault provider is ready; deterministic fallback executes honestly."
                )
            ),
            ["Switch preset to Balanced or Highest accuracy and configure QLoRA, Groq, or a tested Vault provider."],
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
            "Experimental; presets never enable it. Live calibration aborted on HTTP 429 in source experiments.",
            ["Complete live critic calibration when quota permits."],
            evidence="Pre-repair live multi+critic 1/6; calibration n=20 stopped at HTTP 429.",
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
