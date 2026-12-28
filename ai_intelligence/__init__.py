"""AI Look optional, advisory AI Intelligence Layer.

Core invariants:
- Deterministic verification and Core Engine remain the sole authority for
  finding status, severity, CWE, CVSS, fingerprint, and scope decisions.
- All ML, RAG, lookup, and LLM outputs are advisory and untrusted-input aware.
- Optional heavy training dependencies (torch/transformers/peft/bitsandbytes)
  are never required at import time or during standard web/API runtime.
"""
from __future__ import annotations

from .security import (
    AIAnalysisDraft,
    INJECTION_PATTERNS,
    UntrustedEvidencePacket,
    build_ai_messages,
    detect_prompt_injection,
    format_ai_interpretation,
    prepare_untrusted_evidence,
    sanitize_endpoint_url,
    scrub_secrets,
    validate_ai_draft,
)

__all__ = [
    "AIAnalysisDraft",
    "INJECTION_PATTERNS",
    "UntrustedEvidencePacket",
    "build_ai_messages",
    "detect_prompt_injection",
    "format_ai_interpretation",
    "prepare_untrusted_evidence",
    "sanitize_endpoint_url",
    "scrub_secrets",
    "validate_ai_draft",
]
