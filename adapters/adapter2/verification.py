"""Generalized Independent Verification Protocol & Registry (Phase 11).

Unifies deterministic candidate promotion across all new vulnerability classes
using five explicit outcomes: VERIFIED, REJECTED, INCONCLUSIVE, BLOCKED, ERROR.
Only a matching VERIFIED report with deterministic proof can promote a
DetectionCandidate through AssessmentOrchestrator into Core FindingsPipeline.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Protocol, Tuple, runtime_checkable

from pydantic import BaseModel, ConfigDict

from .framework import DetectionCandidate
from .sqli_verification import candidate_fingerprint


class VerificationOutcome(str, Enum):
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class VerificationContract:
    finding_type: str
    strategy: str
    required_rounds: int = 2
    requires_negative_control: bool = True
    requires_operator_approval: bool = False
    cwe_id: Optional[str] = None
    severity: str = "MEDIUM"
    remediation: str = "Remediate the verified security weakness and add regression tests."


class VerificationReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    candidate_fingerprint: str
    finding_fingerprint: str
    finding_type: str
    target: str
    parameter: str
    method: str = "GET"
    strategy: str
    outcome: VerificationOutcome
    is_deterministic_proof: bool = False
    proof_sha256: Optional[str] = None
    request_count: int = 0
    rounds_completed: int = 0
    reason: str
    cwe_id: Optional[str] = None
    severity: str = "MEDIUM"
    remediation: str = ""
    evidence_summaries: Tuple[str, ...] = ()
    metadata: Tuple[Tuple[str, str], ...] = ()


@runtime_checkable
class IndependentVerifier(Protocol):
    strategy: str

    async def verify(
        self,
        candidate: DetectionCandidate,
        contract: VerificationContract,
    ) -> VerificationReport:
        ...


class IndependentVerifierRegistry:
    """Registry mapping finding_type / strategy pairs to independent verifiers."""

    def __init__(self) -> None:
        self._verifiers: Dict[str, IndependentVerifier] = {}

    def register(self, finding_type: str, verifier: IndependentVerifier) -> None:
        self._verifiers[finding_type.strip().upper()] = verifier

    def get(self, finding_type: str) -> Optional[IndependentVerifier]:
        return self._verifiers.get(finding_type.strip().upper())

    def registered_types(self) -> List[str]:
        return sorted(self._verifiers.keys())


def build_candidate_identity(candidate: DetectionCandidate) -> str:
    return candidate_fingerprint(candidate)
