"""Typed Pydantic v2 models for administrative scope governance and offline sessions.

Scope metadata is strictly administrative documentation:
- ``activates_network_operations`` is locked to ``False``.
- ``grants_network_permission`` on every target inventory item is locked to ``False``.
- A hostname appearing in a scope record NEVER authorizes network operations.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


def require_utc(value: datetime, field_name: str = "timestamp") -> datetime:
    if value.tzinfo is None:
        raise ValueError(f"{field_name} must be a timezone-aware timestamp")
    return value.astimezone(timezone.utc)


def _reject_traversal(value: str, field_name: str) -> str:
    clean = value.strip()
    if not clean:
        raise ValueError(f"{field_name} must not be empty")
    if ".." in clean.replace("\\", "/").split("/"):
        raise ValueError(f"{field_name} must not contain path traversal segments")
    if _WIN_DRIVE_RE.match(clean) or clean.startswith(("/", "\\\\")):
        raise ValueError(f"{field_name} must not be an absolute filesystem path")
    return clean


class TargetInventoryItem(BaseModel):
    """Administrative inventory entry (NEVER activates network access)."""

    asset_id: str = Field(min_length=1, max_length=128)
    hostname_or_identifier: str = Field(min_length=1, max_length=256)
    environment: Literal["dev", "staging", "lab", "prod"] = "lab"
    description: str = Field(default="", max_length=400)
    excluded: bool = False
    grants_network_permission: Literal[False] = False

    @field_validator("hostname_or_identifier")
    @classmethod
    def _clean_host(cls, v: str) -> str:
        clean = v.strip()
        if not clean:
            raise ValueError("hostname_or_identifier must not be empty")
        return clean


class ScopeGovernanceRecord(BaseModel):
    """Administrative scope documentation & authorization validity record."""

    scope_id: str = Field(min_length=3, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    authorized_owner: str = Field(min_length=1, max_length=200)
    authorization_reference: str = Field(min_length=3, max_length=256)
    valid_from: datetime
    valid_until: datetime
    targets: List[TargetInventoryItem] = Field(default_factory=list)
    exclusions: List[str] = Field(default_factory=list)
    version: int = Field(default=1, ge=1)
    activates_network_operations: Literal[False] = False
    created_by: str = Field(min_length=1, max_length=128)
    created_at: datetime
    updated_at: datetime

    @field_validator("scope_id", "workspace_id")
    @classmethod
    def _check_ident(cls, v: str) -> str:
        clean = v.strip()
        if not _IDENT_RE.match(clean):
            raise ValueError(f"Invalid identifier format: {v!r}")
        return clean

    @field_validator("authorization_reference")
    @classmethod
    def _check_auth_ref(cls, v: str) -> str:
        return _reject_traversal(v, "authorization_reference")

    @field_validator("valid_from", "valid_until", "created_at", "updated_at")
    @classmethod
    def _check_tz(cls, v: datetime) -> datetime:
        return require_utc(v)

    @model_validator(mode="after")
    def _check_validity_window(self) -> "ScopeGovernanceRecord":
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be strictly after valid_from")
        return self

    def authorization_status(self, now: Optional[datetime] = None) -> Literal["PENDING", "ACTIVE", "EXPIRED"]:
        ref = require_utc(now) if now is not None else datetime.now(timezone.utc)
        if ref < self.valid_from:
            return "PENDING"
        if ref >= self.valid_until:
            return "EXPIRED"
        return "ACTIVE"

    def policy_digest(self) -> str:
        payload = {
            "scope_id": self.scope_id,
            "workspace_id": self.workspace_id,
            "version": self.version,
            "authorized_owner": self.authorized_owner,
            "authorization_reference": self.authorization_reference,
            "valid_from": self.valid_from.isoformat(),
            "valid_until": self.valid_until.isoformat(),
            "targets": [t.model_dump(mode="json") for t in self.targets],
            "exclusions": list(self.exclusions),
            "activates_network_operations": False,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


class ScopeRevisionRecord(BaseModel):
    """Immutable change-history entry for a scope governance record."""

    revision_id: str
    scope_id: str
    workspace_id: str
    version: int = Field(ge=1)
    changed_by: str
    changed_at: datetime
    change_summary: str
    policy_digest: str
    snapshot: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("changed_at")
    @classmethod
    def _check_tz(cls, v: datetime) -> datetime:
        return require_utc(v, "changed_at")


class AdminSessionRecord(BaseModel):
    """Offline assessment-session record bound to a scope governance record."""

    session_id: str = Field(min_length=3, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    project_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    scope_id: str = Field(min_length=3, max_length=128)
    scope_version: int = Field(ge=1)
    scope_authorization_status: Literal["PENDING", "ACTIVE", "EXPIRED"]
    status: Literal["CREATED", "REPLAYED", "CLOSED"] = "CREATED"
    mode: Literal["offline_fixture"] = "offline_fixture"
    created_by: str = Field(min_length=1, max_length=128)
    created_at: datetime
    updated_at: datetime
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("session_id", "workspace_id", "project_id", "scope_id")
    @classmethod
    def _check_ident(cls, v: str) -> str:
        clean = v.strip()
        if not _IDENT_RE.match(clean):
            raise ValueError(f"Invalid identifier format: {v!r}")
        return clean

    @field_validator("created_at", "updated_at")
    @classmethod
    def _check_tz(cls, v: datetime) -> datetime:
        return require_utc(v)


class SessionFindingRecord(BaseModel):
    """Canonical Core Finding wrapped with session provenance & lifecycle history."""

    finding_id: str
    fingerprint: str
    session_id: str
    workspace_id: str
    scan_id: str
    finding_type: str
    target: str
    parameter: str
    method: Optional[str] = None
    severity: str
    confidence: float
    cvss_score: Optional[float] = None
    risk_score: float = 0.0
    status: str
    observation_status: str
    cwe_id: Optional[str] = None
    source: str
    remediation: str = ""
    requires_human_review: bool = True
    evidence: List[str] = Field(default_factory=list)
    evidence_provenance: Dict[str, Any] = Field(default_factory=dict)
    lifecycle_history: List[Dict[str, Any]] = Field(default_factory=list)
    ai_advisory_only: Literal[True] = True
    recorded_at: datetime

    @field_validator("recorded_at")
    @classmethod
    def _check_tz(cls, v: datetime) -> datetime:
        return require_utc(v, "recorded_at")


class GovernanceAuditRecord(BaseModel):
    """Immutable workspace/session governance audit log entry."""

    audit_id: Optional[int] = None
    workspace_id: str
    session_id: Optional[str] = None
    entity_type: str
    entity_id: str
    action: str
    actor: str
    role: str
    occurred_at: datetime
    details: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at")
    @classmethod
    def _check_tz(cls, v: datetime) -> datetime:
        return require_utc(v, "occurred_at")
