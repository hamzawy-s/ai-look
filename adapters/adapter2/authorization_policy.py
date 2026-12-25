"""Extended Target Scope & Authorization Policy wrapping ScopeEngine (Phase 10).

Does NOT replace or weaken ``adapters/adapter2/scope.py`` — delegates core
URL/IP validation to the real ``ScopeEngine`` fail-closed first, then enforces:
* wildcard subdomain authorization (explicit suffix match),
* excluded route/path prefixes (e.g., /logout, /admin/reset),
* UTC assessment expiry window,
* allowed assessment types and approved test identities,
* max request budget and max concurrency declarations,
* mandatory authorization reference for non-loopback targets, and
* immutable audit trail with SHA-256 policy digest.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from .scope import ScopeEngine


def _parse_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _is_loopback_host(host: str) -> bool:
    normalized = (host or "").strip().strip("[]").rstrip(".").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class AuthorizationAuditEntry:
    timestamp: str
    url: str
    method: str
    allowed: bool
    reason: str
    policy_digest: str


class ScopeAuthorizationPolicy:
    """Fail-closed authorization wrapper compatible with ScopeEngine callers."""

    def __init__(
        self,
        *,
        allowed_hosts: Iterable[str] = (),
        wildcard_subdomains: Iterable[str] = (),
        allowed_schemes: Iterable[str] = ("https",),
        allowed_ports: Optional[Iterable[int]] = None,
        allowed_path_prefixes: Iterable[str] = ("/",),
        allowed_methods: Iterable[str] = ("GET", "POST"),
        allowed_ips: Optional[Iterable[str]] = None,
        excluded_path_prefixes: Iterable[str] = (),
        expires_at: Optional[str] = None,
        allowed_assessment_types: Optional[Iterable[str]] = None,
        approved_identities: Optional[Iterable[str]] = None,
        max_requests_budget: int = 100,
        max_concurrency: int = 3,
        authorization_reference: Optional[str] = None,
        require_reference_for_external: bool = True,
    ) -> None:
        self._explicit_hosts: FrozenSet[str] = frozenset(
            str(h).rstrip(".").lower() for h in allowed_hosts if str(h).strip()
        )
        self._wildcard_suffixes: FrozenSet[str] = frozenset(
            str(s).lstrip("*").lstrip(".").rstrip(".").lower()
            for s in wildcard_subdomains
            if str(s).strip()
        )
        self._scope_engine = ScopeEngine(
            allowed_hosts=self._explicit_hosts,
            allowed_schemes=allowed_schemes,
            allowed_ports=allowed_ports,
            allowed_path_prefixes=allowed_path_prefixes,
            allowed_methods=allowed_methods,
        )
        self.allowed_schemes = frozenset(self._scope_engine.allowed_schemes)
        self.allowed_ports = frozenset(self._scope_engine.allowed_ports) if self._scope_engine.allowed_ports is not None else None
        self.allowed_path_prefixes = tuple(self._scope_engine.allowed_path_prefixes)
        self.allowed_methods = frozenset(self._scope_engine.allowed_methods)
        self.excluded_path_prefixes = tuple(
            p.rstrip("/") or "/" for p in excluded_path_prefixes if str(p).strip()
        )
        self.allowed_ips: Optional[FrozenSet[str]] = (
            frozenset(str(ipaddress.ip_address(str(ip).strip("[]"))) for ip in allowed_ips)
            if allowed_ips is not None
            else None
        )
        self.expires_at: Optional[datetime] = _parse_utc(expires_at) if expires_at else None
        self.allowed_assessment_types: Optional[FrozenSet[str]] = (
            frozenset(str(t).strip().upper() for t in allowed_assessment_types if str(t).strip())
            if allowed_assessment_types is not None
            else None
        )
        self.approved_identities: Optional[FrozenSet[str]] = (
            frozenset(str(i).strip() for i in approved_identities if str(i).strip())
            if approved_identities is not None
            else None
        )
        self.max_requests_budget = max(1, int(max_requests_budget))
        self.max_concurrency = max(1, int(max_concurrency))
        self.authorization_reference = (authorization_reference or "").strip() or None
        self.require_reference_for_external = bool(require_reference_for_external)

        if self.require_reference_for_external:
            all_declared_hosts = list(self._explicit_hosts) + list(self._wildcard_suffixes)
            has_external = any(not _is_loopback_host(h) for h in all_declared_hosts)
            if has_external and not self.authorization_reference:
                raise ValueError(
                    "non-loopback target scope requires a documented authorization_reference"
                )

        self._lock = threading.RLock()
        self._audit: List[AuthorizationAuditEntry] = []
        self.policy_digest = self._compute_digest()

    def _compute_digest(self) -> str:
        payload = {
            "allowed_hosts": sorted(self._explicit_hosts),
            "wildcard_subdomains": sorted(self._wildcard_suffixes),
            "allowed_schemes": sorted(self.allowed_schemes),
            "allowed_ports": sorted(self.allowed_ports) if self.allowed_ports is not None else None,
            "allowed_path_prefixes": list(self.allowed_path_prefixes),
            "excluded_path_prefixes": list(self.excluded_path_prefixes),
            "allowed_methods": sorted(self.allowed_methods),
            "allowed_ips": sorted(self.allowed_ips) if self.allowed_ips is not None else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "allowed_assessment_types": sorted(self.allowed_assessment_types) if self.allowed_assessment_types is not None else None,
            "approved_identities": sorted(self.approved_identities) if self.approved_identities is not None else None,
            "max_requests_budget": self.max_requests_budget,
            "max_concurrency": self.max_concurrency,
            "authorization_reference": self.authorization_reference,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    @property
    def allowed_hosts(self) -> FrozenSet[str]:
        return self._explicit_hosts

    def _record(self, url: str, method: str, allowed: bool, reason: str) -> bool:
        entry = AuthorizationAuditEntry(
            timestamp=_utc_now().isoformat(timespec="seconds").replace("+00:00", "Z"),
            url=str(url)[:256],
            method=str(method).upper(),
            allowed=allowed,
            reason=reason,
            policy_digest=self.policy_digest,
        )
        with self._lock:
            self._audit.append(entry)
        return allowed

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        if self.expires_at is None:
            return False
        return (now or _utc_now()) >= self.expires_at

    def is_assessment_type_allowed(self, assessment_type: str) -> bool:
        if self.allowed_assessment_types is None:
            return True
        return str(assessment_type).strip().upper() in self.allowed_assessment_types

    def is_identity_approved(self, identity_id: str) -> bool:
        if self.approved_identities is None:
            return True
        return str(identity_id).strip() in self.approved_identities

    def _matches_wildcard(self, host: str) -> bool:
        for suffix in self._wildcard_suffixes:
            if host == suffix or host.endswith("." + suffix):
                return True
        return False

    def _path_excluded(self, path: str) -> bool:
        norm = path or "/"
        for excl in self.excluded_path_prefixes:
            if excl == "/":
                return True
            if norm == excl or norm.startswith(excl + "/"):
                return True
        return False

    def is_authorized(self, url: str, method: str = "GET", *, now: Optional[datetime] = None) -> bool:
        if self.is_expired(now):
            return self._record(url, method, False, "scope policy expired")
        try:
            parsed = urlparse(url)
            host = (parsed.hostname or "").rstrip(".").lower()
            path = parsed.path or "/"
        except Exception:
            return self._record(url, method, False, "malformed URL")
        if self._path_excluded(path):
            return self._record(url, method, False, f"route excluded by policy: {path}")
        if self._scope_engine.is_authorized(url, method):
            return self._record(url, method, True, "authorized by ScopeEngine")
        # Wildcard subdomain check delegates all non-host checks to a temp ScopeEngine.
        if host and self._matches_wildcard(host):
            temp_scope = ScopeEngine(
                allowed_hosts={host},
                allowed_schemes=self.allowed_schemes,
                allowed_ports=self.allowed_ports,
                allowed_path_prefixes=self.allowed_path_prefixes,
                allowed_methods=self.allowed_methods,
            )
            if temp_scope.is_authorized(url, method):
                return self._record(url, method, True, f"authorized via wildcard subdomain for {host}")
        return self._record(url, method, False, "denied by ScopeEngine/policy")

    def validate_ip(self, address: str, allow_private: bool = False) -> bool:
        if self.is_expired():
            return False
        if not self._scope_engine.validate_ip(address, allow_private=allow_private):
            return False
        if self.allowed_ips is not None:
            try:
                normalized = str(ipaddress.ip_address(str(address).strip("[]")))
            except ValueError:
                return False
            return normalized in self.allowed_ips
        return True

    def audit_log(self) -> List[AuthorizationAuditEntry]:
        with self._lock:
            return list(self._audit)
