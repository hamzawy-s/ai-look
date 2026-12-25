"""Encrypted, scope-validated Authenticated Session Vault (Phase 10).

Stores operator-authorized test identity sessions encrypted via Phase 8's
``EncryptedSecretStore``. Raw cookies/bearer tokens are immediately registered
in ``adapters.adapter2.redaction`` and are never exposed in logs, ``repr()``,
ledger artifacts, or reports.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from adapters.shared.ai.secrets import EncryptedSecretStore, register_redaction_secret


class SessionLifecycleState(str, Enum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class IdentityProfile:
    identity_id: str
    role: str
    is_privileged: bool = False
    owned_markers: Tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.identity_id or not self.role:
            raise ValueError("identity_id and role must be non-empty")


@dataclass
class _SessionMeta:
    profile: IdentityProfile
    state: SessionLifecycleState
    allowed_origins: Tuple[str, ...]
    secret_id: str
    expires_at: Optional[datetime] = None


def _parse_utc(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _origin_of(url: str) -> str:
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").rstrip(".").lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    effective = port if port is not None else default_port
    return f"{scheme}://{host}:{effective}"


def _scrub_and_register_headers(headers: Dict[str, str]) -> Dict[str, str]:
    clean: Dict[str, str] = {}
    for key, value in (headers or {}).items():
        k_lower = str(key).lower().strip()
        v_str = str(value).strip()
        if not k_lower or not v_str:
            continue
        clean[k_lower] = v_str
        if k_lower in ("authorization", "cookie", "x-auth-token", "x-api-key"):
            register_redaction_secret(v_str)
            # Also register individual bearer/cookie secret tokens.
            if v_str.lower().startswith("bearer "):
                register_redaction_secret(v_str.split(" ", 1)[1].strip())
            elif k_lower == "cookie":
                for pair in v_str.split(";"):
                    if "=" in pair:
                        tok = pair.split("=", 1)[1].strip()
                        if len(tok) >= 4:
                            register_redaction_secret(tok)
    return clean


class SessionVault:
    """Isolated encrypted vault holding operator-authorized identity sessions."""

    def __init__(
        self,
        scope_engine: Any,
        *,
        secret_store: Optional[EncryptedSecretStore] = None,
        approved_identities: Optional[Iterable[str]] = None,
        renewal_callback: Optional[Callable[[str], Optional[Dict[str, str]]]] = None,
    ) -> None:
        self.scope_engine = scope_engine
        self.secret_store = secret_store or EncryptedSecretStore()
        self._approved: Optional[frozenset[str]] = (
            frozenset(str(i) for i in approved_identities)
            if approved_identities is not None
            else None
        )
        self._renewal_callback = renewal_callback
        self._lock = threading.RLock()
        self._sessions: Dict[str, _SessionMeta] = {}

    def __repr__(self) -> str:
        with self._lock:
            states = {k: v.state.value for k, v in self._sessions.items()}
        return f"SessionVault(identities={states!r})"

    async def register_session(
        self,
        profile: IdentityProfile,
        headers: Dict[str, str],
        *,
        allowed_origins: Iterable[str] = (),
        expires_at: Optional[str] = None,
    ) -> None:
        if self._approved is not None and profile.identity_id not in self._approved:
            raise PermissionError(f"identity {profile.identity_id!r} is not in approved_identities")
        clean_headers = _scrub_and_register_headers(headers)
        if not clean_headers:
            raise ValueError("session headers must be non-empty")
        secret_id = f"session:{profile.identity_id}"
        await self.secret_store.put_secret(secret_id, json.dumps(clean_headers))
        origins = tuple(dict.fromkeys(_origin_of(o) for o in allowed_origins if o))
        with self._lock:
            self._sessions[profile.identity_id] = _SessionMeta(
                profile=profile,
                state=SessionLifecycleState.ACTIVE,
                allowed_origins=origins,
                secret_id=secret_id,
                expires_at=_parse_utc(expires_at),
            )

    async def import_playwright_storage_state(
        self,
        profile: IdentityProfile,
        storage_state: Dict[str, Any],
        *,
        target_url: str,
    ) -> int:
        if not self.scope_engine or not self.scope_engine.is_authorized(target_url, "GET"):
            raise PermissionError("storage_state import target_url is not authorized by scope")
        host = (urlparse(target_url).hostname or "").rstrip(".").lower()
        cookies = storage_state.get("cookies") or []
        parts: List[str] = []
        for cookie in cookies:
            domain = str(cookie.get("domain", "")).lstrip(".").lower()
            if domain and domain != host and not host.endswith("." + domain):
                continue
            name = str(cookie.get("name", "")).strip()
            value = str(cookie.get("value", ""))
            if name and value:
                parts.append(f"{name}={value}")
        if not parts:
            raise ValueError("no in-scope cookies found in storage_state")
        await self.register_session(
            profile,
            {"cookie": "; ".join(parts)},
            allowed_origins=[target_url],
        )
        return len(parts)

    async def import_har_session(
        self,
        profile: IdentityProfile,
        har_data: Dict[str, Any],
    ) -> int:
        entries = (har_data.get("log") or {}).get("entries") or []
        collected: Dict[str, str] = {}
        origins: List[str] = []
        for entry in entries:
            req = entry.get("request") or {}
            url = str(req.get("url", ""))
            method = str(req.get("method", "GET")).upper()
            if not url or not self.scope_engine or not self.scope_engine.is_authorized(url, method):
                continue
            origins.append(url)
            for hdr in req.get("headers") or []:
                name = str(hdr.get("name", "")).lower().strip()
                value = str(hdr.get("value", "")).strip()
                if name in ("authorization", "cookie") and value:
                    collected[name] = value
        if not collected:
            raise ValueError("no authorized session headers found in HAR data")
        await self.register_session(profile, collected, allowed_origins=origins)
        return len(collected)

    def get_profile(self, identity_id: str) -> Optional[IdentityProfile]:
        with self._lock:
            meta = self._sessions.get(identity_id)
            return meta.profile if meta else None

    def state_of(self, identity_id: str) -> Optional[SessionLifecycleState]:
        with self._lock:
            meta = self._sessions.get(identity_id)
            if meta is None:
                return None
            if meta.state == SessionLifecycleState.ACTIVE and meta.expires_at is not None:
                if datetime.now(timezone.utc) >= meta.expires_at:
                    meta.state = SessionLifecycleState.EXPIRED
            return meta.state

    async def revoke_identity(self, identity_id: str) -> None:
        with self._lock:
            meta = self._sessions.get(identity_id)
            if meta is None:
                return
            meta.state = SessionLifecycleState.REVOKED
            secret_id = meta.secret_id
        await self.secret_store.delete_secret(secret_id)

    def mark_expired(self, identity_id: str) -> None:
        with self._lock:
            meta = self._sessions.get(identity_id)
            if meta is not None and meta.state != SessionLifecycleState.REVOKED:
                meta.state = SessionLifecycleState.EXPIRED

    def observe_response_for_expiry(self, identity_id: str, status_code: int, location: str = "") -> bool:
        """Detect expired session responses (401/419 or redirect to /login)."""
        expired = status_code in (401, 419) or (
            status_code in (301, 302, 303, 307, 308)
            and any(tok in (location or "").lower() for tok in ("/login", "/signin", "/auth"))
        )
        if expired:
            self.mark_expired(identity_id)
        return expired

    async def try_renew(self, identity_id: str) -> bool:
        if self._renewal_callback is None:
            return False
        with self._lock:
            meta = self._sessions.get(identity_id)
            if meta is None or meta.state == SessionLifecycleState.REVOKED:
                return False
        new_headers = self._renewal_callback(identity_id)
        if not new_headers:
            return False
        clean_headers = _scrub_and_register_headers(new_headers)
        await self.secret_store.put_secret(meta.secret_id, json.dumps(clean_headers))
        with self._lock:
            meta.state = SessionLifecycleState.ACTIVE
        return True

    async def headers_for_request(
        self,
        identity_id: str,
        url: str,
        method: str = "GET",
    ) -> Optional[Dict[str, str]]:
        """Return ephemeral request headers if identity is approved, ACTIVE, and in scope."""
        if identity_id == "anonymous":
            return {}
        if self.scope_engine is None:
            return None
        try:
            if not self.scope_engine.is_authorized(url, method):
                return None
        except Exception:
            return None
        state = self.state_of(identity_id)
        if state == SessionLifecycleState.EXPIRED:
            if not await self.try_renew(identity_id):
                return None
            state = self.state_of(identity_id)
        if state != SessionLifecycleState.ACTIVE:
            return None
        with self._lock:
            meta = self._sessions.get(identity_id)
        if meta is None:
            return None
        if meta.allowed_origins and _origin_of(url) not in meta.allowed_origins:
            return None
        raw = await self.secret_store.get_secret(meta.secret_id)
        if not raw:
            return None
        return dict(json.loads(raw))

    def list_identities(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {
                    "identity_id": meta.profile.identity_id,
                    "role": meta.profile.role,
                    "is_privileged": meta.profile.is_privileged,
                    "state": self.state_of(meta.profile.identity_id).value,
                    "allowed_origins": list(meta.allowed_origins),
                }
                for meta in self._sessions.values()
            ]
