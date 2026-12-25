"""Scope-governed Asset Intelligence and bounded surface discovery (Phase 7).

Provides a relational-graph asset inventory stored cleanly in SQLite (no Neo4j
dependency), canonical SHA-256 asset identities, fail-closed ScopeEngine
classification, zero-network passive HTML/header extraction, and a bounded
surface discovery adapter that routes 100% of HTTP requests through
``BaseVulnerabilityAdapter.execute_request``.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import threading
from dataclasses import dataclass, replace
from enum import Enum
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from core_engine import normalize_scan_date

from .backend import BackendFingerprinter
from .budget import BudgetManager
from .data_envelope import sanitize_utf8_text
from .framework import (
    AttemptStatus,
    BaseVulnerabilityAdapter,
    TestRequest,
    TestResponse,
    aggregate_coverage,
    response_is_analyzable,
)
from .models import TestOutcome
from .redaction import redact_url

_MAX_PASSIVE_HTML_BYTES = 1024 * 1024
_MAX_DISCOVERY_REQUESTS = 16
_API_PATH_PREFIXES = ("/api", "/graphql", "/rest/", "/v1/", "/v2/")
_AUTH_PATH_MARKERS = ("/login", "/signin", "/sign-in", "/auth", "/oauth", "/session", "/token", "/logout")
_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})


class AssetType(str, Enum):
    ROOT_DOMAIN = "ROOT_DOMAIN"
    SUBDOMAIN = "SUBDOMAIN"
    HOST = "HOST"
    IP_ADDRESS = "IP_ADDRESS"
    SERVICE = "SERVICE"
    APPLICATION = "APPLICATION"
    API = "API"
    ENDPOINT = "ENDPOINT"
    PARAMETER = "PARAMETER"
    AUTH_SURFACE = "AUTH_SURFACE"


class AssetScopeStatus(str, Enum):
    AUTHORIZED = "AUTHORIZED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNVERIFIED = "UNVERIFIED"


class AssetRelationType(str, Enum):
    CONTAINS = "CONTAINS"
    RESOLVES_TO = "RESOLVES_TO"
    PROTECTED_BY = "PROTECTED_BY"
    LINKS_TO = "LINKS_TO"


class DiscoverySource(str, Enum):
    TARGET_SEED = "TARGET_SEED"
    PASSIVE_HTTP = "PASSIVE_HTTP"
    PASSIVE_HTML = "PASSIVE_HTML"
    PASSIVE_HEADER = "PASSIVE_HEADER"
    DNS_PIN = "DNS_PIN"
    ADAPTER_OBSERVATION = "ADAPTER_OBSERVATION"
    OPERATOR_DECLARED = "OPERATOR_DECLARED"


def compute_asset_id(asset_type: AssetType, canonical_key: str) -> str:
    """Compute a stable 64-character SHA-256 identity for an asset."""
    if not isinstance(asset_type, AssetType):
        raise TypeError("asset_type must be an AssetType")
    if not isinstance(canonical_key, str) or not canonical_key:
        raise ValueError("canonical_key must be a non-empty string")
    payload = json.dumps([asset_type.value, canonical_key], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _format_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _parse_http_url(url: str) -> Tuple[str, str, int, str, List[str]]:
    """Return (scheme, host, port, normalized_path, query_param_names)."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")
    parts = urlsplit(url.strip())
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {scheme!r}")
    if parts.username or parts.password or "@" in (parts.netloc or ""):
        raise ValueError("URL userinfo is not allowed")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid URL port in {url!r}") from exc
    if port is not None and (port <= 0 or port > 65535):
        raise ValueError(f"URL port out of range: {port!r}")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError(f"URL has no host: {url!r}")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if path != "/":
        path = path.rstrip("/") or "/"
    param_names: List[str] = []
    seen_params: Set[str] = set()
    for name, _value in parse_qsl(parts.query, keep_blank_values=True):
        clean_name = sanitize_utf8_text(name, max_length=128)
        if clean_name and clean_name not in seen_params:
            seen_params.add(clean_name)
            param_names.append(clean_name)
    return scheme, host, effective_port, path, param_names


def _service_url(scheme: str, host: str, port: int) -> str:
    return f"{scheme}://{_format_host(host)}:{port}"


def _endpoint_display_url(scheme: str, host: str, port: int, path: str) -> str:
    default_port = 443 if scheme == "https" else 80
    netloc = _format_host(host) if port == default_port else f"{_format_host(host)}:{port}"
    return urlunsplit((scheme, netloc, path, "", ""))


def _is_api_surface(path: str, content_type: str = "") -> bool:
    lowered_path = path.lower()
    if any(
        lowered_path == prefix.rstrip("/") or lowered_path.startswith(prefix)
        for prefix in _API_PATH_PREFIXES
    ):
        return True
    return "application/json" in (content_type or "").lower()


def _normalize_metadata(metadata: Optional[Dict[str, Any]]) -> Tuple[Tuple[str, str], ...]:
    if not metadata:
        return ()
    items = []
    for key, value in sorted(metadata.items(), key=lambda pair: str(pair[0])):
        clean_key = sanitize_utf8_text(key, max_length=64)
        clean_value = sanitize_utf8_text(value, max_length=256)
        if clean_key:
            items.append((clean_key, clean_value))
    return tuple(items)


@dataclass(frozen=True)
class AssetRecord:
    """Immutable, deduplicated asset node."""

    asset_id: str
    asset_type: AssetType
    canonical_key: str
    display_name: str
    scope_status: AssetScopeStatus
    discovery_source: DiscoverySource
    provenance: str
    parent_asset_id: Optional[str] = None
    host: Optional[str] = None
    scheme: Optional[str] = None
    port: Optional[int] = None
    path: Optional[str] = None
    method: Optional[str] = None
    parameter_name: Optional[str] = None
    parameter_location: Optional[str] = None
    auth_kind: Optional[str] = None
    technologies: Tuple[str, ...] = ()
    coverage_fingerprints: Tuple[str, ...] = ()
    first_seen: str = ""
    last_seen: str = ""
    observation_count: int = 1
    metadata: Tuple[Tuple[str, str], ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "asset_type": self.asset_type.value,
            "canonical_key": self.canonical_key,
            "display_name": self.display_name,
            "scope_status": self.scope_status.value,
            "discovery_source": self.discovery_source.value,
            "provenance": self.provenance,
            "parent_asset_id": self.parent_asset_id,
            "host": self.host,
            "scheme": self.scheme,
            "port": self.port,
            "path": self.path,
            "method": self.method,
            "parameter_name": self.parameter_name,
            "parameter_location": self.parameter_location,
            "auth_kind": self.auth_kind,
            "technologies": list(self.technologies),
            "coverage_fingerprints": list(self.coverage_fingerprints),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "observation_count": self.observation_count,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AssetRecord":
        raw_meta = data.get("metadata") or {}
        if isinstance(raw_meta, dict):
            meta_tuple = tuple(sorted((str(k), str(v)) for k, v in raw_meta.items()))
        else:
            meta_tuple = tuple((str(k), str(v)) for k, v in raw_meta)
        return cls(
            asset_id=str(data["asset_id"]),
            asset_type=AssetType(data["asset_type"]),
            canonical_key=str(data["canonical_key"]),
            display_name=str(data["display_name"]),
            scope_status=AssetScopeStatus(data["scope_status"]),
            discovery_source=DiscoverySource(data["discovery_source"]),
            provenance=str(data.get("provenance", "")),
            parent_asset_id=data.get("parent_asset_id"),
            host=data.get("host"),
            scheme=data.get("scheme"),
            port=data.get("port"),
            path=data.get("path"),
            method=data.get("method"),
            parameter_name=data.get("parameter_name"),
            parameter_location=data.get("parameter_location"),
            auth_kind=data.get("auth_kind"),
            technologies=tuple(str(t) for t in data.get("technologies", ())),
            coverage_fingerprints=tuple(str(f) for f in data.get("coverage_fingerprints", ())),
            first_seen=str(data.get("first_seen", "")),
            last_seen=str(data.get("last_seen", "")),
            observation_count=int(data.get("observation_count", 1)),
            metadata=meta_tuple,
        )


@dataclass(frozen=True)
class AssetRelationship:
    """Directed typed edge between two assets."""

    source_asset_id: str
    relation: AssetRelationType
    target_asset_id: str
    discovered_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_asset_id": self.source_asset_id,
            "relation": self.relation.value,
            "target_asset_id": self.target_asset_id,
            "discovered_at": self.discovered_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AssetRelationship":
        return cls(
            source_asset_id=str(data["source_asset_id"]),
            relation=AssetRelationType(data["relation"]),
            target_asset_id=str(data["target_asset_id"]),
            discovered_at=str(data["discovered_at"]),
        )


class AssetInventory:
    """Scope-aware relational-graph inventory for one assessment session."""

    def __init__(
        self,
        scope_engine: Any,
        *,
        scan_date: str,
        allow_private_ips: bool = False,
    ) -> None:
        self._scope_engine = scope_engine
        self._scan_date = normalize_scan_date(scan_date)
        self._allow_private_ips = bool(allow_private_ips)
        self._lock = threading.RLock()
        self._assets: Dict[str, AssetRecord] = {}
        self._edges: Dict[Tuple[str, AssetRelationType, str], AssetRelationship] = {}

    @property
    def scan_date(self) -> str:
        return self._scan_date

    @property
    def allow_private_ips(self) -> bool:
        return self._allow_private_ips

    # ---------------- fail-closed scope classification ----------------

    def classify_url_scope(self, url: str, method: str = "GET") -> AssetScopeStatus:
        if self._scope_engine is None:
            return AssetScopeStatus.OUT_OF_SCOPE
        try:
            authorized = bool(self._scope_engine.is_authorized(url, method))
        except Exception:
            return AssetScopeStatus.OUT_OF_SCOPE
        return AssetScopeStatus.AUTHORIZED if authorized else AssetScopeStatus.OUT_OF_SCOPE

    def classify_ip_scope(self, address: str) -> AssetScopeStatus:
        if self._scope_engine is None:
            return AssetScopeStatus.OUT_OF_SCOPE
        validator = getattr(self._scope_engine, "validate_ip", None)
        if not callable(validator):
            return AssetScopeStatus.OUT_OF_SCOPE
        try:
            authorized = bool(validator(address, self._allow_private_ips))
        except Exception:
            return AssetScopeStatus.OUT_OF_SCOPE
        return AssetScopeStatus.AUTHORIZED if authorized else AssetScopeStatus.OUT_OF_SCOPE

    def classify_host_scope(self, host: str) -> AssetScopeStatus:
        if self._scope_engine is None or not host:
            return AssetScopeStatus.OUT_OF_SCOPE
        normalized = host.rstrip(".").lower()
        allowed_hosts = getattr(self._scope_engine, "allowed_hosts", None)
        if allowed_hosts is not None and not isinstance(allowed_hosts, (str, bytes)):
            try:
                normalized_allowed = {str(h).rstrip(".").lower() for h in allowed_hosts}
                return (
                    AssetScopeStatus.AUTHORIZED
                    if normalized in normalized_allowed
                    else AssetScopeStatus.OUT_OF_SCOPE
                )
            except Exception:
                return AssetScopeStatus.OUT_OF_SCOPE
        formatted = _format_host(normalized)
        for scheme in ("https", "http"):
            if self.classify_url_scope(f"{scheme}://{formatted}/", "GET") == AssetScopeStatus.AUTHORIZED:
                return AssetScopeStatus.AUTHORIZED
        return AssetScopeStatus.OUT_OF_SCOPE

    def reevaluate_record_scope(self, record: AssetRecord) -> AssetScopeStatus:
        """Recompute scope status from the live ScopeEngine (never trust stored flags)."""
        if record.asset_type == AssetType.IP_ADDRESS:
            return self.classify_ip_scope(record.canonical_key)
        if record.asset_type in (AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.HOST):
            return self.classify_host_scope(record.canonical_key)
        if record.scheme and record.host and record.port:
            path = record.path or "/"
            url = _endpoint_display_url(record.scheme, record.host, record.port, path)
            method = record.method or "GET"
            return self.classify_url_scope(url, method)
        return AssetScopeStatus.OUT_OF_SCOPE

    # ---------------- internal upsert & edge helpers ----------------

    def _timestamp(self, observed_at: Optional[str]) -> str:
        if not observed_at:
            return self._scan_date
        return normalize_scan_date(observed_at)

    def _upsert(
        self,
        *,
        asset_type: AssetType,
        canonical_key: str,
        display_name: str,
        scope_status: AssetScopeStatus,
        discovery_source: DiscoverySource,
        provenance: str,
        parent_asset_id: Optional[str] = None,
        host: Optional[str] = None,
        scheme: Optional[str] = None,
        port: Optional[int] = None,
        path: Optional[str] = None,
        method: Optional[str] = None,
        parameter_name: Optional[str] = None,
        parameter_location: Optional[str] = None,
        auth_kind: Optional[str] = None,
        technologies: Iterable[str] = (),
        metadata: Optional[Dict[str, Any]] = None,
        observed_at: Optional[str] = None,
    ) -> AssetRecord:
        asset_id = compute_asset_id(asset_type, canonical_key)
        ts = self._timestamp(observed_at)
        clean_provenance = sanitize_utf8_text(provenance, max_length=256)
        clean_display = sanitize_utf8_text(display_name, max_length=256)
        new_techs = tuple(
            dict.fromkeys(
                sanitize_utf8_text(t, max_length=64) for t in technologies if t
            )
        )
        new_meta = _normalize_metadata(metadata)
        existing = self._assets.get(asset_id)
        if existing is None:
            record = AssetRecord(
                asset_id=asset_id,
                asset_type=asset_type,
                canonical_key=canonical_key,
                display_name=clean_display,
                scope_status=scope_status,
                discovery_source=discovery_source,
                provenance=clean_provenance,
                parent_asset_id=parent_asset_id,
                host=host,
                scheme=scheme,
                port=port,
                path=path,
                method=method,
                parameter_name=parameter_name,
                parameter_location=parameter_location,
                auth_kind=auth_kind,
                technologies=new_techs,
                coverage_fingerprints=(),
                first_seen=ts,
                last_seen=ts,
                observation_count=1,
                metadata=new_meta,
            )
        else:
            merged_techs = tuple(dict.fromkeys((*existing.technologies, *new_techs)))
            merged_meta_dict = dict(existing.metadata)
            merged_meta_dict.update(dict(new_meta))
            # Always keep the strictest live scope verdict (recompute from current ScopeEngine).
            record = replace(
                existing,
                scope_status=scope_status,
                parent_asset_id=existing.parent_asset_id or parent_asset_id,
                technologies=merged_techs,
                first_seen=min(existing.first_seen, ts) if existing.first_seen else ts,
                last_seen=max(existing.last_seen, ts) if existing.last_seen else ts,
                observation_count=existing.observation_count + 1,
                metadata=tuple(sorted(merged_meta_dict.items())),
            )
        self._assets[asset_id] = record
        return record

    def add_relationship(
        self,
        source_asset_id: str,
        relation: AssetRelationType,
        target_asset_id: str,
        *,
        observed_at: Optional[str] = None,
    ) -> AssetRelationship:
        with self._lock:
            if source_asset_id not in self._assets or target_asset_id not in self._assets:
                raise ValueError("relationship endpoints must exist in AssetInventory")
            key = (source_asset_id, relation, target_asset_id)
            existing = self._edges.get(key)
            if existing is not None:
                return existing
            rel = AssetRelationship(
                source_asset_id=source_asset_id,
                relation=relation,
                target_asset_id=target_asset_id,
                discovered_at=self._timestamp(observed_at),
            )
            self._edges[key] = rel
            return rel

    # ---------------- public registration API ----------------

    def register_ip(
        self,
        address: str,
        *,
        discovery_source: DiscoverySource = DiscoverySource.DNS_PIN,
        provenance: str = "",
        observed_at: Optional[str] = None,
    ) -> AssetRecord:
        parsed = ipaddress.ip_address(str(address).strip("[]"))
        canonical = str(parsed)
        with self._lock:
            return self._upsert(
                asset_type=AssetType.IP_ADDRESS,
                canonical_key=canonical,
                display_name=canonical,
                scope_status=self.classify_ip_scope(canonical),
                discovery_source=discovery_source,
                provenance=provenance or "pinned DNS address",
                host=canonical,
                observed_at=observed_at,
            )

    def register_url_hierarchy(
        self,
        url: str,
        *,
        method: str = "GET",
        discovery_source: DiscoverySource = DiscoverySource.TARGET_SEED,
        provenance: str = "",
        pinned_ip: Optional[str] = None,
        content_type: str = "",
        observed_at: Optional[str] = None,
    ) -> AssetRecord:
        """Register domain/host -> service -> app/api -> endpoint -> query params."""
        with self._lock:
            return self._register_url_hierarchy_unlocked(
                url,
                method=method,
                discovery_source=discovery_source,
                provenance=provenance,
                pinned_ip=pinned_ip,
                content_type=content_type,
                observed_at=observed_at,
            )

    def _register_url_hierarchy_unlocked(
        self,
        url: str,
        *,
        method: str = "GET",
        discovery_source: DiscoverySource = DiscoverySource.TARGET_SEED,
        provenance: str = "",
        pinned_ip: Optional[str] = None,
        content_type: str = "",
        observed_at: Optional[str] = None,
    ) -> AssetRecord:
        scheme, host, port, path, query_params = _parse_http_url(url)
        http_method = (method or "GET").upper()
        ts = self._timestamp(observed_at)
        safe_provenance = provenance or redact_url(url)

        # 1. Domain / Subdomain / Host hierarchy
        if _is_ip_literal(host):
            host_record = self._upsert(
                asset_type=AssetType.HOST,
                canonical_key=host,
                display_name=host,
                scope_status=self.classify_host_scope(host),
                discovery_source=discovery_source,
                provenance=safe_provenance,
                host=host,
                observed_at=ts,
            )
        else:
            labels = host.split(".")
            if len(labels) >= 3:
                root_domain = ".".join(labels[-2:])
                root_record = self._upsert(
                    asset_type=AssetType.ROOT_DOMAIN,
                    canonical_key=root_domain,
                    display_name=root_domain,
                    scope_status=self.classify_host_scope(root_domain),
                    discovery_source=discovery_source,
                    provenance=safe_provenance,
                    host=root_domain,
                    observed_at=ts,
                )
                host_record = self._upsert(
                    asset_type=AssetType.SUBDOMAIN,
                    canonical_key=host,
                    display_name=host,
                    scope_status=self.classify_host_scope(host),
                    discovery_source=discovery_source,
                    provenance=safe_provenance,
                    parent_asset_id=root_record.asset_id,
                    host=host,
                    observed_at=ts,
                )
                self.add_relationship(root_record.asset_id, AssetRelationType.CONTAINS, host_record.asset_id, observed_at=ts)
            elif len(labels) == 2:
                root_record = self._upsert(
                    asset_type=AssetType.ROOT_DOMAIN,
                    canonical_key=host,
                    display_name=host,
                    scope_status=self.classify_host_scope(host),
                    discovery_source=discovery_source,
                    provenance=safe_provenance,
                    host=host,
                    observed_at=ts,
                )
                host_record = self._upsert(
                    asset_type=AssetType.HOST,
                    canonical_key=host,
                    display_name=host,
                    scope_status=self.classify_host_scope(host),
                    discovery_source=discovery_source,
                    provenance=safe_provenance,
                    parent_asset_id=root_record.asset_id,
                    host=host,
                    observed_at=ts,
                )
                self.add_relationship(root_record.asset_id, AssetRelationType.CONTAINS, host_record.asset_id, observed_at=ts)
            else:
                host_record = self._upsert(
                    asset_type=AssetType.HOST,
                    canonical_key=host,
                    display_name=host,
                    scope_status=self.classify_host_scope(host),
                    discovery_source=discovery_source,
                    provenance=safe_provenance,
                    host=host,
                    observed_at=ts,
                )

        # Optional DNS pinned IP
        if pinned_ip:
            try:
                ip_record = self.register_ip(
                    pinned_ip,
                    discovery_source=DiscoverySource.DNS_PIN,
                    provenance=f"resolved for {host}",
                    observed_at=ts,
                )
                self.add_relationship(host_record.asset_id, AssetRelationType.RESOLVES_TO, ip_record.asset_id, observed_at=ts)
            except ValueError:
                pass

        # 2. Service
        svc_key = _service_url(scheme, host, port)
        svc_display = _endpoint_display_url(scheme, host, port, "/")
        svc_record = self._upsert(
            asset_type=AssetType.SERVICE,
            canonical_key=svc_key,
            display_name=svc_display.rstrip("/"),
            scope_status=self.classify_url_scope(svc_display, "GET"),
            discovery_source=discovery_source,
            provenance=safe_provenance,
            parent_asset_id=host_record.asset_id,
            host=host,
            scheme=scheme,
            port=port,
            path="/",
            observed_at=ts,
        )
        self.add_relationship(host_record.asset_id, AssetRelationType.CONTAINS, svc_record.asset_id, observed_at=ts)

        # 3. Application / API container
        is_api = _is_api_surface(path, content_type)
        container_type = AssetType.API if is_api else AssetType.APPLICATION
        container_suffix = "/api" if is_api else "/"
        container_key = f"{svc_key}{container_suffix}"
        container_url = _endpoint_display_url(scheme, host, port, path if is_api else "/")
        container_scope = self.classify_url_scope(container_url, http_method)
        container_record = self._upsert(
            asset_type=container_type,
            canonical_key=container_key,
            display_name=f"{svc_display.rstrip('/')}{' (API)' if is_api else ''}",
            scope_status=container_scope,
            discovery_source=discovery_source,
            provenance=safe_provenance,
            parent_asset_id=svc_record.asset_id,
            host=host,
            scheme=scheme,
            port=port,
            path=container_suffix,
            observed_at=ts,
        )
        self.add_relationship(svc_record.asset_id, AssetRelationType.CONTAINS, container_record.asset_id, observed_at=ts)

        # 4. Endpoint (query-stripped canonical URL + method)
        endpoint_url = _endpoint_display_url(scheme, host, port, path)
        endpoint_key = f"{http_method} {svc_key}{path}"
        endpoint_record = self._upsert(
            asset_type=AssetType.ENDPOINT,
            canonical_key=endpoint_key,
            display_name=f"{http_method} {endpoint_url}",
            scope_status=self.classify_url_scope(endpoint_url, http_method),
            discovery_source=discovery_source,
            provenance=safe_provenance,
            parent_asset_id=container_record.asset_id,
            host=host,
            scheme=scheme,
            port=port,
            path=path,
            method=http_method,
            metadata={"content_type": sanitize_utf8_text(content_type, max_length=128)} if content_type else None,
            observed_at=ts,
        )
        self.add_relationship(container_record.asset_id, AssetRelationType.CONTAINS, endpoint_record.asset_id, observed_at=ts)

        # 5. Query parameter names only (never values/secrets)
        for param_name in query_params:
            param_key = f"{endpoint_key}|QUERY|{param_name}"
            param_record = self._upsert(
                asset_type=AssetType.PARAMETER,
                canonical_key=param_key,
                display_name=f"{param_name} (QUERY)",
                scope_status=endpoint_record.scope_status,
                discovery_source=discovery_source,
                provenance=safe_provenance,
                parent_asset_id=endpoint_record.asset_id,
                host=host,
                scheme=scheme,
                port=port,
                path=path,
                method=http_method,
                parameter_name=param_name,
                parameter_location="QUERY",
                observed_at=ts,
            )
            self.add_relationship(endpoint_record.asset_id, AssetRelationType.CONTAINS, param_record.asset_id, observed_at=ts)

        return endpoint_record

    def register_parameter(
        self,
        endpoint_url: str,
        parameter_name: str,
        *,
        method: str = "GET",
        parameter_location: str = "QUERY",
        discovery_source: DiscoverySource = DiscoverySource.ADAPTER_OBSERVATION,
        provenance: str = "",
        pinned_ip: Optional[str] = None,
        observed_at: Optional[str] = None,
    ) -> AssetRecord:
        clean_name = sanitize_utf8_text(parameter_name, max_length=128)
        if not clean_name:
            raise ValueError("parameter_name must be non-empty")
        loc = (parameter_location or "QUERY").upper()
        with self._lock:
            endpoint = self._register_url_hierarchy_unlocked(
                endpoint_url,
                method=method,
                discovery_source=discovery_source,
                provenance=provenance,
                pinned_ip=pinned_ip,
                observed_at=observed_at,
            )
            param_key = f"{endpoint.canonical_key}|{loc}|{clean_name}"
            param_record = self._upsert(
                asset_type=AssetType.PARAMETER,
                canonical_key=param_key,
                display_name=f"{clean_name} ({loc})",
                scope_status=endpoint.scope_status,
                discovery_source=discovery_source,
                provenance=provenance or redact_url(endpoint_url),
                parent_asset_id=endpoint.asset_id,
                host=endpoint.host,
                scheme=endpoint.scheme,
                port=endpoint.port,
                path=endpoint.path,
                method=endpoint.method,
                parameter_name=clean_name,
                parameter_location=loc,
                observed_at=observed_at,
            )
            self.add_relationship(endpoint.asset_id, AssetRelationType.CONTAINS, param_record.asset_id, observed_at=observed_at)
            return param_record

    def register_auth_surface(
        self,
        endpoint_url: str,
        *,
        auth_kind: str,
        surface_name: str,
        method: str = "GET",
        discovery_source: DiscoverySource = DiscoverySource.PASSIVE_HTML,
        provenance: str = "",
        observed_at: Optional[str] = None,
    ) -> AssetRecord:
        clean_kind = sanitize_utf8_text(auth_kind, max_length=64).upper()
        clean_name = sanitize_utf8_text(surface_name, max_length=128)
        if not clean_kind or not clean_name:
            raise ValueError("auth_kind and surface_name must be non-empty")
        with self._lock:
            endpoint = self._register_url_hierarchy_unlocked(
                endpoint_url,
                method=method,
                discovery_source=discovery_source,
                provenance=provenance,
                observed_at=observed_at,
            )
            auth_key = f"{endpoint.canonical_key}|{clean_kind}|{clean_name}"
            auth_record = self._upsert(
                asset_type=AssetType.AUTH_SURFACE,
                canonical_key=auth_key,
                display_name=f"{clean_kind}: {clean_name}",
                scope_status=endpoint.scope_status,
                discovery_source=discovery_source,
                provenance=provenance or redact_url(endpoint_url),
                parent_asset_id=endpoint.asset_id,
                host=endpoint.host,
                scheme=endpoint.scheme,
                port=endpoint.port,
                path=endpoint.path,
                method=endpoint.method,
                auth_kind=clean_kind,
                observed_at=observed_at,
            )
            self.add_relationship(endpoint.asset_id, AssetRelationType.PROTECTED_BY, auth_record.asset_id, observed_at=observed_at)
            return auth_record

    def attach_technologies(self, asset_id: str, technologies: Iterable[str]) -> AssetRecord:
        with self._lock:
            existing = self._assets.get(asset_id)
            if existing is None:
                raise KeyError(f"unknown asset_id: {asset_id}")
            merged = tuple(
                dict.fromkeys(
                    (*existing.technologies, *(sanitize_utf8_text(t, max_length=64) for t in technologies if t))
                )
            )
            updated = replace(existing, technologies=merged)
            self._assets[asset_id] = updated
            return updated

    def attach_coverage_fingerprint(self, asset_id: str, fingerprint: str) -> AssetRecord:
        with self._lock:
            existing = self._assets.get(asset_id)
            if existing is None:
                raise KeyError(f"unknown asset_id: {asset_id}")
            if not fingerprint:
                return existing
            merged = tuple(dict.fromkeys((*existing.coverage_fingerprints, str(fingerprint))))
            updated = replace(existing, coverage_fingerprints=merged)
            self._assets[asset_id] = updated
            return updated

    def restore(
        self,
        records: Iterable[AssetRecord],
        relationships: Iterable[AssetRelationship],
    ) -> None:
        """Restore persisted records while recomputing live scope status fail-closed."""
        with self._lock:
            for record in records:
                live_scope = self.reevaluate_record_scope(record)
                self._assets[record.asset_id] = replace(record, scope_status=live_scope)
            for rel in relationships:
                if rel.source_asset_id in self._assets and rel.target_asset_id in self._assets:
                    self._edges[(rel.source_asset_id, rel.relation, rel.target_asset_id)] = rel

    # ---------------- queries ----------------

    def get(self, asset_id: str) -> Optional[AssetRecord]:
        with self._lock:
            return self._assets.get(asset_id)

    def all_assets(self) -> List[AssetRecord]:
        with self._lock:
            return sorted(self._assets.values(), key=lambda r: (r.asset_type.value, r.canonical_key))

    def authorized_assets(self, asset_type: Optional[AssetType] = None) -> List[AssetRecord]:
        with self._lock:
            return [
                r for r in self.all_assets()
                if r.scope_status == AssetScopeStatus.AUTHORIZED
                and (asset_type is None or r.asset_type == asset_type)
            ]

    def children_of(self, asset_id: str) -> List[AssetRecord]:
        with self._lock:
            return [
                self._assets[edge.target_asset_id]
                for edge in self._edges.values()
                if edge.source_asset_id == asset_id
                and edge.relation == AssetRelationType.CONTAINS
                and edge.target_asset_id in self._assets
            ]

    def relationships(self) -> List[AssetRelationship]:
        with self._lock:
            return list(self._edges.values())

    def by_coverage_fingerprint(self, fingerprint: str) -> List[AssetRecord]:
        with self._lock:
            return [r for r in self.all_assets() if fingerprint in r.coverage_fingerprints]

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            by_type: Dict[str, int] = {}
            by_scope: Dict[str, int] = {}
            for record in self._assets.values():
                by_type[record.asset_type.value] = by_type.get(record.asset_type.value, 0) + 1
                by_scope[record.scope_status.value] = by_scope.get(record.scope_status.value, 0) + 1
            return {
                "total_assets": len(self._assets),
                "total_relationships": len(self._edges),
                "by_type": dict(sorted(by_type.items())),
                "by_scope": dict(sorted(by_scope.items())),
            }


# ==========================================
# Zero-network passive HTML/header extraction
# ==========================================

class _SurfaceHTMLParser(HTMLParser):
    """Extract links, script refs, forms, and input names without execution."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []
        self.scripts: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self._active_form: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        lowered = tag.lower()
        attr_map = {str(k).lower(): ("" if v is None else str(v)) for k, v in attrs}
        if lowered == "a" and attr_map.get("href"):
            self.links.append(attr_map["href"])
        elif lowered == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"])
        elif lowered == "form":
            self._active_form = {
                "action": attr_map.get("action", ""),
                "method": (attr_map.get("method") or "GET").upper(),
                "fields": [],
                "has_password": False,
            }
            self.forms.append(self._active_form)
        elif lowered in ("input", "select", "textarea"):
            name = attr_map.get("name", "")
            input_type = (attr_map.get("type") or "text").lower()
            if self._active_form is not None:
                if name:
                    self._active_form["fields"].append((name, input_type))
                if lowered == "input" and input_type == "password":
                    self._active_form["has_password"] = True
            elif name:
                self.forms.append({
                    "action": "",
                    "method": "GET",
                    "fields": [(name, input_type)],
                    "has_password": lowered == "input" and input_type == "password",
                })

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._active_form = None


class PassiveAssetExtractor:
    """Populate AssetInventory strictly from already-fetched HTTP responses."""

    def __init__(self) -> None:
        self._header_rules = BackendFingerprinter.HEADER_RULES

    def ingest_exchange(
        self,
        inventory: AssetInventory,
        request_url: str,
        response: TestResponse,
        *,
        method: str = "GET",
        observed_at: Optional[str] = None,
    ) -> List[str]:
        """Extract assets from one HTTP exchange with zero network access."""
        discovered_ids: List[str] = []
        headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        content_type = headers.get("content-type", "")
        source_endpoint = inventory.register_url_hierarchy(
            request_url,
            method=method,
            discovery_source=DiscoverySource.PASSIVE_HTTP,
            provenance=f"HTTP {response.status_code} {redact_url(request_url)}",
            pinned_ip=response.pinned_ip,
            content_type=content_type,
            observed_at=observed_at,
        )
        discovered_ids.append(source_endpoint.asset_id)

        # Passive header technology hints (reusing BackendFingerprinter rules)
        technologies: List[str] = []
        for header, marker, technology in self._header_rules:
            if marker in headers.get(header, "").lower():
                technologies.append(technology)
        if technologies:
            inventory.attach_technologies(source_endpoint.asset_id, technologies)
            if source_endpoint.parent_asset_id:
                inventory.attach_technologies(source_endpoint.parent_asset_id, technologies)

        # Auth surface indicators from headers (never retain credential/cookie values)
        if "www-authenticate" in headers:
            scheme_name = headers["www-authenticate"].split(" ", 1)[0].strip() or "HTTP"
            auth_rec = inventory.register_auth_surface(
                request_url,
                auth_kind="HEADER_AUTH",
                surface_name=f"www-authenticate:{scheme_name}",
                method=method,
                discovery_source=DiscoverySource.PASSIVE_HEADER,
                provenance="response header www-authenticate",
                observed_at=observed_at,
            )
            discovered_ids.append(auth_rec.asset_id)
        if "set-cookie" in headers:
            auth_rec = inventory.register_auth_surface(
                request_url,
                auth_kind="COOKIE",
                surface_name="set-cookie",
                method=method,
                discovery_source=DiscoverySource.PASSIVE_HEADER,
                provenance="response header set-cookie (value omitted)",
                observed_at=observed_at,
            )
            discovered_ids.append(auth_rec.asset_id)

        # Path-based auth surface hint
        if any(marker in (source_endpoint.path or "").lower() for marker in _AUTH_PATH_MARKERS):
            auth_rec = inventory.register_auth_surface(
                request_url,
                auth_kind="AUTH_PATH",
                surface_name=source_endpoint.path or "/",
                method=method,
                discovery_source=DiscoverySource.PASSIVE_HTTP,
                provenance="auth path heuristic",
                observed_at=observed_at,
            )
            discovered_ids.append(auth_rec.asset_id)

        if not response_is_analyzable(response):
            return list(dict.fromkeys(discovered_ids))

        body = response.body or ""
        if len(body.encode("utf-8", errors="ignore")) > _MAX_PASSIVE_HTML_BYTES:
            return list(dict.fromkeys(discovered_ids))
        lowered_ct = content_type.lower()
        if "html" not in lowered_ct and "<html" not in body.lower() and "<form" not in body.lower() and "<a " not in body.lower():
            return list(dict.fromkeys(discovered_ids))

        parser = _SurfaceHTMLParser()
        try:
            parser.feed(body)
            parser.close()
        except Exception:
            return list(dict.fromkeys(discovered_ids))

        def _try_register_ref(ref: str, ref_method: str, prov: str) -> Optional[AssetRecord]:
            resolved = urljoin(request_url, ref.strip())
            try:
                target_rec = inventory.register_url_hierarchy(
                    resolved,
                    method=ref_method,
                    discovery_source=DiscoverySource.PASSIVE_HTML,
                    provenance=prov,
                    observed_at=observed_at,
                )
            except ValueError:
                return None
            inventory.add_relationship(
                source_endpoint.asset_id,
                AssetRelationType.LINKS_TO,
                target_rec.asset_id,
                observed_at=observed_at,
            )
            discovered_ids.append(target_rec.asset_id)
            return target_rec

        for href in parser.links:
            _try_register_ref(href, "GET", "passive HTML <a href>")

        for src in parser.scripts:
            _try_register_ref(src, "GET", "passive HTML <script src>")

        for form in parser.forms:
            action = form["action"] or request_url
            form_method = form["method"] if form["method"] in ("GET", "POST") else "POST"
            resolved_action = urljoin(request_url, action)
            form_endpoint = _try_register_ref(resolved_action, form_method, "passive HTML <form action>")
            if form_endpoint is None:
                continue
            loc = "QUERY" if form_method == "GET" else "BODY_FORM"
            for field_name, _input_type in form["fields"]:
                param_rec = inventory.register_parameter(
                    resolved_action,
                    field_name,
                    method=form_method,
                    parameter_location=loc,
                    discovery_source=DiscoverySource.PASSIVE_HTML,
                    provenance="passive HTML form input",
                    observed_at=observed_at,
                )
                discovered_ids.append(param_rec.asset_id)
            if form["has_password"]:
                auth_rec = inventory.register_auth_surface(
                    resolved_action,
                    auth_kind="PASSWORD_FORM",
                    surface_name=f"{form_method} {form_endpoint.path or '/'}",
                    method=form_method,
                    discovery_source=DiscoverySource.PASSIVE_HTML,
                    provenance="passive HTML <input type=password>",
                    observed_at=observed_at,
                )
                discovered_ids.append(auth_rec.asset_id)

        return list(dict.fromkeys(discovered_ids))


# ==========================================
# Bounded scope-enforced discovery adapter
# ==========================================

@dataclass(frozen=True)
class SurfaceDiscoveryResult:
    coverage_outcome: TestOutcome
    requests_sent: int
    discovered_asset_ids: Tuple[str, ...]
    out_of_scope_urls_seen: Tuple[str, ...]
    reason: str


class TargetSurfaceDiscoveryAdapter(BaseVulnerabilityAdapter):
    """Bounded GET surface discovery strictly routed through execute_request()."""

    MAX_DISCOVERY_REQUESTS = _MAX_DISCOVERY_REQUESTS

    def __init__(
        self,
        request_engine: Any,
        scope_engine: Any,
        *,
        budget_manager: BudgetManager,
        scan_id: str,
        max_concurrent_requests: int = 3,
        max_discovery_requests: int = _MAX_DISCOVERY_REQUESTS,
    ) -> None:
        if budget_manager is None:
            raise ValueError("TargetSurfaceDiscoveryAdapter requires the shared BudgetManager")
        if not isinstance(scan_id, str) or not scan_id.strip():
            raise ValueError("TargetSurfaceDiscoveryAdapter requires a non-empty scan_id")
        if (
            isinstance(max_discovery_requests, bool)
            or not isinstance(max_discovery_requests, int)
            or max_discovery_requests <= 0
            or max_discovery_requests > _MAX_DISCOVERY_REQUESTS
        ):
            raise ValueError(f"max_discovery_requests must be in 1..{_MAX_DISCOVERY_REQUESTS}")
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )
        self.max_discovery_requests = max_discovery_requests
        self.extractor = PassiveAssetExtractor()

    async def discover(
        self,
        seed_urls: Sequence[str],
        inventory: AssetInventory,
    ) -> SurfaceDiscoveryResult:
        """Fetch explicitly supplied seed URLs (no automatic link crawling)."""
        dedup_urls = list(dict.fromkeys(str(u).strip() for u in seed_urls if str(u).strip()))
        if not dedup_urls:
            return SurfaceDiscoveryResult(
                coverage_outcome=TestOutcome.SKIPPED,
                requests_sent=0,
                discovered_asset_ids=(),
                out_of_scope_urls_seen=(),
                reason="no seed URLs supplied for surface discovery",
            )
        if len(dedup_urls) > self.max_discovery_requests:
            raise ValueError(
                f"seed_urls length {len(dedup_urls)} exceeds max_discovery_requests={self.max_discovery_requests}"
            )

        outcomes: List[TestOutcome] = []
        discovered: List[str] = []
        requests_sent = 0
        reasons: List[str] = []

        for url in dedup_urls:
            req = TestRequest(url=url, method="GET", follow_redirects=False)
            outcome = await self.execute_request(req)
            if outcome.status == AttemptStatus.SCOPE_REJECTED:
                try:
                    rec = inventory.register_url_hierarchy(
                        url,
                        method="GET",
                        discovery_source=DiscoverySource.TARGET_SEED,
                        provenance="rejected by ScopeEngine before network access",
                    )
                    discovered.append(rec.asset_id)
                except ValueError:
                    pass
                outcomes.append(TestOutcome.SKIPPED)
                reasons.append(f"out-of-scope seed skipped: {redact_url(url)}")
                continue
            if outcome.status == AttemptStatus.BUDGET_EXHAUSTED:
                outcomes.append(TestOutcome.SKIPPED)
                reasons.append("budget exhausted during surface discovery")
                break
            if outcome.response is not None:
                requests_sent += 1
            if outcome.ok and outcome.response is not None:
                ids = self.extractor.ingest_exchange(
                    inventory,
                    url,
                    outcome.response,
                    method="GET",
                )
                discovered.extend(ids)
                outcomes.append(TestOutcome.PRESENT)
            else:
                outcomes.append(outcome.coverage_outcome)
                reasons.append(outcome.reason)

        out_of_scope = tuple(
            r.display_name
            for r in inventory.all_assets()
            if r.scope_status == AssetScopeStatus.OUT_OF_SCOPE
            and r.asset_type == AssetType.ENDPOINT
        )
        final_outcome = aggregate_coverage(outcomes)
        summary_reason = (
            "; ".join(dict.fromkeys(reasons))
            if reasons
            else f"discovered {len(set(discovered))} asset(s) across {requests_sent} request(s)"
        )
        return SurfaceDiscoveryResult(
            coverage_outcome=final_outcome,
            requests_sent=requests_sent,
            discovered_asset_ids=tuple(dict.fromkeys(discovered)),
            out_of_scope_urls_seen=out_of_scope,
            reason=summary_reason,
        )
