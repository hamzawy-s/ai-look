"""Canonical vulnerability taxonomy & alias normalization for Adapter 2 (Phase 15)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Optional


@dataclass(frozen=True)
class VulnerabilitySpec:
    canonical_id: str
    cwe_id: Optional[str]
    default_severity: str
    category: str


CANONICAL_TAXONOMY: Dict[str, VulnerabilitySpec] = {
    "SQL_INJECTION": VulnerabilitySpec("SQL_INJECTION", "CWE-89", "HIGH", "WEB"),
    "XSS": VulnerabilitySpec("XSS", "CWE-79", "HIGH", "WEB"),
    "XSS_REFLECTED_ATTRIBUTE": VulnerabilitySpec("XSS_REFLECTED_ATTRIBUTE", "CWE-79", "HIGH", "WEB"),
    "XSS_REFLECTED_JS_STRING": VulnerabilitySpec("XSS_REFLECTED_JS_STRING", "CWE-79", "HIGH", "WEB"),
    "DOM_XSS": VulnerabilitySpec("DOM_XSS", "CWE-79", "HIGH", "WEB"),
    "STORED_XSS": VulnerabilitySpec("STORED_XSS", "CWE-79", "HIGH", "WEB"),
    "COMMAND_INJECTION": VulnerabilitySpec("COMMAND_INJECTION", "CWE-78", "CRITICAL", "WEB"),
    "PATH_TRAVERSAL": VulnerabilitySpec("PATH_TRAVERSAL", "CWE-22", "HIGH", "WEB"),
    "LOCAL_FILE_INCLUSION": VulnerabilitySpec("LOCAL_FILE_INCLUSION", "CWE-22", "HIGH", "WEB"),
    "SSRF": VulnerabilitySpec("SSRF", "CWE-918", "HIGH", "WEB"),
    "OPEN_REDIRECT": VulnerabilitySpec("OPEN_REDIRECT", "CWE-601", "MEDIUM", "WEB"),
    "UNRESTRICTED_FILE_UPLOAD": VulnerabilitySpec("UNRESTRICTED_FILE_UPLOAD", "CWE-434", "HIGH", "WEB"),
    "SECURITY_MISCONFIGURATION": VulnerabilitySpec("SECURITY_MISCONFIGURATION", "CWE-693", "LOW", "WEB"),
    "EXPOSED_API_DOCUMENTATION": VulnerabilitySpec("EXPOSED_API_DOCUMENTATION", "CWE-200", "LOW", "EXPOSURE"),
    "EXPOSED_CONFIG_FILE": VulnerabilitySpec("EXPOSED_CONFIG_FILE", "CWE-200", "MEDIUM", "EXPOSURE"),
    "EXPOSED_DEBUG_INFO": VulnerabilitySpec("EXPOSED_DEBUG_INFO", "CWE-200", "MEDIUM", "EXPOSURE"),
    "EXPOSED_BACKUP_ARTIFACT": VulnerabilitySpec("EXPOSED_BACKUP_ARTIFACT", "CWE-200", "HIGH", "EXPOSURE"),
    "EXPOSED_REPO_REFERENCE": VulnerabilitySpec("EXPOSED_REPO_REFERENCE", "CWE-200", "INFO", "EXPOSURE"),
    "EXPOSED_SYNTHETIC_CREDENTIAL": VulnerabilitySpec("EXPOSED_SYNTHETIC_CREDENTIAL", "CWE-798", "HIGH", "EXPOSURE"),
    "BROKEN_AUTHENTICATION": VulnerabilitySpec("BROKEN_AUTHENTICATION", "CWE-306", "HIGH", "AUTH"),
    "SESSION_MANAGEMENT_WEAKNESS": VulnerabilitySpec("SESSION_MANAGEMENT_WEAKNESS", "CWE-384", "MEDIUM", "AUTH"),
    "CSRF_MISSING_PROTECTION": VulnerabilitySpec("CSRF_MISSING_PROTECTION", "CWE-352", "MEDIUM", "WEB"),
    "CORS_MISCONFIGURATION": VulnerabilitySpec("CORS_MISCONFIGURATION", "CWE-942", "HIGH", "WEB"),
    "MISSING_RATE_LIMITING": VulnerabilitySpec("MISSING_RATE_LIMITING", "CWE-770", "LOW", "API"),
    "WEBSOCKET_ORIGIN_MISCONFIGURATION": VulnerabilitySpec("WEBSOCKET_ORIGIN_MISCONFIGURATION", "CWE-346", "MEDIUM", "WEB"),
    "RACE_CONDITION": VulnerabilitySpec("RACE_CONDITION", "CWE-362", "HIGH", "LOGIC"),
    "BROKEN_OBJECT_LEVEL_AUTHORIZATION": VulnerabilitySpec("BROKEN_OBJECT_LEVEL_AUTHORIZATION", "CWE-639", "HIGH", "API"),
    "BROKEN_FUNCTION_LEVEL_AUTHORIZATION": VulnerabilitySpec("BROKEN_FUNCTION_LEVEL_AUTHORIZATION", "CWE-862", "HIGH", "API"),
    "EXCESSIVE_DATA_EXPOSURE": VulnerabilitySpec("EXCESSIVE_DATA_EXPOSURE", "CWE-200", "MEDIUM", "API"),
    "MASS_ASSIGNMENT": VulnerabilitySpec("MASS_ASSIGNMENT", "CWE-915", "HIGH", "API"),
    "GRAPHQL_INTROSPECTION_EXPOSED": VulnerabilitySpec("GRAPHQL_INTROSPECTION_EXPOSED", "CWE-200", "MEDIUM", "API"),
    "GRAPHQL_AUTHORIZATION_WEAKNESS": VulnerabilitySpec("GRAPHQL_AUTHORIZATION_WEAKNESS", "CWE-862", "HIGH", "API"),
    "WAF_DETECTED": VulnerabilitySpec("WAF_DETECTED", None, "INFO", "DEFENSE"),
}

_ALIAS_MAP: Dict[str, str] = {
    "SQLI": "SQL_INJECTION",
    "SQLINJECTION": "SQL_INJECTION",
    "CROSSSITESCRIPTING": "XSS",
    "XSS": "XSS",
    "REFLECTEDXSS": "XSS",
    "CMDI": "COMMAND_INJECTION",
    "CMDINJECTION": "COMMAND_INJECTION",
    "COMMANDINJECTION": "COMMAND_INJECTION",
    "OSCOMMANDINJECTION": "COMMAND_INJECTION",
    "OSCMDI": "COMMAND_INJECTION",
    "RCE": "COMMAND_INJECTION",
    "IDOR": "BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    "BOLA": "BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    "BFLA": "BROKEN_FUNCTION_LEVEL_AUTHORIZATION",
    "LFI": "LOCAL_FILE_INCLUSION",
    "LOCALFILEINCLUSION": "LOCAL_FILE_INCLUSION",
    "SERVERSIDEREQUESTFORGERY": "SSRF",
    "SSRF": "SSRF",
    "PATHTRAVERSAL": "PATH_TRAVERSAL",
    "DIRECTORYTRAVERSAL": "PATH_TRAVERSAL",
    "OPENREDIRECT": "OPEN_REDIRECT",
    "URLREDIRECT": "OPEN_REDIRECT",
    "CSRF": "CSRF_MISSING_PROTECTION",
    "CORS": "CORS_MISCONFIGURATION",
    "GRAPHQLAUTHZ": "GRAPHQL_AUTHORIZATION_WEAKNESS",
    "GRAPHQLAUTHORIZATION": "GRAPHQL_AUTHORIZATION_WEAKNESS",
    "GRAPHQLINTROSPECTION": "GRAPHQL_INTROSPECTION_EXPOSED",
}


def normalize_vulnerability_type(raw_type: object) -> str:
    """Normalize aliases and formatting into canonical AI Look vulnerability IDs."""
    if not isinstance(raw_type, str) or not raw_type.strip():
        return "UNKNOWN"
    upper = raw_type.strip().upper().replace("-", "_").replace(" ", "_")
    if upper in CANONICAL_TAXONOMY:
        return upper
    compact = re.sub(r"[^A-Z0-9]", "", upper)
    if compact in _ALIAS_MAP:
        return _ALIAS_MAP[compact]
    return upper


def get_vulnerability_spec(raw_type: object) -> Optional[VulnerabilitySpec]:
    return CANONICAL_TAXONOMY.get(normalize_vulnerability_type(raw_type))


def is_cmdi_finding_type(raw_type: object) -> bool:
    return normalize_vulnerability_type(raw_type) == "COMMAND_INJECTION"
