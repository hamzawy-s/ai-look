"""Adapter 1 bridge: workspace orchestration, SARIF 2.1.0, and SourceHintBundle integration.

Reuses the EXISTING ``adapters.adapter2.source_hints.SourceHintBundle`` model
(no duplicate hint dataclasses) and computes Core ``DeduplicationEngine``
fingerprints without modifying ``core_engine.py``.
"""
from __future__ import annotations

import dataclasses
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from core_engine import DeduplicationEngine, Finding

from .deps import (
    DependencyAdapter,
    LocalAdvisoryProvider,
    UNSUPPORTED_ECOSYSTEMS,
    VulnerabilityProvider,
    _toml_loader,
)
from .sandbox import DockerSandbox
from .sast import SASTAdapter
from .upload import FileUploadHandler, PreparedWorkspace, UploadLimits

ADAPTER1_VERSION = "1.0.0"
ADAPTER1_STATUS_SCHEMA_VERSION = "adapter1.status.v1"
ADAPTER1_MAX_UPLOAD_BYTES = 10 * 1024 * 1024
ADAPTER1_API_LIMITS = UploadLimits(
    max_files=2000,
    max_file_bytes=5 * 1024 * 1024,
    max_total_bytes=50 * 1024 * 1024,
    max_depth=16,
    max_compression_ratio=100.0,
)


def _extract_line_from_evidence(finding: Finding) -> Optional[int]:
    for item in finding.evidence:
        for part in str(item).split(";"):
            p = part.strip()
            if p.startswith("line="):
                try:
                    return int(p.split("=", 1)[1])
                except ValueError:
                    return None
    return None


def findings_to_sarif(
    findings: Sequence[Finding],
    *,
    tool_name: str = "AI Look Adapter 1",
    tool_version: str = "1.0.0",
) -> Dict[str, Any]:
    """Export canonical Adapter 1 findings as valid SARIF 2.1.0 JSON."""
    results: List[Dict[str, Any]] = []
    rules: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        if f.type not in rules:
            rule_obj: Dict[str, Any] = {
                "id": f.type,
                "shortDescription": {"text": f.type},
                "properties": {"tags": ["security", f.source.lower()]},
            }
            if f.cwe_id:
                rule_obj["properties"]["cwe"] = f.cwe_id
            rules[f.type] = rule_obj
        line = _extract_line_from_evidence(f) or 1
        level = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "note",
        }.get(f.severity.value, "warning")
        results.append({
            "ruleId": f.type,
            "level": level,
            "message": {"text": (f.evidence[0] if f.evidence else f.type)[:500]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.target},
                    "region": {"startLine": line},
                }
            }],
            "properties": {
                "vuln_class": f.type,
                "parameter": f.parameter,
                "method": f.method or "SAST",
                "cwe_id": f.cwe_id,
                "fingerprint": f.fingerprint,
                "status": f.status.value,
                "requires_human_review": f.requires_human_review,
                "authoritative_confirmation": False,
            },
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "version": tool_version,
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }


def findings_to_source_hints(findings: Sequence[Finding]):
    """Convert Adapter 1 findings into existing Adapter 2 ``SourceHintBundle`` (read-only hints)."""
    from adapters.adapter2.source_hints import SourceHint, SourceHintBundle

    hints = [
        SourceHint(
            rule_id=f.type,
            vuln_class=f.type.upper(),
            route_path="/",
            parameter=f.parameter,
            method="GET",
            source_file=f.target,
            source_line=_extract_line_from_evidence(f),
            message="; ".join(f.evidence[:2])[:500],
            confidence=min(0.7, max(0.1, float(f.confidence))),
        )
        for f in findings
    ]
    return SourceHintBundle(
        bundle_id="adapter1-static-hints",
        source_tool="Adapter1-SAST-SCA",
        hints=tuple(hints),
    )


def analyze_workspace(
    workspace: PreparedWorkspace,
    *,
    modes: Sequence[str] = ("sast", "sca"),
    sca_provider: Optional[VulnerabilityProvider] = None,
    enable_semgrep: bool = False,
    include_sarif: bool = False,
    include_source_hints: bool = False,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Run canonical SAST/SCA against a ``PreparedWorkspace`` without executing target code."""
    clean_modes = [m.strip().lower() for m in modes if m.strip().lower() in {"sast", "sca"}]
    raw_findings: List[Finding] = []
    coverage: Dict[str, Any] = {}
    network_used = False

    if "sast" in clean_modes:
        sast_res = SASTAdapter(enable_semgrep=enable_semgrep).scan_path(workspace.source_root)
        raw_findings.extend(sast_res.findings)
        coverage["sast"] = sast_res.summary()
    if "sca" in clean_modes:
        provider = sca_provider or LocalAdvisoryProvider()
        sca_res = DependencyAdapter(provider=provider).scan_path(workspace.source_root)
        raw_findings.extend(sca_res.findings)
        coverage["sca"] = sca_res.summary()
        network_used = bool(sca_res.network_used)

    deduped = DeduplicationEngine().deduplicate(raw_findings)
    provenance: Dict[str, Any] = {
        "adapter": "adapter1",
        "adapter_version": ADAPTER1_VERSION,
        "target_code_executed": False,
        "network_used": network_used,
        "authoritative_confirmation": False,
        "requires_human_review": True,
    }
    if workspace_id is not None:
        provenance["workspace_id"] = workspace_id
    payload: Dict[str, Any] = {
        "modes": clean_modes,
        "findings": deduped,
        "finding_count": len(deduped),
        "coverage": coverage,
        "workspace_summary": {
            "source_kind": workspace.source_kind,
            "file_count": workspace.file_count,
            "total_bytes": workspace.total_bytes,
        },
        "provenance": provenance,
    }
    if include_sarif:
        payload["sarif"] = findings_to_sarif(deduped)
    if include_source_hints:
        bundle = findings_to_source_hints(deduped)
        payload["source_hints"] = {
            "bundle_id": bundle.bundle_id,
            "source_tool": bundle.source_tool,
            "hint_count": len(bundle.hints),
            "hints": [dataclasses.asdict(h) for h in bundle.hints],
        }
    return payload


def analyze_zip_archive(
    zip_path: str | Path,
    *,
    limits: Optional[UploadLimits] = None,
    temp_root: Optional[str | Path] = None,
    modes: Sequence[str] = ("sast", "sca"),
    sca_provider: Optional[VulnerabilityProvider] = None,
    enable_semgrep: bool = False,
    include_sarif: bool = False,
    include_source_hints: bool = False,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Safely ingest, analyze, and unconditionally clean up a ZIP source archive."""
    with FileUploadHandler(limits=limits, temp_root=temp_root).prepare_zip(zip_path) as ws:
        return analyze_workspace(
            ws,
            modes=modes,
            sca_provider=sca_provider,
            enable_semgrep=enable_semgrep,
            include_sarif=include_sarif,
            include_source_hints=include_source_hints,
            workspace_id=workspace_id,
        )


def adapter1_status() -> Dict[str, Any]:
    """Return honest, secret-free Adapter 1 capability and readiness status."""
    lim = UploadLimits()
    semgrep_present = bool(shutil.which("semgrep"))
    toml_parser = getattr(_toml_loader, "__name__", None) or "stdlib-fallback"
    return {
        "component": "adapter1",
        "schema_version": ADAPTER1_STATUS_SCHEMA_VERSION,
        "version": ADAPTER1_VERSION,
        "state": "ready",
        "acceptance_status": "ACCEPTED_WITH_LIMITATIONS",
        "component_states": {
            "archive_upload": "implemented_verified",
            "sast_python_ast": "implemented_verified",
            "sast_js_ts_php": "partially_implemented",
            "sast_semgrep_optional": "partially_implemented",
            "sca_pypi_npm_packagist": "implemented_verified",
            "sca_other_ecosystems": "unavailable",
            "sarif_source_hints": "implemented_verified",
            "sandbox": "deferred",
        },
        "sast": {
            "canonical_module": "adapters/adapter1/sast.py",
            "builtin_engine": "ready",
            "supported_languages": {
                "python": "intra-file AST taint (SQLi, CMDi, eval/exec, deserialization, path traversal, SSRF, secrets, weak hash)",
                "javascript_typescript": "bounded intra-line pattern checks (limited)",
                "php": "bounded intra-line pattern checks (limited)",
            },
            "semgrep_optional": {
                "enabled_by_default": False,
                "binary_available": semgrep_present,
                "license": "LGPL-2.1",
                "install_hint": "Install optional requirements-adapter1.txt outside core CI.",
            },
        },
        "sca": {
            "canonical_module": "adapters/adapter1/deps.py",
            "supported_ecosystems": ["PyPI (requirements*.txt, pyproject.toml)", "npm (package.json, package-lock.json)", "Packagist (composer.json, composer.lock)"],
            "unsupported_ecosystems": list(UNSUPPORTED_ECOSYSTEMS),
            "osv_bridge": "ai_intelligence.knowledge.KnowledgeService.lookup_osv (cache-first, offline default)",
            "offline_provider": "LocalAdvisoryProvider",
        },
        "upload": {
            "canonical_module": "adapters/adapter1/upload.py",
            "state": "ready",
            "limits": {
                "max_files": lim.max_files,
                "max_file_bytes": lim.max_file_bytes,
                "max_total_bytes": lim.max_total_bytes,
                "max_depth": lim.max_depth,
                "max_compression_ratio": lim.max_compression_ratio,
            },
        },
        "api_limits": {
            "max_upload_bytes": ADAPTER1_MAX_UPLOAD_BYTES,
            "max_files": ADAPTER1_API_LIMITS.max_files,
            "max_file_bytes": ADAPTER1_API_LIMITS.max_file_bytes,
            "max_total_bytes": ADAPTER1_API_LIMITS.max_total_bytes,
            "max_depth": ADAPTER1_API_LIMITS.max_depth,
            "max_compression_ratio": ADAPTER1_API_LIMITS.max_compression_ratio,
        },
        "dependencies": {
            "python_required": ">=3.10",
            "core_runtime": ["pydantic", "core_engine"],
            "toml_parser": toml_parser,
            "optional_requirements_file": "requirements-adapter1.txt",
            "optional_external_tools": [
                {
                    "name": "semgrep",
                    "version": "1.190.0",
                    "license": "LGPL-2.1",
                    "enabled_by_default": False,
                    "binary_available": semgrep_present,
                    "failure_behavior": "Raises RuntimeError('semgrep_binary_unavailable') when enable_semgrep=True without binary.",
                }
            ],
            "platform_notes": [
                "Windows reserved names, ADS, and drive-prefix paths are rejected on all platforms.",
                "DockerSandbox is deferred and unavailable on all platforms.",
            ],
        },
        "documentation": {
            "architecture": "docs/adapter1-architecture.md",
            "completion_audit": "docs/adapter1-completion-audit.md",
        },
        "sandbox": DockerSandbox().status(),
        "sarif_source_hints": {
            "sarif_version": "2.1.0",
            "reused_model": "adapters.adapter2.source_hints.SourceHintBundle",
        },
        "authority_contract": {
            "authoritative_confirmation": False,
            "default_finding_status": "OPEN",
            "requires_human_review": True,
            "target_code_executed": False,
        },
    }
