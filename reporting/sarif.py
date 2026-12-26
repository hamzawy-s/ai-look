"""SARIF 2.1.0 exporter for confirmed AI Look Core Findings (Phase 13).

Guarantees:
* Only confirmed ``ObservationStatus.PRESENT`` Core Findings are emitted in
  ``runs[0].results`` (unverified candidates and ABSENT/NOT_TESTED findings
  are strictly excluded from results).
* Locations/URIs are redacted through ``adapters.adapter2.redaction.redact_url``.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from adapters.adapter2.redaction import redact_url, sanitize_snippet
from core_engine import Finding, ObservationStatus, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def generate_sarif_report(
    findings: Sequence[Finding],
    *,
    tool_name: str = "AI Look",
    tool_version: str = "2.0.0",
    candidates_count: int = 0,
    coverage_count: int = 0,
) -> Dict[str, Any]:
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    present_findings = [
        f for f in findings
        if isinstance(f, Finding) and f.observation_status == ObservationStatus.PRESENT
    ]

    for finding in present_findings:
        rule_id = f"AILOOK-{finding.type.upper()}"
        if rule_id not in rules_by_id:
            tags = ["security"]
            if finding.cwe_id:
                tags.append(finding.cwe_id)
            rule: Dict[str, Any] = {
                "id": rule_id,
                "name": finding.type,
                "shortDescription": {"text": f"{finding.type} vulnerability"},
                "defaultConfiguration": {"level": _sarif_level(finding.severity)},
                "properties": {"tags": tags},
            }
            if finding.remediation:
                rule["help"] = {"text": sanitize_snippet(finding.remediation, 1000)}
            rules_by_id[rule_id] = rule

        safe_uri = redact_url(finding.target)
        evidence_summary = "; ".join(sanitize_snippet(e, 240) for e in finding.evidence[:4])
        msg_text = f"{finding.type} confirmed on {safe_uri} (parameter={finding.parameter}, method={finding.method or 'GET'})"
        if evidence_summary:
            msg_text = f"{msg_text}. Evidence: {evidence_summary}"

        result_entry: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": _sarif_level(finding.severity),
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": safe_uri},
                    },
                    "logicalLocations": [
                        {
                            "name": finding.parameter or "endpoint",
                            "kind": "parameter",
                        }
                    ],
                }
            ],
            "partialFingerprints": {
                "aiLookFingerprint": finding.fingerprint or finding.id,
            },
            "properties": {
                "severity": finding.severity.value,
                "confidence": finding.confidence,
                "status": finding.status.value,
                "observationStatus": finding.observation_status.value,
                "source": finding.source,
                "cweId": finding.cwe_id,
            },
        }
        results.append(result_entry)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://github.com/hamzawy-s/ai-look",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
                "properties": {
                    "confirmedFindings": len(results),
                    "unverifiedCandidatesExcluded": int(candidates_count),
                    "coverageRecords": int(coverage_count),
                },
            }
        ],
    }


def export_sarif(
    findings: Sequence[Finding],
    path: str | Path,
    *,
    tool_name: str = "AI Look",
    tool_version: str = "2.0.0",
    candidates_count: int = 0,
    coverage_count: int = 0,
) -> Dict[str, Any]:
    sarif = generate_sarif_report(
        findings,
        tool_name=tool_name,
        tool_version=tool_version,
        candidates_count=candidates_count,
        coverage_count=coverage_count,
    )
    Path(path).write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return sarif
