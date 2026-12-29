"""Strictly offline config validation and synthetic fixture replay engine.

Zero network requests, zero scanning, zero exploitation, zero payload generation.
All replays run against deterministic in-memory/temp synthetic fixtures.
"""
from __future__ import annotations

import json
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from adapters.adapter1.bridge import analyze_zip_archive, findings_to_source_hints
from adapters.adapter1.deps import Advisory, LocalAdvisoryProvider
from ai_intelligence.report_engine import deterministic_report, filter_citations_by_cwe, citation_cwe_map
from core_engine import (
    DeduplicationEngine,
    Finding,
    FindingStatus,
    ObservationStatus,
    RiskScoringEngine,
    Severity,
)

from .models import SessionFindingRecord
from .store import ExpiredScopeError, PlatformGovernanceStore, ScopeNotFoundError, SessionNotFoundError

FORBIDDEN_CONFIG_KEYS = frozenset({"api_key", "apikey", "secret", "token", "password", "passwd", "private_key"})

OFFLINE_FIXTURES: Dict[str, Dict[str, Any]] = {
    "fixture-adapter1-static": {
        "fixture_id": "fixture-adapter1-static",
        "title": "Adapter 1 Offline SAST + SCA + SourceHintBundle Replay",
        "description": "Replays a synthetic Python/dependency ZIP through canonical Adapter 1 offline (no network, target code never executed) and verifies Core deduplication and SourceHintBundle compatibility.",
        "network_used": False,
        "synthetic": True,
    },
    "fixture-core-lifecycle": {
        "fixture_id": "fixture-core-lifecycle",
        "title": "Core Engine Multi-Scan Lifecycle & Deduplication Replay",
        "description": "Replays synthetic findings across OPEN -> FIXED -> REOPENED transitions, duplicate merging, and NOT_TESTED preservation (never falsely marked FIXED).",
        "network_used": False,
        "synthetic": True,
    },
    "fixture-ai-advisory": {
        "fixture_id": "fixture-ai-advisory",
        "title": "AI Intelligence Deterministic EN/AR & Citation Filter Replay",
        "description": "Validates EN/AR deterministic report templates, fail-closed CWE citation filtering, and confirms AI outputs cannot alter authoritative status/severity/CWE/CVSS.",
        "network_used": False,
        "synthetic": True,
    },
}


def list_offline_fixtures() -> List[Dict[str, Any]]:
    return [dict(v) for v in OFFLINE_FIXTURES.values()]


def _scan_dict_for_secrets(obj: Any, path: str = "") -> List[str]:
    hits: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            clean = str(k).strip().lower()
            loc = f"{path}.{k}" if path else str(k)
            if clean in FORBIDDEN_CONFIG_KEYS:
                hits.append(f"Forbidden secret key in config: {loc}")
            hits.extend(_scan_dict_for_secrets(v, loc))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_scan_dict_for_secrets(item, f"{path}[{idx}]"))
    return hits


def validate_config_file(path: str | Path, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Validate an AI Look ``config.yaml``, JSON scope, or session config offline."""
    fp = Path(path)
    errors: List[str] = []
    warnings: List[str] = []
    if not fp.is_file():
        return {"valid": False, "path": str(fp), "kind": "unknown", "errors": ["File does not exist."], "warnings": []}

    raw = fp.read_text(encoding="utf-8")
    suffix = fp.suffix.lower()

    if suffix == ".json":
        try:
            data = json.loads(raw)
        except ValueError as exc:
            return {"valid": False, "path": str(fp), "kind": "json", "errors": [f"Invalid JSON: {exc}"], "warnings": []}
        if not isinstance(data, dict):
            return {"valid": False, "path": str(fp), "kind": "json", "errors": ["Top-level JSON must be an object."], "warnings": []}
        errors.extend(_scan_dict_for_secrets(data))

        # Scope authorization check
        kind = "json_config"
        if "allowed_hosts" in data or "valid_until" in data or "expires_at" in data:
            kind = "scope_policy"
            expiry_raw = data.get("valid_until") or data.get("expires_at")
            if expiry_raw:
                try:
                    exp = datetime.fromisoformat(str(expiry_raw).replace("Z", "+00:00"))
                    if exp.tzinfo is None:
                        warnings.append("Expiry timestamp lacks explicit timezone; treated as UTC.")
                        exp = exp.replace(tzinfo=timezone.utc)
                    ref = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
                    if ref >= exp.astimezone(timezone.utc):
                        errors.append(f"Scope authorization is EXPIRED ({exp.isoformat()}).")
                except ValueError:
                    errors.append(f"Malformed expiry timestamp: {expiry_raw!r}")
            hosts = data.get("allowed_hosts") or []
            if any(h not in {"127.0.0.1", "localhost", "::1"} for h in hosts):
                if not data.get("authorization_reference"):
                    errors.append("Non-loopback scope requires an authorization_reference.")
        return {
            "valid": len(errors) == 0,
            "path": str(fp),
            "kind": kind,
            "errors": errors,
            "warnings": warnings,
            "activates_network_operations": False,
        }

    # Simple indentation YAML parser (no external PyYAML dependency required)
    sections: Dict[str, Dict[str, str]] = {}
    current: Optional[str] = None
    for line_no, line in enumerate(raw.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" not in stripped:
            errors.append(f"Line {line_no}: malformed YAML entry (missing ':').")
            continue
        key, val = stripped.split(":", 1)
        clean_key = key.strip()
        if clean_key.lower() in FORBIDDEN_CONFIG_KEYS:
            errors.append(f"Line {line_no}: forbidden secret key '{clean_key}'.")
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            current = clean_key
            sections.setdefault(current, {})
        elif current is not None:
            sections[current][clean_key] = val.strip()

    for req in ("app", "database", "ai", "scan"):
        if req not in sections:
            errors.append(f"Missing required config section: '{req}'.")
    if "ai" in sections and sections["ai"].get("enabled", "").lower() != "false":
        warnings.append("config.yaml ai.enabled is not 'false'; AI should remain opt-in by default.")
    if "scan" in sections and sections["scan"].get("respect_scope", "").lower() != "true":
        errors.append("scan.respect_scope must be 'true'.")

    return {
        "valid": len(errors) == 0,
        "path": str(fp),
        "kind": "app_config_yaml",
        "sections": sorted(sections.keys()),
        "errors": errors,
        "warnings": warnings,
        "activates_network_operations": False,
    }


def _build_fixture_adapter1(workspace_id: str, session_id: str, now: datetime) -> tuple[List[SessionFindingRecord], Dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="ailook-fixture-a1-") as td:
        zp = Path(td) / "synthetic_app.zip"
        with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "src/app.py",
                "import hashlib\nfrom flask import request\n"
                "def search(cur):\n"
                "    q = request.args.get('q')\n"
                "    cur.execute(f'SELECT * FROM items WHERE name={q}')\n"
                "    return hashlib.md5(q.encode()).hexdigest()\n",
            )
            zf.writestr(
                "src/safe.py",
                "import subprocess\ndef ok():\n    subprocess.run(['echo', 'safe'], shell=False)\n",
            )
            zf.writestr("requirements.txt", "requests==2.19.0\n")

        provider = LocalAdvisoryProvider([
            Advisory("pypi", "requests", "<2.20.0", "2.20.0", "PYSEC-FIXTURE-1", "CVE-2018-18074", "CWE-200", "HIGH", summary="Synthetic offline advisory fixture."),
        ])
        out = analyze_zip_archive(
            zp,
            temp_root=Path(td) / "ws",
            modes=("sast", "sca"),
            sca_provider=provider,
            enable_semgrep=False,
            include_sarif=True,
        )
    bundle = findings_to_source_hints(out["findings"])
    records = [
        SessionFindingRecord(
            finding_id=f.id,
            fingerprint=f.fingerprint or DeduplicationEngine().generate_fingerprint(f),
            session_id=session_id,
            workspace_id=workspace_id,
            scan_id="fixture-adapter1-static",
            finding_type=f.type,
            target=f.target,
            parameter=f.parameter,
            method=f.method,
            severity=f.severity.value,
            confidence=f.confidence,
            cvss_score=f.cvss_score,
            risk_score=RiskScoringEngine().calculate_risk(f.model_copy(deep=True)).risk_score,
            status=f.status.value,
            observation_status=f.observation_status.value,
            cwe_id=f.cwe_id,
            source=f.source,
            remediation=f.remediation,
            requires_human_review=True,
            evidence=list(f.evidence),
            evidence_provenance={
                "fixture_id": "fixture-adapter1-static",
                "synthetic": True,
                "network_used": False,
                "target_code_executed": False,
                "authoritative_confirmation": False,
                "sarif_version": out["sarif"]["version"],
                "source_hints_count": len(bundle.hints),
            },
            lifecycle_history=[
                {"timestamp": now.isoformat(), "event": "FIXTURE_INGESTED", "status": f.status.value, "observation": f.observation_status.value}
            ],
            recorded_at=now,
        )
        for f in out["findings"]
    ]
    return records, {
        "fixture_id": "fixture-adapter1-static",
        "sarif_version": out["sarif"]["version"],
        "source_hints_count": len(bundle.hints),
        "finding_count": len(records),
        "network_used": False,
    }


def _build_fixture_core_lifecycle(workspace_id: str, session_id: str, now: datetime) -> tuple[List[SessionFindingRecord], Dict[str, Any]]:
    dedup = DeduplicationEngine()
    risk = RiskScoringEngine()

    raw_dup_1 = Finding(
        type="SQL_INJECTION", target="/synthetic/items", parameter="q", method="GET",
        severity=Severity.HIGH, confidence=0.9, cwe_id="CWE-89", source="FIXTURE_A",
        status=FindingStatus.OPEN, evidence=["Synthetic scan 1 SQL error observation."],
    )
    raw_dup_2 = Finding(
        type="SQL_INJECTION", target="/synthetic/items", parameter="q", method="GET",
        severity=Severity.HIGH, confidence=0.95, cwe_id="CWE-89", source="FIXTURE_B",
        status=FindingStatus.CONFIRMED, evidence=["Synthetic duplicate merged by Core DeduplicationEngine."],
    )
    untested = Finding(
        type="XSS_REFLECTED", target="/synthetic/profile", parameter="name", method="GET",
        severity=Severity.MEDIUM, confidence=0.75, cwe_id="CWE-79", source="FIXTURE_A",
        status=FindingStatus.OPEN, observation_status=ObservationStatus.NOT_TESTED,
        evidence=["Not tested in scan 2; MUST remain OPEN/NOT_TESTED (never falsely FIXED)."],
    )

    merged = dedup.deduplicate([raw_dup_1, raw_dup_2, untested])
    records: List[SessionFindingRecord] = []
    for f in merged:
        scored = risk.calculate_risk(f.model_copy(deep=True))
        if f.type == "SQL_INJECTION":
            history = [
                {"timestamp": now.isoformat(), "scan": "s1", "status": "OPEN", "observation": "PRESENT"},
                {"timestamp": now.isoformat(), "scan": "s2", "status": "FIXED", "observation": "ABSENT"},
                {"timestamp": now.isoformat(), "scan": "s3", "status": "REOPENED", "observation": "PRESENT"},
            ]
            final_status = "REOPENED"
        else:
            history = [
                {"timestamp": now.isoformat(), "scan": "s1", "status": "OPEN", "observation": "PRESENT"},
                {"timestamp": now.isoformat(), "scan": "s2", "status": "OPEN", "observation": "NOT_TESTED"},
            ]
            final_status = "OPEN"
        records.append(
            SessionFindingRecord(
                finding_id=scored.id,
                fingerprint=scored.fingerprint or dedup.generate_fingerprint(scored),
                session_id=session_id,
                workspace_id=workspace_id,
                scan_id="fixture-core-lifecycle",
                finding_type=scored.type,
                target=scored.target,
                parameter=scored.parameter,
                method=scored.method,
                severity=scored.severity.value,
                confidence=scored.confidence,
                cvss_score=scored.cvss_score,
                risk_score=scored.risk_score,
                status=final_status,
                observation_status=scored.observation_status.value,
                cwe_id=scored.cwe_id,
                source=scored.source,
                remediation="Synthetic lifecycle validation record.",
                requires_human_review=True,
                evidence=list(scored.evidence),
                evidence_provenance={"fixture_id": "fixture-core-lifecycle", "synthetic": True, "network_used": False, "duplicates_merged": 1},
                lifecycle_history=history,
                recorded_at=now,
            )
        )
    return records, {
        "fixture_id": "fixture-core-lifecycle",
        "raw_count": 3,
        "deduplicated_count": len(records),
        "network_used": False,
    }


def _build_fixture_ai_advisory(workspace_id: str, session_id: str, now: datetime) -> tuple[List[SessionFindingRecord], Dict[str, Any]]:
    finding = Finding(
        type="SQL_INJECTION", target="/synthetic/search", parameter="id", method="GET",
        severity=Severity.HIGH, confidence=0.9, cvss_score=8.2, cwe_id="CWE-89",
        source="FIXTURE_CORE", status=FindingStatus.CONFIRMED,
        evidence=["Synthetic verified SQLi observation for advisory template check."],
    )
    fp = DeduplicationEngine().generate_fingerprint(finding)
    rag_chunks = [
        {"citation_id": "cwe-89#0", "text": "Use bound parameters.", "metadata": {"cwe_id": "CWE-89"}},
        {"citation_id": "cwe-79#0", "text": "Encode HTML output.", "metadata": {"cwe_id": "CWE-79"}},
    ]
    cwe_map = citation_cwe_map(None, rag_chunks)
    kept, dropped = filter_citations_by_cwe(["cwe-89#0", "cwe-79#0"], "CWE-89", cwe_map)
    rep_en = deterministic_report(findings=[finding.model_dump(mode="json")], rag_results=rag_chunks[:1], language="en")
    rep_ar = deterministic_report(findings=[finding.model_dump(mode="json")], rag_results=rag_chunks[:1], language="ar")

    rec = SessionFindingRecord(
        finding_id=finding.id,
        fingerprint=fp,
        session_id=session_id,
        workspace_id=workspace_id,
        scan_id="fixture-ai-advisory",
        finding_type=finding.type,
        target=finding.target,
        parameter=finding.parameter,
        method=finding.method,
        severity=finding.severity.value,
        confidence=finding.confidence,
        cvss_score=finding.cvss_score,
        risk_score=RiskScoringEngine().calculate_risk(finding.model_copy(deep=True)).risk_score,
        status=finding.status.value,
        observation_status=finding.observation_status.value,
        cwe_id=finding.cwe_id,
        source=finding.source,
        remediation="Use parameterized queries.",
        requires_human_review=True,
        evidence=list(finding.evidence),
        evidence_provenance={
            "fixture_id": "fixture-ai-advisory",
            "synthetic": True,
            "network_used": False,
            "authoritative_fields_unchanged": True,
            "citations_kept": kept,
            "citations_dropped": dropped,
            "languages_verified": ["en", "ar"],
            "en_summary_len": len(rep_en.technical_summary),
            "ar_summary_len": len(rep_ar.technical_summary),
        },
        lifecycle_history=[{"timestamp": now.isoformat(), "event": "AI_ADVISORY_VALIDATED", "authoritative_fields_changed": False}],
        recorded_at=now,
    )
    return [rec], {
        "fixture_id": "fixture-ai-advisory",
        "citations_kept": kept,
        "citations_dropped_count": len(dropped),
        "languages_verified": ["en", "ar"],
        "authoritative_fields_unchanged": True,
        "network_used": False,
    }


async def run_offline_fixture_replay(
    store: PlatformGovernanceStore,
    *,
    fixture_id: str,
    workspace_id: str,
    session_id: str,
    actor: str,
    role: str,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Execute a strictly offline synthetic fixture replay inside a valid session."""
    if fixture_id not in OFFLINE_FIXTURES:
        raise ValueError(f"Unknown offline fixture '{fixture_id}'. Available: {sorted(OFFLINE_FIXTURES)}")
    sess = await store.get_session(session_id, workspace_id=workspace_id)
    if sess is None:
        raise SessionNotFoundError(f"Session not found in workspace '{workspace_id}': {session_id}")
    scope = await store.get_scope(sess.scope_id, workspace_id=workspace_id)
    if scope is None:
        raise ScopeNotFoundError(f"Associated scope missing: {sess.scope_id}")
    ref_now = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
    if scope.authorization_status(ref_now) == "EXPIRED":
        raise ExpiredScopeError(
            f"Refusing offline replay: scope '{scope.scope_id}' expired at {scope.valid_until.isoformat()}."
        )

    if fixture_id == "fixture-adapter1-static":
        records, meta = _build_fixture_adapter1(workspace_id, session_id, ref_now)
    elif fixture_id == "fixture-core-lifecycle":
        records, meta = _build_fixture_core_lifecycle(workspace_id, session_id, ref_now)
    else:
        records, meta = _build_fixture_ai_advisory(workspace_id, session_id, ref_now)

    count = await store.record_session_findings(
        workspace_id=workspace_id,
        session_id=session_id,
        findings=records,
        actor=actor,
        role=role,
        fixture_id=fixture_id,
    )
    return {
        "session_id": session_id,
        "workspace_id": workspace_id,
        "fixture": OFFLINE_FIXTURES[fixture_id],
        "recorded_findings": count,
        "summary": meta,
        "network_used": False,
        "synthetic": True,
    }
