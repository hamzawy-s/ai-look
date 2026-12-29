"""Unified offline administrative CLI for AI Look (``ai-look``).

All operations executed by this CLI are strictly **offline and fixture-based**.
It performs NO network scanning, NO exploitation, NO payload generation, and
NO autonomous attack execution. Existing Adapter 2 CLI subcommands (``assess``,
``retest``, ``mission``) remain routed to ``adapters.adapter2.cli:cli_main`` via
``main.py`` for backward compatibility.
"""
from __future__ import annotations

import argparse
import asyncio
import html as _html
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from adapters.adapter1.bridge import adapter1_status, findings_to_sarif
from ai_intelligence.qlora_pipeline import verify_adapter_artifact
from ai_intelligence.report_engine import deterministic_report
from ai_intelligence.serving import serving_status
from core_engine import Finding, FindingStatus, ObservationStatus, Severity
from platform_governance import (
    ExpiredScopeError,
    Permission,
    PermissionDeniedError,
    PlatformGovernanceStore,
    Role,
    ScopeGovernanceRecord,
    ScopeNotFoundError,
    SessionNotFoundError,
    TargetInventoryItem,
    list_offline_fixtures,
    require_permission,
    run_offline_fixture_replay,
    validate_config_file,
)
from platform_governance.rbac import parse_role
from reporting.reporter import Reporter

ROOT = Path(__file__).resolve().parent.parent

CLI_VERSION = "1.0.0"

EXIT_CODES: Dict[int, str] = {
    0: "Success",
    1: "Unexpected runtime error",
    2: "Validation or usage error (invalid config, missing flag, invalid input)",
    3: "RBAC permission denied for the selected --role",
    4: "Scope authorization is expired",
    5: "Requested scope, session, or finding not found",
}

_KNOWN_ADAPTERS = [
    ("v1_bilingual_explainer", "run-20261229-qwen25-1.5b-r16-s42", "a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218", "bilingual_report_explainer_baseline"),
    ("v2_mixed_pilot", "run-offseccyber-qwen25-1.5b-qlora-v2", "3e7281d2d189a242fe997e5971ecc621dc5236f1d0a21248130eef7c208bd395", "experimental_mixed_pilot"),
    ("classifier_arm_a_verified", "run-offseccyber-full-classifier-qwen25-stage1-verified", "9c833b14c1a39a688b46bb0f9696bb6685df01b9996a6ec38965760ea5acdb3f", "experimental_classification_pilot_verified"),
    ("classifier_arm_b_verified_weak", "run-offseccyber-full-classifier-qwen25-stage1-verified-weak", "c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995", "experimental_classification_pilot_verified_weak"),
]


def _emit(payload: Any, *, as_json: bool, title: str = "") -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
        return
    if title:
        print(f"=== {title} ===")
    if isinstance(payload, dict):
        for k, v in payload.items():
            if isinstance(v, (dict, list)):
                print(f"{k}: {json.dumps(v, ensure_ascii=False, default=str)}")
            else:
                print(f"{k}: {v}")
    elif isinstance(payload, list):
        for item in payload:
            print(f"- {json.dumps(item, ensure_ascii=False, default=str) if isinstance(item, dict) else item}")
    else:
        print(payload)


def _parse_iso(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _adapter_inventory() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for label, run_id, expected_sha, role in _KNOWN_ADAPTERS:
        adir = ROOT / "artifacts" / "qlora" / run_id / "qlora_adapter"
        if adir.is_dir():
            chk = verify_adapter_artifact(adir, expected_sha256=expected_sha)
            out.append({
                "label": label,
                "run_id": run_id,
                "role": role,
                "present": True,
                "valid": chk["valid"],
                "matches_expected_sha256": chk.get("sha256") == expected_sha,
                "sha256": chk.get("sha256"),
                "bytes": chk.get("weights_bytes"),
            })
        else:
            out.append({
                "label": label,
                "run_id": run_id,
                "role": role,
                "present": False,
                "valid": False,
                "matches_expected_sha256": False,
            })
    return out


def build_platform_status() -> Dict[str, Any]:
    """Secret-free, offline-safe platform component status snapshot."""
    a1 = adapter1_status()
    srv = serving_status(os.environ, probe=False)
    return {
        "platform": "AI Look",
        "cli_mode": "offline_administrative_only",
        "network_operations_enabled": False,
        "components": {
            "core_engine": {"state": "implemented_verified", "authority": "sole_authoritative"},
            "adapter1": {
                "state": "implemented_verified",
                "sast": a1["sast"]["builtin_engine"],
                "sca": "PyPI, npm, Packagist",
                "sandbox": a1["sandbox"]["state"],
            },
            "adapter2": {
                "state": "implemented_verified",
                "note": "Authorized DAST engine (Phases 0-25); NOT invoked by offline CLI commands.",
            },
            "adapter3": {
                "state": "frozen_out_of_scope",
                "note": "M1 foundation exists; frozen and untouched during this mission.",
            },
            "ai_intelligence": {
                "state": "optional_advisory_only",
                "deterministic_fallback": True,
                "qlora_endpoint_configured": bool(srv["qlora"]["endpoint_configured"]),
                "groq_key_present": bool(srv["groq"]["api_key_present"]),
                "openrouter_ready": bool(srv["openrouter"].get("ready")),
            },
            "scope_governance": {"state": "implemented_verified", "activates_network_operations": False},
            "offline_cli": {"state": "implemented_verified", "commands": [
                "status", "session", "scope", "validate-config", "replay", "findings", "report", "audit", "ai"
            ]},
        },
        "qlora_adapters": _adapter_inventory(),
    }


def _records_to_core_findings(records) -> List[Finding]:
    out: List[Finding] = []
    for r in records:
        try:
            sev = Severity(r.severity)
        except ValueError:
            sev = Severity.INFO
        try:
            st = FindingStatus(r.status)
        except ValueError:
            st = FindingStatus.OPEN
        try:
            obs = ObservationStatus(r.observation_status)
        except ValueError:
            obs = ObservationStatus.PRESENT
        out.append(
            Finding(
                id=r.finding_id,
                fingerprint=r.fingerprint,
                type=r.finding_type,
                target=r.target,
                parameter=r.parameter,
                method=r.method,
                severity=sev,
                confidence=r.confidence,
                cvss_score=r.cvss_score,
                risk_score=r.risk_score,
                status=st,
                observation_status=obs,
                cwe_id=r.cwe_id,
                source=r.source,
                remediation=r.remediation,
                requires_human_review=r.requires_human_review,
                evidence=list(r.evidence),
            )
        )
    return out


def _render_report(
    *,
    session,
    findings,
    fmt: str,
    language: str,
) -> tuple[str, str]:
    core_findings = _records_to_core_findings(findings)
    rep_det = deterministic_report(
        findings=[f.model_dump(mode="json") for f in core_findings],
        rag_results=[],
        language=language,
    )
    if fmt == "json":
        payload = {
            "session": session.model_dump(mode="json"),
            "language": language,
            "authoritative_decision_notice": "Core Engine findings are authoritative; AI/template explanations are advisory only.",
            "network_used": False,
            "advisory_summary": rep_det.model_dump(mode="json"),
            "findings": [f.model_dump(mode="json") for f in findings],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False, default=str), "json"
    if fmt == "sarif":
        sarif = findings_to_sarif(core_findings, tool_name="AI Look Offline CLI")
        return json.dumps(sarif, indent=2, ensure_ascii=False), "sarif.json"
    if fmt == "html":
        title = f"AI Look Offline Report ({language.upper()}) — {session.session_id}"
        esc = lambda v: _html.escape(str(v if v is not None else ""), quote=True)
        direction = "rtl" if language == "ar" else "ltr"
        rows = "".join(
            f"<tr><td>{esc(f.finding_type)}</td><td>{esc(f.status)}</td><td>{esc(f.severity)}</td>"
            f"<td>{esc(f.cwe_id or '')}</td><td>{esc(f.target)}</td><td>{esc(f.observation_status)}</td></tr>"
            for f in findings
        )
        doc = (
            f"<!DOCTYPE html><html lang='{esc(language)}' dir='{direction}'><head><meta charset='utf-8'>"
            f"<title>{esc(title)}</title></head><body>"
            f"<h1>{esc(title)}</h1>"
            f"<p>{esc(rep_det.technical_summary)}</p>"
            f"<table><thead><tr><th>Type</th><th>Status</th><th>Severity</th><th>CWE</th><th>Target</th><th>Observation</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></body></html>"
        )
        return doc, "html"
    # text / markdown
    lines = [
        f"# AI Look Offline Report — {session.session_id} ({language.upper()})",
        "",
        f"- **Workspace:** `{session.workspace_id}` | **Project:** `{session.project_id}`",
        f"- **Scope:** `{session.scope_id}` (v{session.scope_version}, status=`{session.scope_authorization_status}`)",
        "- **Mode:** Offline synthetic/recorded inspection (zero network operations)",
        "- **Authority Notice:** Deterministic Core Engine governs status/severity/CWE/CVSS. AI text is advisory only.",
        "",
        "## Advisory Summary",
        "",
        rep_det.technical_summary,
        "",
        f"## Findings ({len(findings)})",
        "",
    ]
    for f in findings:
        lines.append(
            f"- **[{f.severity}] {f.finding_type}** (`{f.status}` / `{f.observation_status}`) — "
            f"`{f.target}` ({f.parameter}) `{f.cwe_id or 'N/A'}`"
        )
    ext = "md" if fmt == "markdown" else "txt"
    return "\n".join(lines) + "\n", ext


def _build_parser() -> argparse.ArgumentParser:
    epilog = (
        "Command groups:\n"
        "  Administrative (read/manage local metadata, zero scanning):\n"
        "    status, validate-config, scope, session, findings, report, audit, ai\n"
        "  Offline synthetic fixture replay (NOT live security assessment):\n"
        "    replay list, replay <fixture-id> --session-id <id>\n"
        "  Legacy Adapter 2 authorized commands (via 'python main.py' only):\n"
        "    assess, retest, mission\n\n"
        "Exit codes:\n"
        + "\n".join(f"  {code}  {desc}" for code, desc in EXIT_CODES.items())
    )
    p = argparse.ArgumentParser(
        prog="ai-look",
        description="AI Look offline administrative CLI (zero network scanning, exploitation, or payload generation).",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"ai-look {CLI_VERSION} (offline administrative CLI)")
    p.add_argument("--db-path", default="data/lifecycle.db", help="Shared SQLite DB path (default: data/lifecycle.db)")
    p.add_argument("--workspace", default="default", help="Workspace isolation identifier (default: default)")
    p.add_argument("--role", default="admin", choices=["viewer", "analyst", "admin"], help="Administrative RBAC role")
    p.add_argument("--actor", default="cli-operator", help="Audit actor identifier")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output")

    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="[Admin] Show platform health, component readiness, and adapter checksums")

    # session
    sp_sess = sub.add_parser("session", help="[Admin] Manage offline assessment sessions")
    s_sub = sp_sess.add_subparsers(dest="session_cmd", required=True)
    sc = s_sub.add_parser("create", help="Create an offline session linked to a scope")
    sc.add_argument("--project-id", required=True)
    sc.add_argument("--name", required=True)
    sc.add_argument("--scope-id", required=True)
    sc.add_argument("--session-id", default=None)
    sc.add_argument("--allow-expired-inspection", action="store_true")
    s_sub.add_parser("list", help="List sessions in workspace")
    ss = s_sub.add_parser("show", help="Show session details")
    ss.add_argument("session_id")

    # scope
    sp_scope = sub.add_parser("scope", help="[Admin] Manage administrative scope documentation")
    sc_sub = sp_scope.add_subparsers(dest="scope_cmd", required=True)
    scc = sc_sub.add_parser("create", help="Create administrative scope record (never enables network access)")
    scc.add_argument("--scope-id", required=True)
    scc.add_argument("--name", required=True)
    scc.add_argument("--owner", required=True)
    scc.add_argument("--auth-ref", required=True)
    scc.add_argument("--valid-from", default=None)
    scc.add_argument("--valid-until", default=None)
    scc.add_argument("--target", action="append", default=[], help="Target hostname/identifier (metadata only)")
    scc.add_argument("--exclude", action="append", default=[], help="Explicit exclusion prefix")
    sc_sub.add_parser("list", help="List scope records in workspace")
    scs = sc_sub.add_parser("show", help="Show scope by scope-id or session-id")
    scs.add_argument("identifier")
    sch = sc_sub.add_parser("history", help="Show immutable scope change history")
    sch.add_argument("scope_id")

    # validate-config
    sp_val = sub.add_parser("validate-config", help="[Admin] Validate config.yaml or JSON scope/session file offline")
    sp_val.add_argument("file")

    # replay
    sp_rep = sub.add_parser("replay", help="[Offline Replay] Replay built-in synthetic fixtures offline (NOT live scanning)")
    sp_rep.add_argument("target", help="'list' or a fixture-id")
    sp_rep.add_argument("--session-id", default=None)

    # findings
    sp_find = sub.add_parser("findings", help="[Admin] Inspect recorded findings, provenance, and lifecycle history")
    f_sub = sp_find.add_subparsers(dest="findings_cmd", required=True)
    fl = f_sub.add_parser("list", help="List findings for a session")
    fl.add_argument("session_id")
    fl.add_argument("--severity", default=None)
    fl.add_argument("--status", default=None)
    fl.add_argument("--source", default=None)
    fl.add_argument("--cwe", default=None)
    fs = f_sub.add_parser("show", help="Show finding provenance and lifecycle history")
    fs.add_argument("session_id")
    fs.add_argument("finding_id")

    # report
    sp_rpt = sub.add_parser("report", help="[Admin] Export offline session reports")
    r_sub = sp_rpt.add_subparsers(dest="report_cmd", required=True)
    rexp = r_sub.add_parser("export", help="Export session report")
    rexp.add_argument("session_id")
    rexp.add_argument("--format", default="markdown", choices=["json", "text", "markdown", "html", "sarif"])
    rexp.add_argument("--language", default="en", choices=["en", "ar"])
    rexp.add_argument("--output", default=None)

    # audit
    sp_aud = sub.add_parser("audit", help="[Admin] Show session/workspace audit trail")
    sp_aud.add_argument("session_id")
    sp_aud.add_argument("--limit", type=int, default=100)

    # ai
    sp_ai = sub.add_parser("ai", help="[Admin] Inspect AI provider configuration and local evaluation records")
    a_sub = sp_ai.add_subparsers(dest="ai_cmd", required=True)
    a_sub.add_parser("status", help="Show AI Intelligence & serving status (no secrets)")
    a_sub.add_parser("providers", help="Show provider metadata and credential presence booleans only")
    a_sub.add_parser("evaluations", help="Show local model evaluation & readiness artifacts")

    return p


async def _dispatch(args: argparse.Namespace) -> int:
    role = parse_role(args.role, default=Role.VIEWER)
    as_json = bool(args.as_json)

    if args.command == "status":
        require_permission(role, Permission.READ_STATUS)
        _emit(build_platform_status(), as_json=as_json, title="AI Look Platform Status")
        return 0

    if args.command == "validate-config":
        require_permission(role, Permission.READ_STATUS)
        res = validate_config_file(args.file)
        _emit(res, as_json=as_json, title="Offline Config Validation")
        return 0 if res["valid"] else 2

    if args.command == "ai":
        require_permission(role, Permission.READ_STATUS)
        srv = serving_status(os.environ, probe=False)
        if args.ai_cmd == "status":
            _emit({"serving": srv, "adapters": _adapter_inventory()}, as_json=as_json, title="AI Intelligence Status")
        elif args.ai_cmd == "providers":
            _emit(
                {
                    "chain": srv["chain"],
                    "qlora": {"endpoint_configured": srv["qlora"]["endpoint_configured"], "model": srv["qlora"]["config"]["model"], "ready": srv["qlora"]["ready"], "reason": srv["qlora"]["reason"]},
                    "groq": {"model": srv["groq"]["model"], "api_key_present": srv["groq"]["api_key_present"], "reason": srv["groq"]["reason"]},
                    "openrouter": {"model": srv["openrouter"].get("model"), "ready": srv["openrouter"].get("ready"), "credential_source": srv["openrouter"].get("credential_source")},
                    "deterministic_fallback": True,
                    "secrets_exposed": False,
                },
                as_json=as_json,
                title="AI Providers (Secret-Free)",
            )
        else:
            evals: Dict[str, Any] = {}
            for label, rel in (
                ("ai_explainer_benchmark_md", "docs/ai-explainer-benchmark.md"),
                ("qlora_classifier_benchmark_json", "docs/qlora-classifier-benchmark.json"),
                ("qlora_full_dataset_readiness_json", "docs/qlora-full-dataset-readiness.json"),
            ):
                p = ROOT / rel
                evals[label] = {"path": rel, "present": p.is_file(), "size_bytes": p.stat().st_size if p.is_file() else 0}
            _emit({"evaluation_artifacts": evals, "adapters": _adapter_inventory()}, as_json=as_json, title="AI Evaluation Records")
        return 0

    if args.command == "replay" and args.target == "list":
        require_permission(role, Permission.READ_SESSIONS)
        _emit(list_offline_fixtures(), as_json=as_json, title="Available Offline Fixtures")
        return 0

    store = PlatformGovernanceStore(args.db_path)
    await store.connect()
    try:
        if args.command == "scope":
            if args.scope_cmd == "create":
                require_permission(role, Permission.MANAGE_SCOPES)
                now = datetime.now(timezone.utc)
                vf = _parse_iso(args.valid_from) if args.valid_from else now - timedelta(hours=1)
                vu = _parse_iso(args.valid_until) if args.valid_until else now + timedelta(days=30)
                targets = [
                    TargetInventoryItem(asset_id=f"tgt-{i+1}", hostname_or_identifier=h, environment="lab")
                    for i, h in enumerate(args.target)
                ]
                rec = ScopeGovernanceRecord(
                    scope_id=args.scope_id,
                    workspace_id=args.workspace,
                    name=args.name,
                    authorized_owner=args.owner,
                    authorization_reference=args.auth_ref,
                    valid_from=vf,
                    valid_until=vu,
                    targets=targets,
                    exclusions=list(args.exclude),
                    created_by=args.actor,
                    created_at=now,
                    updated_at=now,
                )
                saved = await store.create_scope(rec, actor=args.actor, role=role.value)
                _emit({**saved.model_dump(mode="json"), "authorization_status": saved.authorization_status()}, as_json=as_json, title="Scope Created")
                return 0
            if args.scope_cmd == "list":
                require_permission(role, Permission.READ_SESSIONS)
                rows = await store.list_scopes(workspace_id=args.workspace)
                _emit(
                    [{**r.model_dump(mode="json"), "authorization_status": r.authorization_status()} for r in rows],
                    as_json=as_json,
                    title=f"Scopes (workspace={args.workspace})",
                )
                return 0
            if args.scope_cmd == "show":
                require_permission(role, Permission.READ_SESSIONS)
                sc = await store.get_scope(args.identifier, workspace_id=args.workspace)
                if sc is None:
                    sess = await store.get_session(args.identifier, workspace_id=args.workspace)
                    if sess is not None:
                        sc = await store.get_scope(sess.scope_id, workspace_id=args.workspace)
                if sc is None:
                    raise ScopeNotFoundError(f"Scope or session not found: {args.identifier}")
                _emit({**sc.model_dump(mode="json"), "authorization_status": sc.authorization_status()}, as_json=as_json, title="Scope Details")
                return 0
            if args.scope_cmd == "history":
                require_permission(role, Permission.READ_AUDIT)
                revs = await store.list_scope_revisions(args.scope_id, workspace_id=args.workspace)
                _emit([r.model_dump(mode="json") for r in revs], as_json=as_json, title="Scope History")
                return 0

        if args.command == "session":
            if args.session_cmd == "create":
                require_permission(role, Permission.WRITE_SESSIONS)
                sess = await store.create_session(
                    workspace_id=args.workspace,
                    project_id=args.project_id,
                    name=args.name,
                    scope_id=args.scope_id,
                    actor=args.actor,
                    role=role.value,
                    session_id=args.session_id,
                    allow_expired_inspection=args.allow_expired_inspection,
                )
                _emit(sess.model_dump(mode="json"), as_json=as_json, title="Session Created")
                return 0
            if args.session_cmd == "list":
                require_permission(role, Permission.READ_SESSIONS)
                rows = await store.list_sessions(workspace_id=args.workspace)
                _emit([r.model_dump(mode="json") for r in rows], as_json=as_json, title=f"Sessions (workspace={args.workspace})")
                return 0
            if args.session_cmd == "show":
                require_permission(role, Permission.READ_SESSIONS)
                sess = await store.get_session(args.session_id, workspace_id=args.workspace)
                if sess is None:
                    raise SessionNotFoundError(f"Session not found: {args.session_id}")
                _emit(sess.model_dump(mode="json"), as_json=as_json, title="Session Details")
                return 0

        if args.command == "replay":
            require_permission(role, Permission.RUN_OFFLINE_REPLAY)
            if not args.session_id:
                raise ValueError("--session-id is required to replay a fixture.")
            res = await run_offline_fixture_replay(
                store,
                fixture_id=args.target,
                workspace_id=args.workspace,
                session_id=args.session_id,
                actor=args.actor,
                role=role.value,
            )
            _emit(res, as_json=as_json, title="Offline Fixture Replay")
            return 0

        if args.command == "findings":
            require_permission(role, Permission.READ_SESSIONS)
            if args.findings_cmd == "list":
                rows = await store.list_session_findings(
                    workspace_id=args.workspace,
                    session_id=args.session_id,
                    severity=args.severity,
                    status=args.status,
                    source=args.source,
                    cwe_id=args.cwe,
                )
                _emit([r.model_dump(mode="json") for r in rows], as_json=as_json, title=f"Findings ({len(rows)}, workspace={args.workspace})")
                return 0
            rec = await store.get_session_finding(
                workspace_id=args.workspace,
                session_id=args.session_id,
                finding_id_or_fp=args.finding_id,
            )
            if rec is None:
                raise SessionNotFoundError(f"Finding not found: {args.finding_id}")
            _emit(rec.model_dump(mode="json"), as_json=as_json, title="Finding Detail & Lifecycle")
            return 0

        if args.command == "report":
            require_permission(role, Permission.EXPORT_REPORTS)
            sess = await store.get_session(args.session_id, workspace_id=args.workspace)
            if sess is None:
                raise SessionNotFoundError(f"Session not found: {args.session_id}")
            rows = await store.list_session_findings(workspace_id=args.workspace, session_id=args.session_id)
            rendered, _ext = _render_report(
                session=sess, findings=rows, fmt=args.format, language=args.language
            )
            if args.output:
                out_p = Path(args.output)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(rendered, encoding="utf-8")
                _emit({"written": str(out_p), "format": args.format, "language": args.language, "findings": len(rows)}, as_json=as_json, title="Report Exported")
            else:
                print(rendered)
            return 0

        if args.command == "audit":
            require_permission(role, Permission.READ_AUDIT)
            rows = await store.list_audit_events(
                workspace_id=args.workspace, session_id=args.session_id, limit=args.limit
            )
            _emit([r.model_dump(mode="json") for r in rows], as_json=as_json, title=f"Audit History (workspace={args.workspace})")
            return 0
    finally:
        await store.close()
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_dispatch(args))
    except ValueError as exc:
        print(f"ERROR [VALIDATION_ERROR]: {exc}", file=sys.stderr)
        return 2
    except PermissionDeniedError as exc:
        print(f"ERROR [PERMISSION_DENIED]: {exc}", file=sys.stderr)
        return 3
    except ExpiredScopeError as exc:
        print(f"ERROR [SCOPE_EXPIRED]: {exc}", file=sys.stderr)
        return 4
    except (ScopeNotFoundError, SessionNotFoundError) as exc:
        print(f"ERROR [NOT_FOUND]: {exc}", file=sys.stderr)
        return 5
    except Exception as exc:
        print(f"ERROR [{type(exc).__name__}]: {exc}", file=sys.stderr)
        return 1
