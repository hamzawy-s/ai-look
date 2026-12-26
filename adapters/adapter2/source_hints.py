"""Optional read-only Adapter 1 -> Adapter 2 Source-Hint Bridge (Phase 12).

Ingests Adapter 1 static findings (native JSON ``SourceHintBundle`` or SARIF 2.1.0)
strictly as untrusted ``OPEN`` hypotheses inside ``ExplorationLedger``.

Guarantees:
* Adapter 2 stays completely independent when no source hints are supplied.
* All source strings are sanitized against prompt injection / control chars.
* Every target URL is verified against ``ScopeEngine`` before asset/hypothesis seeding.
* Source hints NEVER create confirmed Findings or bypass dynamic verification.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin

from .assets import AssetInventory, AssetScopeStatus, DiscoverySource
from .data_envelope import sanitize_utf8_text
from .ledger import ExplorationLedger, LedgerNode


@dataclass(frozen=True)
class SourceHint:
    rule_id: str
    vuln_class: str
    route_path: str
    parameter: str = ""
    method: str = "GET"
    source_file: str = ""
    source_line: Optional[int] = None
    message: str = ""
    confidence: float = 0.5


@dataclass(frozen=True)
class SourceHintBundle:
    bundle_id: str
    source_tool: str
    hints: Tuple[SourceHint, ...] = ()

    @classmethod
    def from_sarif(cls, sarif_data: Dict[str, Any], *, bundle_id: str = "adapter1-sarif") -> "SourceHintBundle":
        hints: List[SourceHint] = []
        source_tool = "Adapter1"
        for run in sarif_data.get("runs") or []:
            driver = (run.get("tool") or {}).get("driver") or {}
            source_tool = sanitize_utf8_text(driver.get("name", "Adapter1"), max_length=64)
            for res in run.get("results") or []:
                rule_id = sanitize_utf8_text(res.get("ruleId", "SAST_RULE"), max_length=64)
                msg = sanitize_utf8_text(((res.get("message") or {}).get("text", "")), max_length=512)
                props = res.get("properties") or {}
                route_path = str(props.get("route") or props.get("endpoint") or "/")
                parameter = str(props.get("parameter") or "")
                method = str(props.get("method") or "GET").upper()
                vuln_class = str(props.get("vuln_class") or rule_id).upper()
                src_file = ""
                src_line: Optional[int] = None
                locs = res.get("locations") or []
                if locs:
                    phys = (locs[0].get("physicalLocation") or {})
                    src_file = sanitize_utf8_text(((phys.get("artifactLocation") or {}).get("uri", "")), max_length=256)
                    region = phys.get("region") or {}
                    if isinstance(region.get("startLine"), int):
                        src_line = region["startLine"]
                hints.append(
                    SourceHint(
                        rule_id=rule_id,
                        vuln_class=vuln_class,
                        route_path=route_path,
                        parameter=parameter,
                        method=method,
                        source_file=src_file,
                        source_line=src_line,
                        message=msg,
                    )
                )
        return cls(bundle_id=bundle_id, source_tool=source_tool, hints=tuple(hints))

    @classmethod
    def from_sarif_file(cls, path: str | Path) -> "SourceHintBundle":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_sarif(data, bundle_id=Path(path).stem)


@dataclass(frozen=True)
class HintIngestionResult:
    seeded_hypotheses: Tuple[LedgerNode, ...]
    skipped_out_of_scope: Tuple[str, ...]


def ingest_source_hints(
    bundle: SourceHintBundle,
    *,
    base_url: str,
    inventory: AssetInventory,
    ledger: ExplorationLedger,
    parent_goal_id: Optional[str] = None,
) -> HintIngestionResult:
    """Seed untrusted OPEN hypotheses from Adapter 1 hints with zero network access."""
    seeded: List[LedgerNode] = []
    skipped_oos: List[str] = []
    clean_base = base_url.rstrip("/") + "/"

    for hint in bundle.hints:
        full_url = hint.route_path if hint.route_path.startswith(("http://", "https://")) else urljoin(clean_base, hint.route_path.lstrip("/"))
        if inventory.classify_url_scope(full_url, hint.method) != AssetScopeStatus.AUTHORIZED:
            skipped_oos.append(full_url)
            continue
        if hint.parameter:
            asset = inventory.register_parameter(
                full_url,
                hint.parameter,
                method=hint.method,
                discovery_source=DiscoverySource.OPERATOR_DECLARED,
                provenance=f"{bundle.source_tool}:{hint.rule_id} {hint.source_file}:{hint.source_line or ''}",
            )
        else:
            asset = inventory.register_url_hierarchy(
                full_url,
                method=hint.method,
                discovery_source=DiscoverySource.OPERATOR_DECLARED,
                provenance=f"{bundle.source_tool}:{hint.rule_id} {hint.source_file}:{hint.source_line or ''}",
            )
        safe_msg = sanitize_utf8_text(hint.message, max_length=512)
        safe_file = sanitize_utf8_text(hint.source_file, max_length=128)
        rationale = (
            f"Untrusted SAST hint from {bundle.source_tool} ({hint.rule_id} at "
            f"{safe_file}:{hint.source_line}): {safe_msg}. Requires live dynamic verification."
        )
        hyp = ledger.create_hypothesis(
            title=sanitize_utf8_text(f"[{hint.rule_id}] {hint.vuln_class} on {hint.parameter or hint.route_path}", max_length=256),
            rationale=rationale,
            vuln_class=hint.vuln_class,
            asset_ids=[asset.asset_id],
            parameter=hint.parameter,
            method=hint.method,
            parent_node_id=parent_goal_id,
            confidence=min(0.7, max(0.1, float(hint.confidence))),
        )
        seeded.append(hyp)

    return HintIngestionResult(
        seeded_hypotheses=tuple(seeded),
        skipped_out_of_scope=tuple(skipped_oos),
    )
