"""Bounded Autonomous Planner with Deterministic Offline & Framed LLM modes (Phase 9).

Planner outputs are untrusted structured drafts. Every proposed intent MUST
anchor to existing AUTHORIZED assets in AssetInventory, reference a registered
non-FORBIDDEN tool in ToolRegistry, pass frontier deduplication, and fit inside
the remaining BudgetManager allowance.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Sequence, Set, Tuple

from adapters.shared.ai.models import AIRole, AIRequest
from adapters.shared.ai.router import ModelRouter

from .assets import AssetInventory, AssetScopeStatus, AssetType
from .budget import BudgetManager, InvalidBudgetOriginError
from .data_envelope import UntrustedDataEnvelope, sanitize_utf8_text
from .ledger import (
    ExplorationLedger,
    HypothesisStatus,
    IntentStatus,
    LedgerNode,
    LedgerNodeKind,
    LedgerScopeError,
)
from .tool_registry import ToolRegistry
from .approvals import ApprovalLevel


class PlannerStopReason(str, Enum):
    FRONTIER_EXHAUSTED = "FRONTIER_EXHAUSTED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    MAX_TURNS_REACHED = "MAX_TURNS_REACHED"
    CANCELLED = "CANCELLED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    NO_AUTHORIZED_ASSETS = "NO_AUTHORIZED_ASSETS"


@dataclass(frozen=True)
class PlannedIntentDraft:
    title: str
    rationale: str
    capability: str
    asset_ids: Tuple[str, ...]
    parameter: str = ""
    auth_role: str = "anonymous"
    budget_cost_estimate: int = 1
    tool_input: Dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class PlannerCycleResult:
    created_intents: Tuple[LedgerNode, ...]
    rejected_drafts: Tuple[str, ...]
    stop_reason: Optional[PlannerStopReason] = None


class AutonomousPlanner:
    """Generates bounded, validated TestIntents for ExplorationLedger."""

    def __init__(
        self,
        *,
        inventory: AssetInventory,
        ledger: ExplorationLedger,
        tool_registry: ToolRegistry,
        budget_manager: BudgetManager,
        scan_id: str,
        target_url: str,
        root_goal_id: str,
        model_router: Optional[ModelRouter] = None,
        max_intents_per_cycle: int = 12,
        seed_parameter_values: Optional[Dict[str, str]] = None,
        enable_lab_fixtures: bool = False,
        check_exposures: bool = False,
    ) -> None:
        self.inventory = inventory
        self.ledger = ledger
        self.tool_registry = tool_registry
        self.budget_manager = budget_manager
        self.scan_id = scan_id
        self.target_url = target_url
        self.root_goal_id = root_goal_id
        self.model_router = model_router
        self.max_intents_per_cycle = max(1, int(max_intents_per_cycle))
        self.seed_parameter_values = dict(seed_parameter_values or {})
        self.enable_lab_fixtures = bool(enable_lab_fixtures)
        self.check_exposures = bool(check_exposures)
        self._queued_frontier: Set[Tuple[str, Tuple[str, ...], str, str]] = set()
        # Hydrate existing frontier from ledger to survive restarts cleanly.
        for node in self.ledger.nodes(LedgerNodeKind.INTENT):
            p = node.payload_dict()
            key = (
                str(p.get("capability", "")),
                tuple(sorted(node.asset_ids)),
                str(p.get("parameter", "")),
                str(p.get("auth_role", "anonymous")),
            )
            self._queued_frontier.add(key)

    def _remaining_budget(self, url: str) -> int:
        try:
            return self.budget_manager.limit(self.scan_id, url) - self.budget_manager.used(self.scan_id, url)
        except InvalidBudgetOriginError:
            return 0

    def _asset_url(self, asset_id: str) -> Optional[str]:
        asset = self.inventory.get(asset_id)
        if asset is None or not asset.scheme or not asset.host or not asset.port:
            return None
        default_port = 443 if asset.scheme == "https" else 80
        netloc = asset.host if asset.port == default_port else f"{asset.host}:{asset.port}"
        return f"{asset.scheme}://{netloc}{asset.path or '/'}"

    def _terminal_hypothesis(self, asset_ids: Sequence[str], parameter: str, vuln_class: str) -> bool:
        sorted_ids = tuple(sorted(asset_ids))
        for node in self.ledger.nodes(LedgerNodeKind.HYPOTHESIS):
            if tuple(sorted(node.asset_ids)) != sorted_ids:
                continue
            p = node.payload_dict()
            if str(p.get("parameter", "")) == parameter and str(p.get("vuln_class", "")).upper() == vuln_class.upper():
                if node.status in (
                    HypothesisStatus.PROVEN.value,
                    HypothesisStatus.REJECTED.value,
                    HypothesisStatus.EXHAUSTED.value,
                ):
                    return True
        return False

    def _propose_offline(self) -> List[PlannedIntentDraft]:
        drafts: List[PlannedIntentDraft] = []
        auth_endpoints = self.inventory.authorized_assets(AssetType.ENDPOINT)
        auth_params = self.inventory.authorized_assets(AssetType.PARAMETER)

        # 1. Surface discovery for authorized GET endpoints not yet discovered.
        if self.tool_registry.get("surface.discover") is not None:
            for ep in auth_endpoints:
                if (ep.method or "GET").upper() != "GET":
                    continue
                url = self._asset_url(ep.asset_id)
                if not url:
                    continue
                key = ("surface.discover", (ep.asset_id,), "", "anonymous")
                if key not in self._queued_frontier:
                    drafts.append(
                        PlannedIntentDraft(
                            title=f"Discover surface at {ep.path or '/'}",
                            rationale="Enumerate links, forms, headers, and auth surfaces",
                            capability="surface.discover",
                            asset_ids=(ep.asset_id,),
                            budget_cost_estimate=1,
                            tool_input={"url": url},
                        )
                    )

        # 1b. Exposure, headers, CORS, and GraphQL checks on authorized endpoints.
        if self.check_exposures and self.tool_registry.get("exposure.assess") is not None:
            origin_ep = self.inventory.authorized_assets(AssetType.ENDPOINT)
            if origin_ep:
                first_ep = origin_ep[0]
                origin_url = f"{first_ep.scheme}://{first_ep.host}" + (f":{first_ep.port}" if first_ep.port not in (80, 443) else "")
                key = ("exposure.assess", (first_ep.asset_id,), "", "anonymous")
                if key not in self._queued_frontier:
                    drafts.append(
                        PlannedIntentDraft(
                            title="Check exposed artifacts & synthetic canaries",
                            rationale="Inspect authorized origin for exposed docs/debug/backup/canary files",
                            capability="exposure.assess",
                            asset_ids=(first_ep.asset_id,),
                            budget_cost_estimate=2,
                            tool_input={"url": origin_url},
                        )
                    )

        for ep in auth_endpoints:
            url = self._asset_url(ep.asset_id)
            if not url:
                continue
            path_l = (ep.path or "").lower()
            if self.tool_registry.get("headers.assess") is not None and (ep.method or "GET").upper() == "GET":
                if ("headers.assess", (ep.asset_id,), "", "anonymous") not in self._queued_frontier:
                    drafts.append(PlannedIntentDraft(
                        title=f"Check defensive headers at {ep.path or '/'}",
                        rationale="Verify CSP and X-Content-Type-Options headers",
                        capability="headers.assess",
                        asset_ids=(ep.asset_id,),
                        budget_cost_estimate=1,
                        tool_input={"url": url},
                    ))
            if self.tool_registry.get("graphql.introspection") is not None and "graphql" in path_l:
                if ("graphql.introspection", (ep.asset_id,), "", "anonymous") not in self._queued_frontier:
                    drafts.append(PlannedIntentDraft(
                        title=f"Check GraphQL introspection at {ep.path}",
                        rationale="Discovered GraphQL endpoint",
                        capability="graphql.introspection",
                        asset_ids=(ep.asset_id,),
                        budget_cost_estimate=2,
                        tool_input={"url": url},
                    ))
            if self.tool_registry.get("cors.assess") is not None and ("/cors" in path_l or path_l.startswith("/api/")):
                if ("cors.assess", (ep.asset_id,), "", "anonymous") not in self._queued_frontier:
                    drafts.append(PlannedIntentDraft(
                        title=f"Check CORS policy at {ep.path}",
                        rationale="Check credentialed origin reflection",
                        capability="cors.assess",
                        asset_ids=(ep.asset_id,),
                        budget_cost_estimate=2,
                        tool_input={"url": url},
                    ))

        # 2. Safe SQLi, XSS, Open Redirect & lab CMDi screening for authorized GET query parameters.
        for param in auth_params:
            if (param.method or "GET").upper() != "GET":
                continue
            if (param.parameter_location or "").upper() != "QUERY":
                continue
            url = self._asset_url(param.asset_id)
            if not url or not param.parameter_name:
                continue
            pname_l = param.parameter_name.lower()
            if self.tool_registry.get("sqli.assess") is not None and not self._terminal_hypothesis(
                (param.asset_id,), param.parameter_name, "SQL_INJECTION"
            ):
                orig_val = self.seed_parameter_values.get(param.parameter_name, "1")
                drafts.append(
                    PlannedIntentDraft(
                        title=f"Safe SQLi screen/verify on {param.path}?{param.parameter_name}",
                        rationale="Evaluate authorized GET query parameter via safe Boolean SQLi workflow",
                        capability="sqli.assess",
                        asset_ids=(param.asset_id,),
                        parameter=param.parameter_name,
                        budget_cost_estimate=3,
                        tool_input={"url": url, "parameter": param.parameter_name, "original_value": orig_val},
                    )
                )
            if self.tool_registry.get("xss.assess") is not None and not self._terminal_hypothesis(
                (param.asset_id,), param.parameter_name, "XSS"
            ):
                drafts.append(
                    PlannedIntentDraft(
                        title=f"Safe reflected XSS screen/verify on {param.path}?{param.parameter_name}",
                        rationale="Evaluate authorized GET query parameter via inert marker and isolated Chromium",
                        capability="xss.assess",
                        asset_ids=(param.asset_id,),
                        parameter=param.parameter_name,
                        budget_cost_estimate=2,
                        tool_input={"url": url, "parameter": param.parameter_name},
                    )
                )
            if self.tool_registry.get("open_redirect.assess") is not None and any(
                k in pname_l for k in ("next", "redirect", "return", "url")
            ):
                drafts.append(
                    PlannedIntentDraft(
                        title=f"Open redirect check on {param.path}?{param.parameter_name}",
                        rationale="Redirect-like query parameter discovered",
                        capability="open_redirect.assess",
                        asset_ids=(param.asset_id,),
                        parameter=param.parameter_name,
                        budget_cost_estimate=3,
                        tool_input={"url": url, "parameter": param.parameter_name},
                    )
                )
            if (
                self.enable_lab_fixtures
                and self.tool_registry.get("cmdi.assess") is not None
                and not self._terminal_hypothesis((param.asset_id,), param.parameter_name, "COMMAND_INJECTION")
                and any(k in pname_l for k in ("cmd", "host", "ping", "exec"))
            ):
                orig_val = self.seed_parameter_values.get(param.parameter_name, "127.0.0.1")
                drafts.append(
                    PlannedIntentDraft(
                        title=f"Safe lab CMDi canary on {param.path}?{param.parameter_name}",
                        rationale="Authorized loopback lab fixture check with split-nonce printf canary",
                        capability="cmdi.assess",
                        asset_ids=(param.asset_id,),
                        parameter=param.parameter_name,
                        budget_cost_estimate=3,
                        tool_input={"url": url, "parameter": param.parameter_name, "original_value": orig_val},
                    )
                )
        return drafts

    async def _propose_llm(self) -> List[PlannedIntentDraft]:
        assert self.model_router is not None
        env = UntrustedDataEnvelope()
        untrusted = {
            "assets": [
                {
                    "asset_id": r.asset_id,
                    "type": r.asset_type.value,
                    "path": r.path,
                    "method": r.method,
                    "parameter": r.parameter_name,
                    "scope_status": r.scope_status.value,
                }
                for r in self.inventory.authorized_assets()
            ],
            "ledger_state": self.ledger.render_for_planner(env),
        }
        tools_catalog = json.dumps(self.tool_registry.catalog_summary(), ensure_ascii=False)
        req = AIRequest(
            role=AIRole.ASSESSMENT_PLANNER,
            task_id=f"planner:{self.scan_id}",
            system_prompt=(
                "You are an autonomous web security assessment planner. "
                "Respond ONLY with JSON object {\"intents\": [...]}. Each item has "
                "title, rationale, capability, asset_ids (list), parameter, budget_cost_estimate, tool_input. "
                "Never propose out-of-scope assets or unregistered/forbidden tools."
            ),
            prompt=f"Available tools:\n{tools_catalog}\nPropose next safe assessment intents.",
            untrusted_context=untrusted,
            max_output_tokens=512,
            temperature=0.1,
        )
        resp = await self.model_router.route(req)
        raw = json.loads(resp.content)
        drafts: List[PlannedIntentDraft] = []
        for item in raw.get("intents", []) if isinstance(raw, dict) else []:
            if not isinstance(item, dict):
                continue
            drafts.append(
                PlannedIntentDraft(
                    title=sanitize_utf8_text(item.get("title", "Planned intent"), max_length=256),
                    rationale=sanitize_utf8_text(item.get("rationale", "LLM proposed"), max_length=1024),
                    capability=str(item.get("capability", "")).strip(),
                    asset_ids=tuple(str(a) for a in item.get("asset_ids", []) if a),
                    parameter=str(item.get("parameter", "")),
                    auth_role=str(item.get("auth_role", "anonymous")),
                    budget_cost_estimate=max(0, int(item.get("budget_cost_estimate", 1))),
                    tool_input=dict(item.get("tool_input") or {}),
                )
            )
        return drafts

    async def plan_cycle(self) -> PlannerCycleResult:
        if not self.inventory.authorized_assets():
            return PlannerCycleResult((), (), PlannerStopReason.NO_AUTHORIZED_ASSETS)
        if self._remaining_budget(self.target_url) <= 0:
            return PlannerCycleResult((), (), PlannerStopReason.BUDGET_EXHAUSTED)

        if self.model_router is not None:
            try:
                drafts = await self._propose_llm()
            except Exception as exc:
                self.ledger.record_observation(
                    title="LLM planner fallback to deterministic offline mode",
                    summary=f"LLM planner unavailable or returned invalid JSON: {type(exc).__name__}",
                    source="AutonomousPlanner",
                    asset_ids=[
                        r.asset_id for r in self.inventory.authorized_assets()[:1]
                    ],
                )
                drafts = self._propose_offline()
        else:
            drafts = self._propose_offline()

        created: List[LedgerNode] = []
        rejected: List[str] = []
        remaining = self._remaining_budget(self.target_url)

        for draft in drafts:
            if len(created) >= self.max_intents_per_cycle:
                break
            spec = self.tool_registry.get(draft.capability)
            if spec is None or spec.approval_level == ApprovalLevel.FORBIDDEN:
                msg = f"rejected draft capability {draft.capability!r}: unregistered or FORBIDDEN"
                rejected.append(msg)
                self.ledger.record_observation(
                    title="Planner guardrail rejected capability",
                    summary=msg,
                    source="AutonomousPlanner",
                    asset_ids=[r.asset_id for r in self.inventory.authorized_assets()[:1]],
                )
                continue
            if not draft.asset_ids:
                rejected.append(f"rejected draft {draft.capability!r}: missing asset_ids")
                continue
            # Anti-loop frontier deduplication.
            key = (draft.capability, tuple(sorted(draft.asset_ids)), draft.parameter, draft.auth_role)
            if key in self._queued_frontier:
                continue
            if draft.budget_cost_estimate > remaining:
                rejected.append(f"deferred draft {draft.capability!r}: exceeds remaining budget ({remaining})")
                continue
            try:
                node = self.ledger.create_intent(
                    title=draft.title,
                    rationale=draft.rationale,
                    capability=draft.capability,
                    asset_ids=draft.asset_ids,
                    parent_node_id=self.root_goal_id,
                    budget_cost_estimate=draft.budget_cost_estimate,
                )
            except LedgerScopeError as exc:
                msg = f"rejected out-of-scope draft {draft.capability!r}: {exc}"
                rejected.append(msg)
                self.ledger.record_observation(
                    title="Planner guardrail rejected out-of-scope intent",
                    summary=msg,
                    source="AutonomousPlanner",
                    asset_ids=[r.asset_id for r in self.inventory.authorized_assets()[:1]],
                )
                continue

            # Persist validated parameter/tool_input metadata on node payload for WorkerCoordinator.
            payload = node.payload_dict()
            payload["parameter"] = draft.parameter
            payload["auth_role"] = draft.auth_role
            payload["tool_input"] = draft.tool_input
            from dataclasses import replace
            from .ledger import _freeze_payload
            with self.ledger._lock:  # noqa: SLF001
                self.ledger._nodes[node.node_id] = replace(node, payload=_freeze_payload(payload))
                node = self.ledger._nodes[node.node_id]
            self._queued_frontier.add(key)
            created.append(node)
            remaining = max(0, remaining - draft.budget_cost_estimate)

        stop = None
        if not created:
            if self._remaining_budget(self.target_url) <= 0:
                stop = PlannerStopReason.BUDGET_EXHAUSTED
            else:
                stop = PlannerStopReason.FRONTIER_EXHAUSTED
        return PlannerCycleResult(tuple(created), tuple(rejected), stop)
