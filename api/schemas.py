"""Strict Pydantic v2 request schemas for the local AI Look Web Platform API."""
from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScopePolicyInput(_StrictModel):
    scope_file: Optional[str] = None
    allowed_hosts: List[str] = Field(default_factory=list)
    allowed_schemes: List[str] = Field(default_factory=lambda: ["http", "https"])
    allowed_ports: Optional[List[int]] = None
    allowed_path_prefixes: List[str] = Field(default_factory=lambda: ["/"])
    excluded_path_prefixes: List[str] = Field(default_factory=list)
    allowed_methods: List[str] = Field(default_factory=lambda: ["GET", "POST"])
    allowed_assessment_types: Optional[List[str]] = None
    max_requests_budget: int = Field(default=100, ge=1, le=2000)
    max_concurrency: int = Field(default=3, ge=1, le=10)
    authorization_reference: str = Field(default="", max_length=160)
    require_reference_for_external: bool = True
    allow_private_ips: bool = False


class ValidateScopeRequest(_StrictModel):
    target_url: str = Field(min_length=1, max_length=512)
    method: str = Field(default="GET", max_length=12)
    scope: ScopePolicyInput


class CreateMissionRequest(_StrictModel):
    mission_id: Optional[str] = Field(default=None, max_length=80)
    project_id: str = Field(min_length=1, max_length=80)
    target_url: str = Field(min_length=1, max_length=512)
    objective: str = Field(min_length=1, max_length=512)
    scope: ScopePolicyInput
    capabilities: List[str] = Field(default_factory=lambda: ["surface.discover", "headers.assess"])
    max_request_budget: int = Field(default=100, ge=1, le=2000)
    max_token_budget: int = Field(default=0, ge=0, le=5_000_000)
    max_cost_usd: float = Field(default=0.0, ge=0.0, le=500.0)
    time_budget_seconds: float = Field(default=600.0, ge=10.0, le=86400.0)
    enable_lab_fixtures: bool = False
    auto_run: bool = False
    max_cycles: int = Field(default=6, ge=1, le=24)


class RunMissionRequest(_StrictModel):
    scope: ScopePolicyInput
    max_cycles: int = Field(default=6, ge=1, le=24)
    enable_lab_fixtures: bool = False


class MissionTransitionRequest(_StrictModel):
    target_status: Literal[
        "READY", "RUNNING", "PAUSED", "WAITING_APPROVAL", "BLOCKED", "CANCELLED", "INTERRUPTED"
    ]
    reason: str = Field(default="", max_length=256)


class AddMissionTaskRequest(_StrictModel):
    title: str = Field(min_length=1, max_length=200)
    capability: str = Field(min_length=1, max_length=80)
    url: str = Field(min_length=1, max_length=512)
    parameter: str = Field(default="", max_length=80)
    method: str = Field(default="GET", max_length=12)
    depends_on: List[str] = Field(default_factory=list)
    priority: int = Field(default=60, ge=1, le=100)
    estimated_requests: Optional[int] = Field(default=None, ge=0, le=200)
    rationale: str = Field(default="", max_length=512)
    scope: Optional[ScopePolicyInput] = None


class ApproveTaskRequest(_StrictModel):
    operator_note: str = Field(default="Approved via AI Look Web Console", max_length=256)


class RunAssessmentRequest(_StrictModel):
    project_id: str = Field(min_length=1, max_length=80)
    target_url: str = Field(min_length=1, max_length=512)
    scope: ScopePolicyInput
    check_exposures: bool = True
    enable_lab_fixtures: bool = False
    max_cycles: int = Field(default=4, ge=1, le=16)
    seed_params: Dict[str, str] = Field(default_factory=dict)


class IngestHarRequest(_StrictModel):
    graph_id: str = Field(min_length=1, max_length=80)
    har_data: Dict[str, Any]
    identity_id: str = Field(default="anonymous", max_length=64)
    role: str = Field(default="anonymous", max_length=64)
    scope: Optional[ScopePolicyInput] = None


class ValidateAuthzSpecRequest(_StrictModel):
    spec: Dict[str, Any]


class RegisterProviderRequest(_StrictModel):
    model_id: str = Field(min_length=1, max_length=80)
    preset_id: Optional[str] = Field(default=None, max_length=40)
    provider_name: str = Field(default="", max_length=80)
    category: str = Field(default="OPENAI_COMPATIBLE", max_length=40)
    protocol: str = Field(default="OPENAI_CHAT", max_length=40)
    endpoint: str = Field(default="", max_length=300)
    model_identifier: str = Field(min_length=1, max_length=120)
    api_key: Optional[str] = Field(default=None, max_length=512)
    context_window_tokens: int = Field(default=8192, ge=256, le=2_000_000)
    max_output_tokens: int = Field(default=1024, ge=64, le=128_000)
    cost_per_1k_input_usd: float = Field(default=0.0, ge=0.0, le=100.0)
    cost_per_1k_output_usd: float = Field(default=0.0, ge=0.0, le=100.0)


class ToggleProviderRequest(_StrictModel):
    enabled: bool
    set_default: bool = False


class RunBenchmarkRequest(_StrictModel):
    trials: int = Field(default=3, ge=1, le=10)


class RetestRequest(_StrictModel):
    project_id: str = Field(min_length=1, max_length=80)
    target_url: str = Field(min_length=1, max_length=512)
    scope: ScopePolicyInput
    enable_lab_fixtures: bool = False
    seed_params: Dict[str, str] = Field(default_factory=dict)


class ApplyPresetRequest(_StrictModel):
    preset: Literal["fastest", "balanced", "highest_accuracy"]


class GenerateReportRequest(_StrictModel):
    project_id: str = Field(min_length=1, max_length=80)
    language: Literal["en", "ar"] = "en"
    audience: Literal["technical", "executive"] = "technical"
    use_llm: Optional[bool] = None
    llm_profile: Optional[str] = Field(default=None, max_length=60)
    preset: Optional[Literal["fastest", "balanced", "highest_accuracy"]] = None


class RagSearchRequest(_StrictModel):
    query: str = Field(min_length=1, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=20)
    method: Literal["bm25", "tfidf", "hybrid", "hybrid_rerank"] = "hybrid_rerank"


class KnowledgeUpdateRequest(_StrictModel):
    sources: List[Literal["nvd", "kev", "epss", "osv", "cwe"]] = Field(
        default_factory=lambda: ["cwe", "kev"]
    )
    limit_per_source: int = Field(default=25, ge=1, le=200)
    offline: bool = False
    dry_run: bool = True


class CreateAdapter3ScheduleRequest(_StrictModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    scope_ref: str = Field(min_length=3, max_length=256)
    target_ref: str = Field(min_length=1, max_length=256)
    trigger_type: Literal["CRON", "INTERVAL", "EVENT", "MANUAL"] = "CRON"
    cadence_expr: str = Field(min_length=1, max_length=128)
    adapters: List[str] = Field(min_length=1, max_length=10)
    idempotency_key: str = Field(min_length=4, max_length=256)
    overlap_policy: Literal["SKIP", "QUEUE", "CANCEL_PREVIOUS"] = "SKIP"
    enabled: bool = False
    next_run_at: Optional[str] = None
    created_by: str = Field(default="WebOperator", min_length=1, max_length=128)


class UpdateAdapter3ScheduleRequest(_StrictModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    cadence_expr: Optional[str] = Field(default=None, min_length=1, max_length=128)
    next_run_at: Optional[str] = None
    enabled: Optional[bool] = None
    status: Optional[Literal["ACTIVE", "PAUSED"]] = None
    overlap_policy: Optional[Literal["SKIP", "QUEUE", "CANCEL_PREVIOUS"]] = None
    actor: str = Field(default="WebOperator", min_length=1, max_length=128)


class CancelAdapter3ScheduleRequest(_StrictModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(default="operator_cancelled", min_length=1, max_length=400)
    actor: str = Field(default="WebOperator", min_length=1, max_length=128)


class RecordScheduleExecutionRequest(_StrictModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    state: str = Field(min_length=2, max_length=64)
    idempotency_key: str = Field(min_length=4, max_length=256)
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    triggered_by_event_id: Optional[str] = Field(default=None, max_length=128)
    notes: Optional[str] = Field(default=None, max_length=400)
    actor: str = Field(default="WebOperator", min_length=1, max_length=128)


class ObservationInput(_StrictModel):
    record_key: str = Field(min_length=1, max_length=256)
    source_type: str = Field(default="generic_observation", min_length=1, max_length=64)
    observation_status: Literal["PRESENT", "ABSENT", "NOT_TESTED"]
    upstream_status: Optional[Literal["OPEN", "CONFIRMED", "FALSE_POSITIVE", "FIXED", "REOPENED"]] = None
    authoritative_upstream: bool = False
    source_revision: Optional[str] = Field(default=None, max_length=128)
    observed_at: Optional[str] = None
    provenance: Dict[str, Any] = Field(default_factory=dict)


class CompareRegressionObservationsRequest(_StrictModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    project_id: str = Field(min_length=1, max_length=128)
    baseline_revision: str = Field(min_length=1, max_length=128)
    current_revision: str = Field(min_length=1, max_length=128)
    idempotency_key: str = Field(min_length=4, max_length=256)
    baseline: List[ObservationInput] = Field(default_factory=list, max_length=2000)
    current: List[ObservationInput] = Field(default_factory=list, max_length=2000)
    actor: str = Field(default="WebOperator", min_length=1, max_length=128)


class GovernanceTargetInput(_StrictModel):
    asset_id: str = Field(min_length=1, max_length=128)
    hostname_or_identifier: str = Field(min_length=1, max_length=256)
    environment: Literal["dev", "staging", "lab", "prod"] = "lab"
    description: str = Field(default="", max_length=400)
    excluded: bool = False


class CreateGovernanceScopeRequest(_StrictModel):
    scope_id: str = Field(min_length=3, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    authorized_owner: str = Field(min_length=1, max_length=200)
    authorization_reference: str = Field(min_length=3, max_length=256)
    valid_from: str
    valid_until: str
    targets: List[GovernanceTargetInput] = Field(default_factory=list)
    exclusions: List[str] = Field(default_factory=list)
    actor: str = Field(default="WebOperator", min_length=1, max_length=128)


class UpdateGovernanceScopeRequest(_StrictModel):
    workspace_id: str = Field(min_length=1, max_length=128)
    change_summary: str = Field(min_length=1, max_length=400)
    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    authorized_owner: Optional[str] = Field(default=None, min_length=1, max_length=200)
    authorization_reference: Optional[str] = Field(default=None, min_length=3, max_length=256)
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    targets: Optional[List[GovernanceTargetInput]] = None
    exclusions: Optional[List[str]] = None
    actor: str = Field(default="WebOperator", min_length=1, max_length=128)


class CreateGovernanceSessionRequest(_StrictModel):
    session_id: Optional[str] = Field(default=None, min_length=3, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    project_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    scope_id: str = Field(min_length=3, max_length=128)
    allow_expired_inspection: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)
    actor: str = Field(default="WebOperator", min_length=1, max_length=128)


class GovernanceReplayRequest(_StrictModel):
    workspace_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=3, max_length=128)
    actor: str = Field(default="WebOperator", min_length=1, max_length=128)
