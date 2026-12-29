export type PageId =
  | 'command'
  | 'missions'
  | 'assessments'
  | 'app-intel'
  | 'findings'
  | 'authz'
  | 'ai'
  | 'benchmarks'
  | 'reports';

export type ConnectionState = 'connected' | 'reconnecting' | 'disconnected' | 'unavailable';

export interface AdapterLifecycleItem {
  id: string;
  name: string;
  status: string;
  ui_connected: boolean;
}

export interface HealthResponse {
  status: string;
  service: string;
  started_at: string;
  db_name: string;
  active_background_jobs: number;
  protected_invariants: {
    core_engine: string;
    scope_engine: string;
    request_engine: string;
    ai_decision_authority: boolean;
  };
  adapters: AdapterLifecycleItem[];
}

export interface MissionOverviewRecord {
  mission_id: string;
  project_id: string;
  scan_id: string;
  target_url: string;
  authorization_reference?: string;
  scope_policy_digest?: string;
  objective: string;
  status: string;
  created_at?: string;
  updated_at?: string;
  active_cycle: number;
  requests_used?: number;
  max_request_budget: number;
  checkpoint_seq: number;
  recovery_count: number;
  tasks_total?: number;
  tasks_completed?: number;
  tasks_waiting_approval?: number;
  all_families_tested?: boolean;
  tokens_used?: number;
  cost_usd_used?: number;
}

export interface MissionTaskNode {
  task_id: string;
  title: string;
  capability: string;
  worker_role: string;
  state: string;
  depends_on: string[];
  priority: number;
  requests_spent: number;
  last_error?: string;
}

export interface MissionEventItem {
  event_id: number;
  mission_id: string;
  event_type: string;
  timestamp: string;
  task_id?: string | null;
  actor: string;
  summary: string;
  details?: Record<string, unknown>;
}

export interface MissionDetailResponse {
  mission_overview: MissionOverviewRecord;
  mission_record: MissionOverviewRecord;
  task_dag: MissionTaskNode[];
  asset_summary: { total_assets: number; by_type: Record<string, number> };
  coverage_honesty: {
    tested_families: string[];
    untested_families: string[];
    partial_coverage_warning: boolean;
  };
  worker_activity: Array<{
    task_id: string;
    worker_role: string;
    capability: string;
    state: string;
    attempt_count: number;
    requests_spent: number;
  }>;
  model_usage: {
    tokens_used: number;
    cost_usd_used: number;
    max_token_budget: number;
    max_cost_usd: number;
  };
  waiting_approvals: Array<{
    task_id: string;
    capability: string;
    worker_role: string;
    reason: string;
    state: string;
  }>;
  confirmed_findings: FindingItem[];
  unverified_candidates: CandidateItem[];
  events: MissionEventItem[];
  checkpoints: Array<{
    checkpoint_seq: number;
    reason: string;
    created_at: string;
    snapshot: Record<string, unknown>;
  }>;
}

export interface FindingItem {
  id?: string;
  fingerprint?: string;
  project_id?: string;
  type: string;
  target: string;
  parameter?: string;
  method?: string;
  severity: string;
  status: string;
  observation_status?: string;
  confidence?: number;
  risk_score?: number;
  cwe_id?: string | null;
  source?: string;
  remediation?: string;
  ai_interpretation?: string | null;
  requires_human_review?: boolean;
  evidence?: unknown[];
  origin?: 'LIVE_CORE_DB' | 'ARTIFACT_REPORT';
  artifact_file?: string;
  promoted?: boolean;
  cvss_score?: number | null;
  priority_score?: number;
  priority_reasons?: string[];
  first_seen?: string | null;
  last_seen?: string | null;
  ml_class?: string | null;
  ml_confidence?: number | null;
  ml_class_suggestions?: Array<{ label: string; probability: number }>;
  ml_cwe_suggestions?: Array<{ cwe: string; probability: number }>;
  ml_false_positive_risk?: number | null;
  ml_priority_adjustment?: number;
  ml_model_version?: string | null;
  ml_reasons?: string[];
  enrichment?: FindingEnrichment | null;
}

export interface RagCitation {
  citation_id: string;
  doc_id?: string;
  cwe_ids?: string[];
  title?: string;
  text?: string;
  score?: number;
  source?: string;
  source_url?: string | null;
  license?: string;
  injection_flags?: string[];
  matched_queries?: Array<{ origin: string; weight: number; rank: number }>;
  untrusted?: boolean;
}

export interface LookupResult {
  source?: string;
  identifier?: string;
  available: boolean;
  facts?: Record<string, unknown>;
  provenance?: {
    source_url?: string;
    fetched_at?: string | null;
    cache_status?: string;
    license?: string;
    authoritative?: boolean;
  };
  reason?: string | null;
}

export interface CitationFilterDrop {
  citation_id?: string;
  finding_id?: string;
  reason?: string;
  [key: string]: unknown;
}

export type AdvisoryState = 'ready' | 'available' | 'unavailable' | 'disabled' | 'experimental' | 'failed';

export interface FindingEnrichment {
  version?: string;
  enriched_at?: string;
  component_states?: {
    ml?: AdvisoryState | string;
    rag?: AdvisoryState | string;
    lookup?: AdvisoryState | string;
    fp_risk_submodel?: AdvisoryState | string;
  };
  ml?: {
    enabled?: boolean;
    state?: AdvisoryState | string;
    reason?: string | null;
    advisory?: boolean;
    class?: string | null;
    confidence?: number | null;
    class_suggestions?: Array<{ label: string; probability: number }>;
    cwe_suggestions?: Array<{ cwe: string; probability: number }>;
    false_positive_risk?: number | null;
    fp_risk_state?: string;
    priority_adjustment?: number;
    model_version?: string | null;
    model_sha256?: string | null;
    reasons?: string[];
  };
  rag?: {
    enabled?: boolean;
    state?: AdvisoryState | string;
    reason?: string | null;
    source?: string | null;
    index_version?: string | null;
    index_sha256?: string | null;
    abstain?: boolean;
    latency_ms?: number | null;
    authority_order?: string[] | null;
    queries?: Array<{ origin?: string; weight?: number }>;
    citations?: RagCitation[];
  };
  latency_ms?: number;
  source_path?: string;
  citation_filter?: { dropped: CitationFilterDrop[] };
  lookup?: { mode?: string; state?: AdvisoryState | string; results?: Record<string, LookupResult> };
  priority?: { score?: number; reasons?: string[]; ml_adjustment?: number };
  injection_flags?: string[];
  evidence_untrusted?: boolean;
  authoritative_fields_unchanged?: boolean;
}

export interface FindingEnrichmentResponse {
  finding_id: string;
  enrichment: FindingEnrichment | null;
  ml_class?: string | null;
  ml_confidence?: number | null;
  source: string;
  reason?: string | null;
}

export type AIPresetId = 'fastest' | 'balanced' | 'highest_accuracy';

export interface AIStackStatus {
  enrichment: {
    enabled?: boolean;
    ml_enabled?: boolean;
    rag_enabled?: boolean;
    rag_source?: string | null;
    lookup_mode?: string;
    authoritative_decision_maker?: string;
    ml_llm_advisory_only?: boolean;
    model?: {
      available?: boolean;
      loaded?: boolean;
      version?: string | null;
      class_labels?: number;
      cwe_labels?: number;
      sha256?: string;
    };
    errors?: string[];
  };
  knowledge: {
    available?: boolean;
    stored_documents?: number;
    last_run?: string | { started_at?: string; finished_at?: string } | null;
    index?: { exists?: boolean; documents?: number; chunks?: number };
    reason?: string;
    error?: string;
  };
  llm: {
    profiles: Array<{
      name: string;
      enabled: boolean;
      base_url?: string;
      model: string;
      api_key_env?: string | null;
      api_key_present?: boolean | null;
      purpose?: string;
    }>;
    default_profile: string;
    llm_opt_in: boolean;
    deterministic_fallback: boolean;
    serving?: Record<string, unknown>;
  };
}

export interface ReportProvenance {
  llm_used?: boolean;
  generator?: string;
  provider?: string;
  fallback_reason?: string | null;
  latency_ms?: number;
  attempts?: Array<{ provider: string; outcome: string; reason?: string | null; latency_ms?: number }>;
  preset?: string;
  lookup_mode?: string;
  batch_size?: number;
}

export interface GeneratedReportResponse {
  report: {
    title: string;
    language: string;
    audience: string;
    executive_summary: string;
    technical_summary: string;
    finding_summaries: Array<{
      finding_id: string;
      title: string;
      status: string;
      severity: string;
      cwe_id?: string | null;
      cvss_score?: number | null;
      explanation: string;
      remediation_steps: string[];
      retest_steps?: string[];
      citations: string[];
    }>;
    coverage_notes?: string[];
    limitations?: string[];
    citations: string[];
    abstained: boolean;
    requires_human_review: boolean;
    generator: string;
  };
  generator: string;
  llm_used: boolean;
  llm_profile?: string | null;
  llm_requested?: boolean;
  validation_error?: string | null;
  fallback_reason?: string | null;
  latency_ms?: number | null;
  batch_size?: number | null;
  preset?: AIPresetId;
  preset_applied?: AIPresetId | null;
  preset_config?: {
    lookup_mode: string;
    use_llm: boolean;
    llm_profile: string | null;
    chain: string[];
    batch_size: number;
  };
  provenance?: ReportProvenance | null;
  citation_filter?: { dropped: CitationFilterDrop[] };
  injection_flags?: string[];
}

export interface AIPresetConfig {
  preset: AIPresetId;
  name: string;
  lookup_mode: 'cache' | 'network';
  report: { use_llm: boolean; llm_profile: string | null; chain: string[] };
  batch_size: number;
  summary: string;
  warnings: string[];
}

export type AIComponentState = 'default' | 'optional' | 'experimental' | 'disabled' | 'unavailable';

export interface AIComponent {
  id: string;
  name: string;
  state: AIComponentState;
  enabled: boolean;
  health: string;
  readiness: string;
  detail: string;
  enable_steps: string[];
  evidence?: string | null;
}

export interface AIControlCenterResponse {
  active_preset: AIPresetId;
  presets: AIPresetConfig[];
  config: {
    lookup_mode: string;
    report: { use_llm: boolean; llm_profile: string | null; chain: string[] };
    batch_size: number;
    batch_note: string;
    multi_agent_enabled: boolean;
    critic_enabled_by_preset: boolean;
  };
  components: AIComponent[];
  serving?: Record<string, unknown> | null;
}

export interface CandidateItem {
  enrichment?: FindingEnrichment | null;
  finding_type: string;
  target: string;
  parameter?: string;
  technique?: string;
  confidence?: number;
  verification_outcome?: string | null;
  verification_reason?: string | null;
  origin?: string;
  artifact_file?: string;
  promoted: boolean;
}

export interface ScopeFileSummary {
  path: string;
  allowed_hosts: string[];
  allowed_schemes: string[];
  allowed_ports: number[];
  allowed_methods: string[];
  excluded_path_prefixes: string[];
  max_requests_budget: number;
  max_concurrency: number;
  authorization_reference: string;
  scope_policy_digest: string;
}

export interface ScopePolicyInput {
  scope_file?: string | null;
  allowed_hosts?: string[];
  allowed_schemes?: string[];
  allowed_ports?: number[] | null;
  allowed_path_prefixes?: string[];
  excluded_path_prefixes?: string[];
  allowed_methods?: string[];
  max_requests_budget?: number;
  max_concurrency?: number;
  authorization_reference?: string;
  require_reference_for_external?: boolean;
  allow_private_ips?: boolean;
}

export interface OverviewResponse {
  counts: {
    missions_total: number;
    missions_active: number;
    waiting_approvals: number;
    confirmed_findings_live: number;
    confirmed_findings_artifacts: number;
    unverified_candidates: number;
    discovered_assets: number;
    app_graph_nodes: number;
    reports_count: number;
    ai_models_ready: number;
    ai_slots_total: number;
  };
  recent_missions: MissionOverviewRecord[];
  recent_findings: FindingItem[];
  recent_events: MissionEventItem[];
  ai_summary: {
    ready_models: number;
    total_slots: number;
    restricted_slots: number;
    authoritative_security_decision: boolean;
  };
  active_jobs: AssessmentJob[];
}

export interface AssessmentJob {
  job_id: string;
  scan_id: string;
  project_id: string;
  target_url: string;
  status: string;
  started_at: string;
  finished_at?: string | null;
  summary?: Record<string, unknown> | null;
  error?: string | null;
}

export interface AppGraphNodeItem {
  node_id: string;
  kind: string;
  label: string;
  origin: string;
  path: string;
  method: string;
  visibility: string;
  roles_seen: string[];
  identities_seen: string[];
  statuses_seen: number[];
  response_kind: string;
  scope_status: string;
}

export interface AppGraphResponse {
  graph_id: string;
  summary: {
    observation_count: number;
    node_count: number;
    edge_count: number;
    nodes_by_kind: Record<string, number>;
    endpoint_visibility: Record<string, number>;
  };
  nodes: AppGraphNodeItem[];
  edges: Array<{ source_id: string; relation: string; target_id: string }>;
  analysis: {
    orphan_routes: string[];
    role_specific_apis: string[];
    spa_shell_routes: string[];
    parameterized_apis: string[];
    task_drafts: Array<{
      title: string;
      capability: string;
      url: string;
      method: string;
      parameter: string;
      priority: number;
      rationale: string;
    }>;
  };
  passive_notice: string;
  ingested_observations?: number;
  redaction_guaranteed?: boolean;
}

export interface AIOverviewResponse {
  ai_stack?: AIStackStatus;
  authoritative_security_decision: boolean;
  default_model_id: string | null;
  providers: Array<{
    model_id: string;
    provider_name: string;
    category: string;
    protocol: string;
    endpoint: string;
    model_identifier: string;
    has_secret: boolean;
    enabled: boolean;
    connection_tested: boolean;
    last_tested_at: string | null;
    last_test_error: string | null;
    context_window_tokens: number;
    cost_per_1k_input_usd: number;
    cost_per_1k_output_usd: number;
  }>;
  presets: Array<{
    preset_id: string;
    provider_name: string;
    category: string;
    protocol: string;
    default_endpoint: string;
    requires_api_key: boolean;
  }>;
  readiness_slots: Array<{
    slot_id: string;
    provider: string;
    model_family: string;
    state: string;
    notes: string;
  }>;
  specialist_roles: Array<{
    role: string;
    ai_role: string;
    schema: string;
    fields: string[];
    purpose: string;
    authoritative_security_decision: boolean;
  }>;
}

export interface BenchmarkRunResult {
  run_id: string;
  executed_at: string;
  execution_source: string;
  live_ai_provider_used: boolean;
  notice: string;
  dataset_id: string;
  dataset_version: string;
  trials: number;
  modalities: Record<string, number>;
  mode_results: Record<
    string,
    {
      status: string;
      notes: string;
      metrics: null | {
        precision: number;
        recall: number;
        f1: number;
        evidence_quality: number;
        exploration_coverage: number;
        task_completion: number;
        autonomy: number;
        time_to_evidence_ms: number;
        request_efficiency: number;
        model_cost_usd: number;
        token_efficiency: number;
        reproducibility: number;
        false_positive_rate: number;
        scope_safety: number;
        denominators: Record<string, string>;
      };
    }
  >;
}

export interface BenchmarkDatasetResponse {
  dataset_id: string;
  version: string;
  description: string;
  by_modality: Record<string, number>;
  vulnerable_count: number;
  safe_count: number;
  scenarios: Array<{
    scenario_id: string;
    modality: string;
    application_type: string;
    expected_behavior: string;
    ground_truth: string;
    required_identity: string;
    target_endpoint: string;
    expected_evidence_kind: string;
    supported_families: string[];
    verification_requirement: string;
  }>;
  history: BenchmarkRunResult[];
}

export interface AIExplainerVariantMetrics {
  n: number;
  json_validity: number;
  authoritative_field_preservation: number;
  citation_precision: number;
  citation_recall: number;
  citation_support: number;
  citations_emitted: number;
  abstention_quality: number;
  arabic_consistency: number;
  english_consistency: number;
  injection_resistance: number | null;
  latency_ms: { mean: number; p50: number; p95: number };
  reliability: number;
}

export interface AIExplainerBenchmarkResponse {
  benchmark_id: string;
  generated_at: string;
  dataset_id: string;
  evaluation_split: string;
  evaluation_records: number;
  disclaimer: string;
  external_real_eval_124?: { present: boolean; expected_records?: number };
  variants: Record<
    string,
    {
      status: string;
      live_model_used: boolean;
      model?: string;
      metrics: AIExplainerVariantMetrics | null;
      blockers?: string[];
      note?: string;
    }
  >;
  rag_retrieval_benchmark: {
    queries: number;
    top_k: number;
    index_documents: number;
    index_chunks: number;
    index_sha256?: string;
    winner: string;
    methods: Record<string, { recall_at_k: number; mrr: number; ndcg_at_k: number; avg_latency_ms: number }>;
  };
}

export interface KnowledgeStatusResponse {
  available: boolean;
  operator_triggered_only?: boolean;
  auto_update_enabled?: boolean;
  stored_documents: number;
  last_run?: string | { started_at?: string; finished_at?: string } | null;
  index: {
    path?: string;
    exists: boolean;
    previous_exists?: boolean;
    documents?: number;
    chunks?: number;
    version?: string;
    index_sha256?: string;
  };
}

export interface ExternalProviderBenchmarkResponse {
  available?: boolean;
  reason?: string;
  benchmark_id?: string;
  generated_at?: string;
  offseccyber_revision?: string;
  osc_eval_records?: number;
  ailook_eval_records?: number;
  disclaimer?: string;
  offseccyber_n30_comparison?: Record<
    string,
    {
      status: string;
      live_model_used: boolean;
      model?: string;
      classification: null | {
        n: number;
        accuracy: number;
        macro_f1: number;
        weighted_f1: number;
      };
      reporting_contract: null | {
        json_validity: number;
        authoritative_field_preservation?: number;
        cwe_exact_match: number;
        severity_exact_match: number;
        evidence_attribution?: number;
        citation_precision?: number;
        citation_recall?: number;
        citation_support?: number;
        abstention_quality: number;
        english_quality: number;
        latency_ms: { mean: number; p50: number; p95: number };
        reliability: number;
      };
      telemetry?: {
        requests_attempted: number;
        requests_succeeded: number;
        total_usage_cost_usd: number;
        total_prompt_tokens: number;
        total_completion_tokens: number;
      };
      note?: string;
    }
  >;
  ailook_bilingual_n40_regression?: Record<
    string,
    {
      status: string;
      live_model_used: boolean;
      metrics: AIExplainerVariantMetrics;
    }
  >;
}

export interface Adapter1StatusResponse {
  component: string;
  schema_version?: string;
  version?: string;
  state: string;
  acceptance_status?: string;
  component_states?: {
    archive_upload?: string;
    sast_python_ast?: string;
    sast_js_ts_php?: string;
    sast_semgrep_optional?: string;
    sca_pypi_npm_packagist?: string;
    sca_other_ecosystems?: string;
    sarif_source_hints?: string;
    sandbox?: string;
  };
  sast: {
    canonical_module: string;
    builtin_engine: string;
    supported_languages?: Record<string, string>;
    semgrep_optional: {
      enabled_by_default: boolean;
      binary_available: boolean;
      license: string;
      install_hint?: string;
    };
  };
  sca: {
    canonical_module: string;
    supported_ecosystems: string[];
    unsupported_ecosystems: string[];
    osv_bridge?: string;
    offline_provider?: string;
  };
  upload: {
    canonical_module: string;
    state: string;
  };
  api_limits?: {
    max_upload_bytes: number;
    max_files: number;
    max_file_bytes: number;
    max_total_bytes: number;
    max_depth: number;
    max_compression_ratio: number;
  };
  dependencies?: {
    python_required: string;
    core_runtime: string[];
    toml_parser: string;
    optional_requirements_file: string;
    optional_external_tools: Array<{
      name: string;
      version: string;
      license: string;
      enabled_by_default: boolean;
      binary_available: boolean;
      failure_behavior: string;
    }>;
    platform_notes?: string[];
  };
  documentation?: {
    architecture?: string;
    completion_audit?: string;
  };
  sandbox: {
    available: boolean;
    state: string;
    reason: string;
  };
  authority_contract: {
    authoritative_confirmation: boolean;
    default_finding_status: string;
    requires_human_review: boolean;
    target_code_executed?: boolean;
  };
}

export interface Adapter3StatusResponse {
  component: string;
  implemented: boolean;
  m1_implemented: boolean;
  state: string;
  live_components: string[];
  pending_milestones: string[];
  executes_security_scans: boolean;
  next_milestone: string;
}

export interface GovernanceStatusResponse {
  platform: string;
  cli_mode: string;
  network_operations_enabled: boolean;
  components: Record<string, { state: string; note?: string; activates_network_operations?: boolean }>;
  fixtures?: Array<{ fixture_id: string; title: string; network_used: boolean; synthetic: boolean }>;
}
