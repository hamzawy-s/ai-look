import type {
  Adapter1StatusResponse,
  Adapter3StatusResponse,
  GovernanceStatusResponse,
  AIControlCenterResponse,
  AIExplainerBenchmarkResponse,
  AIOverviewResponse,
  AIPresetId,
  AIStackStatus,
  AppGraphResponse,
  AssessmentJob,
  BenchmarkDatasetResponse,
  BenchmarkRunResult,
  CandidateItem,
  ExternalProviderBenchmarkResponse,
  FindingEnrichmentResponse,
  FindingItem,
  GeneratedReportResponse,
  HealthResponse,
  KnowledgeStatusResponse,
  MissionDetailResponse,
  MissionEventItem,
  MissionOverviewRecord,
  OverviewResponse,
  ScopeFileSummary,
  ScopePolicyInput,
} from './types';

export class ApiError extends Error {
  code: string;
  status: number;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const MUTATING_HEADERS: Record<string, string> = {
  'Content-Type': 'application/json',
  'X-AILook-Client': 'web-console',
};

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const isMutating = init?.method && !['GET', 'HEAD'].includes(init.method.toUpperCase());
  const headers = isMutating
    ? { ...MUTATING_HEADERS, ...(init?.headers as Record<string, string> | undefined) }
    : init?.headers;

  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    let code = `HTTP_${res.status}`;
    let message = `Request failed with HTTP ${res.status}`;
    try {
      const data = (await res.json()) as { error?: { code?: string; message?: string } };
      if (data?.error?.code) code = data.error.code;
      if (data?.error?.message) message = data.error.message;
    } catch {
      // Keep default message when response is not JSON.
    }
    throw new ApiError(res.status, code, message);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => request<HealthResponse>('/api/v1/health'),
  overview: () => request<OverviewResponse>('/api/v1/overview'),

  scopeFiles: () => request<{ files: ScopeFileSummary[] }>('/api/v1/scopes/files'),
  validateScope: (payload: { target_url: string; method: string; scope: ScopePolicyInput }) =>
    request<{
      authorized: boolean;
      target_url: string;
      method: string;
      reason: string;
      scope_policy_digest: string;
      max_requests_budget: number;
      max_concurrency: number;
      authorization_reference: string;
      allowed_hosts: string[];
      allowed_ports: number[];
    }>('/api/v1/scopes/validate', { method: 'POST', body: JSON.stringify(payload) }),

  assessments: () =>
    request<{
      active_jobs: AssessmentJob[];
      sessions: Array<{
        scan_id: string;
        project_id: string;
        scan_date: string;
        target_url: string;
        allow_private_ips: boolean;
        root_goal_id: string;
        origin: string;
      }>;
    }>('/api/v1/assessments'),
  runAssessment: (payload: {
    project_id: string;
    target_url: string;
    scope: ScopePolicyInput;
    check_exposures: boolean;
    enable_lab_fixtures: boolean;
    max_cycles: number;
    seed_params: Record<string, string>;
  }) => request<AssessmentJob>('/api/v1/assessments/run', { method: 'POST', body: JSON.stringify(payload) }),

  missions: () => request<{ missions: MissionOverviewRecord[] }>('/api/v1/missions'),
  missionDetail: (id: string) => request<MissionDetailResponse>(`/api/v1/missions/${encodeURIComponent(id)}`),
  createMission: (payload: {
    mission_id?: string;
    project_id: string;
    target_url: string;
    objective: string;
    scope: ScopePolicyInput;
    capabilities: string[];
    max_request_budget: number;
    enable_lab_fixtures: boolean;
    auto_run: boolean;
    max_cycles: number;
  }) => request<MissionDetailResponse>('/api/v1/missions', { method: 'POST', body: JSON.stringify(payload) }),
  runMission: (id: string, payload: { scope: ScopePolicyInput; max_cycles: number; enable_lab_fixtures: boolean }) =>
    request<{ mission_id: string; status: string }>(`/api/v1/missions/${encodeURIComponent(id)}/run`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  transitionMission: (id: string, target_status: string, reason: string) =>
    request<MissionDetailResponse>(`/api/v1/missions/${encodeURIComponent(id)}/transition`, {
      method: 'POST',
      body: JSON.stringify({ target_status, reason }),
    }),
  addMissionTask: (
    id: string,
    payload: {
      title: string;
      capability: string;
      url: string;
      parameter?: string;
      depends_on?: string[];
      priority?: number;
      rationale?: string;
    },
  ) =>
    request<{ task: Record<string, unknown>; created: boolean }>(
      `/api/v1/missions/${encodeURIComponent(id)}/tasks`,
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  approveTask: (missionId: string, taskId: string, operator_note: string) =>
    request<{ task: Record<string, unknown>; approved: boolean }>(
      `/api/v1/missions/${encodeURIComponent(missionId)}/tasks/${encodeURIComponent(taskId)}/approve`,
      { method: 'POST', body: JSON.stringify({ operator_note }) },
    ),

  appGraphs: () => request<{ graphs: Array<{ graph_id: string; node_count: number }> }>('/api/v1/app-intelligence/graphs'),
  appGraph: (graphId: string) => request<AppGraphResponse>(`/api/v1/app-intelligence/graphs/${encodeURIComponent(graphId)}`),
  ingestHar: (payload: {
    graph_id: string;
    har_data: Record<string, unknown>;
    identity_id: string;
    role: string;
    scope?: ScopePolicyInput | null;
  }) => request<AppGraphResponse>('/api/v1/app-intelligence/ingest-har', { method: 'POST', body: JSON.stringify(payload) }),

  findings: (includeArtifacts = true) =>
    request<{ confirmed_findings: FindingItem[]; unverified_candidates: CandidateItem[] }>(
      `/api/v1/findings?include_artifacts=${includeArtifacts ? 'true' : 'false'}`,
    ),
  findingDetail: (id: string) =>
    request<FindingItem & { history: Array<Record<string, unknown>> }>(`/api/v1/findings/${encodeURIComponent(id)}`),
  retestFindings: (payload: {
    project_id: string;
    target_url: string;
    scope: ScopePolicyInput;
    enable_lab_fixtures: boolean;
    seed_params: Record<string, string>;
  }) =>
    request<{ scan_id: string; present: number; fixed: number; reopened: number; uncertain: number }>(
      '/api/v1/findings/retest',
      { method: 'POST', body: JSON.stringify(payload) },
    ),

  authzOverview: () =>
    request<{
      identities: Array<{ identity_id: string; role_kind: string; role_name: string; is_privileged: boolean }>;
      policy_kinds: string[];
      classifications: string[];
      artifact_origin: string;
      artifact_records: unknown;
      sample_spec: Record<string, unknown>;
    }>('/api/v1/authz/overview'),
  validateAuthzSpec: (spec: Record<string, unknown>) =>
    request<{
      valid: boolean;
      errors?: string[];
      normalized_spec?: Record<string, unknown>;
      has_complete_contract: boolean;
      predicted_outcome_behavior: string;
      note?: string;
    }>('/api/v1/authz/specs/validate', { method: 'POST', body: JSON.stringify({ spec }) }),

  aiOverview: () => request<AIOverviewResponse>('/api/v1/ai/overview'),
  registerProvider: (payload: {
    model_id: string;
    preset_id?: string | null;
    provider_name?: string;
    endpoint?: string;
    model_identifier: string;
    api_key?: string | null;
    protocol?: string;
    category?: string;
  }) => request<Record<string, unknown>>('/api/v1/ai/providers', { method: 'POST', body: JSON.stringify(payload) }),
  testProvider: (modelId: string) =>
    request<{ model_id: string; ok: boolean; message: string }>(
      `/api/v1/ai/providers/${encodeURIComponent(modelId)}/test`,
      { method: 'POST', body: JSON.stringify({}) },
    ),
  toggleProvider: (modelId: string, enabled: boolean, set_default = false) =>
    request<{ model_id: string; enabled: boolean; set_default: boolean }>(
      `/api/v1/ai/providers/${encodeURIComponent(modelId)}/toggle`,
      { method: 'POST', body: JSON.stringify({ enabled, set_default }) },
    ),

  benchmarkDataset: () => request<BenchmarkDatasetResponse>('/api/v1/benchmarks/dataset'),
  runReferenceBenchmark: (trials: number) =>
    request<BenchmarkRunResult>('/api/v1/benchmarks/run-reference', {
      method: 'POST',
      body: JSON.stringify({ trials }),
    }),

  reports: () =>
    request<{
      db_scans: Array<{ scan_id: string; project_id: string; scan_date: string; findings_count: number; origin: string }>;
      artifact_files: Array<{ name: string; relative_path: string; format: string; size_bytes: number; origin: string }>;
    }>('/api/v1/reports'),
  auditEvents: (limit = 100) => request<{ events: MissionEventItem[] }>(`/api/v1/audit/events?limit=${limit}`),

  findingEnrichment: (id: string) =>
    request<FindingEnrichmentResponse>(`/api/v1/findings/${encodeURIComponent(id)}/enrichment`),
  aiStack: () => request<AIStackStatus>('/api/v1/ai/stack'),
  aiControlCenter: () => request<AIControlCenterResponse>('/api/v1/ai/control-center'),
  applyAIPreset: (preset: AIPresetId) =>
    request<AIControlCenterResponse>('/api/v1/ai/preset', {
      method: 'POST',
      body: JSON.stringify({ preset }),
    }),
  generateReport: (payload: {
    project_id: string;
    language: 'en' | 'ar';
    audience: 'technical' | 'executive';
    use_llm?: boolean | null;
    llm_profile?: string | null;
    preset?: AIPresetId | null;
  }) =>
    request<GeneratedReportResponse>('/api/v1/reports/generate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  aiExplainerBenchmark: () => request<AIExplainerBenchmarkResponse>('/api/v1/benchmarks/ai-explainer'),
  externalProviderBenchmark: () =>
    request<ExternalProviderBenchmarkResponse>('/api/v1/benchmarks/external-comparison'),
  knowledgeStatus: () => request<KnowledgeStatusResponse>('/api/v1/ai/knowledge/status'),
  knowledgeRollback: () =>
    request<{ rolled_back: boolean; reason?: string; status?: KnowledgeStatusResponse }>(
      '/api/v1/ai/knowledge/rollback',
      { method: 'POST', body: JSON.stringify({}) },
    ),
  adapter1Status: () => request<Adapter1StatusResponse>('/api/v1/adapter1/status'),
  adapter3Status: () => request<Adapter3StatusResponse>('/api/v1/adapter3/status'),
  governanceStatus: () => request<GovernanceStatusResponse>('/api/v1/governance/status'),
};
