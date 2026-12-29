import React from 'react';
import { configure, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

configure({ asyncUtilTimeout: 15000 });

const MOCK_HEALTH = {
  status: 'ok',
  service: 'ai-look-local-api',
  started_at: '2026-12-26T17:00:00Z',
  db_name: 'lifecycle.db',
  active_background_jobs: 0,
  protected_invariants: {
    core_engine: 'UNMODIFIED_AUTHORITATIVE',
    scope_engine: 'FAIL_CLOSED_ENFORCED',
    request_engine: 'CANONICAL_DNS_PINNED',
    ai_decision_authority: false,
  },
  adapters: [
    { id: 'adapter1', name: 'Pre-Deployment Analysis', status: 'PRE_DEPLOYMENT_SEPARATED', ui_connected: false },
    { id: 'adapter2', name: 'Authorized Live Pentesting', status: 'LIVE_ENGINE_ACTIVE', ui_connected: true },
    { id: 'adapter3', name: 'Continuous Security Partner', status: 'CONTINUOUS_SEPARATED', ui_connected: false },
  ],
};

const MOCK_OVERVIEW = {
  counts: {
    missions_total: 1,
    missions_active: 0,
    waiting_approvals: 1,
    confirmed_findings_live: 1,
    confirmed_findings_artifacts: 2,
    unverified_candidates: 3,
    discovered_assets: 4,
    app_graph_nodes: 5,
    reports_count: 1,
    ai_models_ready: 0,
    ai_slots_total: 10,
  },
  recent_missions: [
    {
      mission_id: 'm-alpha',
      project_id: 'lab',
      scan_id: 's1',
      target_url: 'http://127.0.0.1:13000/',
      objective: 'Test objective',
      status: 'WAITING_APPROVAL',
      active_cycle: 1,
      max_request_budget: 50,
      checkpoint_seq: 1,
      recovery_count: 0,
    },
  ],
  recent_findings: [],
  recent_events: [],
  ai_summary: { ready_models: 0, total_slots: 10, restricted_slots: 1, authoritative_security_decision: false },
  active_jobs: [],
};

describe('AI Look Web Platform', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.includes('/api/v1/health')) {
          return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
        }
        if (url.includes('/api/v1/overview')) {
          return new Response(JSON.stringify(MOCK_OVERVIEW), { status: 200 });
        }
        if (url.includes('/api/v1/ai/control-center')) {
          return new Response(
            JSON.stringify({
              active_preset: 'fastest',
              presets: [],
              config: {
                lookup_mode: 'cache',
                report: { use_llm: false, llm_profile: null, chain: ['deterministic'] },
                batch_size: 8,
                batch_note: 'hint',
                multi_agent_enabled: false,
                critic_enabled_by_preset: false,
              },
              components: [],
              serving: null,
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/ai/stack')) {
          return new Response(
            JSON.stringify({
              enrichment: {
                enabled: false,
                ml_enabled: false,
                rag_enabled: false,
                rag_source: null,
                lookup_mode: 'cache',
                model: { available: false, loaded: false, version: null, class_labels: 0, cwe_labels: 0 },
              },
              knowledge: { available: false, stored_documents: 0, last_run: null, index: { exists: false } },
              llm: { profiles: [], default_profile: 'deterministic', llm_opt_in: true, deterministic_fallback: true },
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/findings/') && url.includes('/enrichment')) {
          return new Response(
            JSON.stringify({
              finding_id: 'f1',
              source: 'unavailable',
              reason: 'advisory_enrichment_pipeline_not_integrated',
              enrichment: null,
              ml_class: null,
              ml_confidence: null,
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/reports/generate')) {
          return new Response(
            JSON.stringify({
              report: {
                title: 'AI Look Security Report — lab (Technical)',
                language: 'en',
                audience: 'technical',
                executive_summary: 'Deterministic summary.',
                technical_summary: 'Technical summary.',
                finding_summaries: [],
                citations: [],
                abstained: false,
                requires_human_review: true,
                generator: 'deterministic-template',
              },
              generator: 'deterministic-template',
              llm_used: false,
              llm_profile: null,
              preset: 'fastest',
              preset_applied: null,
              preset_config: {
                lookup_mode: 'cache',
                use_llm: false,
                llm_profile: null,
                chain: ['deterministic'],
                batch_size: 8,
              },
              provenance: {
                provider: 'deterministic',
                generator: 'deterministic-template',
                latency_ms: 1.2,
                preset: 'fastest',
                lookup_mode: 'cache',
                batch_size: 8,
                attempts: [],
              },
              citation_filter: { dropped: [] },
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/reports')) {
          return new Response(
            JSON.stringify({
              db_scans: [{ scan_id: 's1', project_id: 'lab', scan_date: '2026-12-28', findings_count: 1, origin: 'LIVE_CORE_DB' }],
              artifact_files: [],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/findings')) {
          return new Response(
            JSON.stringify({
              confirmed_findings: [
                {
                  id: 'f1',
                  type: 'SECURITY_MISCONFIGURATION',
                  target: 'http://127.0.0.1:13000/',
                  severity: 'LOW',
                  status: 'OPEN',
                  origin: 'LIVE_CORE_DB',
                  promoted: true,
                },
              ],
              unverified_candidates: [
                {
                  finding_type: 'SQL_INJECTION',
                  target: 'http://127.0.0.1:13000/search',
                  parameter: 'q',
                  promoted: false,
                  origin: 'ARTIFACT_REPORT',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/ai/overview')) {
          return new Response(
            JSON.stringify({
              authoritative_security_decision: false,
              default_model_id: null,
              providers: [],
              presets: [],
              readiness_slots: [
                {
                  slot_id: 'anthropic_mythos_class',
                  provider: 'Anthropic',
                  model_family: 'Mythos-class restricted',
                  state: 'ACCESS_RESTRICTED_UNAVAILABLE',
                  notes: 'slot reserved; unavailable without authorized provider access',
                },
              ],
              specialist_roles: [],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/benchmarks/dataset')) {
          return new Response(
            JSON.stringify({
              dataset_id: 'ailook-eval-v1',
              version: '1.0.0',
              description: 'Eval dataset',
              by_modality: { SYNTHETIC_FIXTURE: 7 },
              vulnerable_count: 6,
              safe_count: 5,
              scenarios: [],
              history: [],
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ missions: [], files: [], graphs: [], events: [], db_scans: [], artifact_files: [], active_jobs: [], sessions: [] }), { status: 200 });
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders Command Center with separated adapter statuses and honest AI readiness', async () => {
    render(<App />);
    expect(await screen.findByText(/Autonomy explores\./i)).toBeInTheDocument();
    expect(screen.getByText('m-alpha')).toBeInTheDocument();
    expect(screen.getByText('No live models configured')).toBeInTheDocument();
    expect(screen.getAllByText('SEPARATED').length).toBeGreaterThanOrEqual(2);
  });

  it('keeps Confirmed Findings strictly separated from Unverified Candidates', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Findings & Evidence/i }));
    expect(await screen.findByText('SECURITY_MISCONFIGURATION')).toBeInTheDocument();
    expect(screen.queryByText('SQL_INJECTION')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Unverified Candidates/i }));
    expect(await screen.findByText('SQL_INJECTION')).toBeInTheDocument();
    expect(screen.getByText(/passed deterministic proof verification/i)).toBeInTheDocument();
  });

  it('shows unavailable restricted AI models and benchmark harness disclosure honestly', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /AI Orchestration/i }));
    expect(await screen.findByText('RESTRICTED')).toBeInTheDocument();
    expect(screen.getByText(/authoritative_security_decision = false/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Benchmarks/i }));
    expect(await screen.findByText(/Scripted Reference Harness Disclosure/i)).toBeInTheDocument();
  });

  it('shows honest unavailable enrichment status inside finding drawer', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Findings & Evidence/i }));
    fireEvent.click(await screen.findByText('SECURITY_MISCONFIGURATION'));
    expect(await screen.findByText(/advisory enrichment pipeline is not integrated/i)).toBeInTheDocument();
  });

  it('generates deterministic report with provenance from Reports page', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Reports & History/i }));
    fireEvent.click(await screen.findByRole('button', { name: 'Generate for lab' }));
    expect(await screen.findByText(/Deterministic summary\./i)).toBeInTheDocument();
    expect(screen.getByText(/provider: deterministic/i)).toBeInTheDocument();
  });

  it('degrades gracefully when the local backend is unreachable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('ECONNREFUSED');
      }),
    );
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Backend unavailable\./i)).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Retry Connection/i })).toBeInTheDocument();
  });

  it('renders honest Adapter 1 subcomponent readiness, deferred sandbox, and unavailable SCA ecosystems', async () => {
    const baseFetch = globalThis.fetch as ReturnType<typeof vi.fn>;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.includes('/api/v1/adapter1/status')) {
          return new Response(
            JSON.stringify({
              component: 'adapter1',
              schema_version: 'adapter1.status.v1',
              version: '1.0.0',
              state: 'ready',
              acceptance_status: 'ACCEPTED_WITH_LIMITATIONS',
              sast: {
                canonical_module: 'adapters/adapter1/sast.py',
                builtin_engine: 'ready',
                semgrep_optional: {
                  enabled_by_default: false,
                  binary_available: false,
                  license: 'LGPL-2.1',
                },
              },
              sca: {
                canonical_module: 'adapters/adapter1/deps.py',
                supported_ecosystems: ['PyPI', 'npm', 'Packagist'],
                unsupported_ecosystems: ['Go', 'Rust', 'Java/JVM', 'Ruby', '.NET'],
              },
              upload: { canonical_module: 'adapters/adapter1/upload.py', state: 'ready' },
              sandbox: { available: false, state: 'unavailable', reason: 'not_implemented' },
              authority_contract: {
                authoritative_confirmation: false,
                default_finding_status: 'OPEN',
                requires_human_review: true,
              },
              documentation: { completion_audit: 'docs/adapter1-completion-audit.md' },
            }),
            { status: 200 },
          );
        }
        return baseFetch(url, init);
      }),
    );
    render(<App />);
    expect(await screen.findByText('ACCEPTED WITH LIMITATIONS')).toBeInTheDocument();
    expect(screen.getByText('limited (intra-line)')).toBeInTheDocument();
    expect(screen.getByText('not installed · off by default')).toBeInTheDocument();
    expect(screen.getByText('deferred / unavailable')).toBeInTheDocument();
    expect(screen.getByText(/SCA \(Go\/Rust\/Java\/Ruby\/\.NET\)/i)).toBeInTheDocument();
    expect(screen.getByText(/docs\/adapter1-completion-audit\.md/i)).toBeInTheDocument();
  });

  it('shows explicit unavailable state when Adapter 1 status endpoint fails', async () => {
    const baseFetch = globalThis.fetch as ReturnType<typeof vi.fn>;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.includes('/api/v1/adapter1/status')) {
          return new Response(
            JSON.stringify({ error: { code: 'SERVICE_UNAVAILABLE', message: 'Adapter 1 status offline' } }),
            { status: 503 },
          );
        }
        return baseFetch(url, init);
      }),
    );
    render(<App />);
    expect(await screen.findByText(/Adapter 1 status unavailable/i)).toBeInTheDocument();
    expect(screen.getByText(/No capabilities assumed ready\./i)).toBeInTheDocument();
  });
});
