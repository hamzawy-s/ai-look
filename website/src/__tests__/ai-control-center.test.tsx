import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AIOrchestrationPage } from '../pages/AIOrchestrationPage';
import { BenchmarkCenterPage } from '../pages/BenchmarkCenterPage';
import { ReportsHistoryPage } from '../pages/ReportsHistoryPage';
import { EnrichmentPanel } from '../components/EnrichmentPanel';

const PRESETS = [
  {
    preset: 'fastest',
    name: 'Fastest',
    lookup_mode: 'cache',
    report: { use_llm: false, llm_profile: null, chain: ['deterministic'] },
    batch_size: 8,
    summary: 'Deterministic, cache-only.',
    warnings: ['No LLM explanation.'],
  },
  {
    preset: 'balanced',
    name: 'Balanced',
    lookup_mode: 'cache',
    report: { use_llm: true, llm_profile: null, chain: ['qlora-qwen25-1.5b', 'groq-qwen', 'deterministic'] },
    batch_size: 8,
    summary: 'Chain fallback, cache-only.',
    warnings: ['QLoRA skipped until serving.'],
  },
  {
    preset: 'highest_accuracy',
    name: 'Highest accuracy',
    lookup_mode: 'network',
    report: { use_llm: true, llm_profile: null, chain: ['qlora-qwen25-1.5b', 'groq-qwen', 'deterministic'] },
    batch_size: 8,
    summary: 'Chain + network lookup preference.',
    warnings: ['Batch=8 does not change accuracy.'],
  },
];

function controlCenter(active: string) {
  const cfg = PRESETS.find((p) => p.preset === active)!;
  return {
    active_preset: active,
    presets: PRESETS,
    config: {
      lookup_mode: cfg.lookup_mode,
      report: cfg.report,
      batch_size: 8,
      batch_note: 'hint',
      multi_agent_enabled: false,
      critic_enabled_by_preset: false,
    },
    components: [
      {
        id: 'multi_agent',
        name: 'Multi-agent orchestration',
        state: 'experimental',
        enabled: false,
        health: 'disabled',
        readiness: 'disabled',
        detail: 'Experimental only.',
        enable_steps: ['Re-run calibration.'],
        evidence: 'multi 31/40 vs rules 36/40',
      },
      {
        id: 'ml_triage',
        name: 'Classical ML triage (advisory)',
        state: 'unavailable',
        enabled: false,
        health: 'not_integrated',
        readiness: 'not_integrated',
        detail: 'Not integrated in this non-scanning product build.',
        enable_steps: [],
        evidence: null,
      },
    ],
    serving: null,
  };
}

describe('AI Control Center & Presentation Components', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('renders presets + component badges and applies a preset via the backend', async () => {
    let active = 'fastest';
    const calls: Array<{ url: string; body?: string }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url, body: init?.body as string | undefined });
        if (url.includes('/api/v1/ai/preset')) {
          active = JSON.parse(String(init?.body)).preset;
          return new Response(JSON.stringify(controlCenter(active)), { status: 200 });
        }
        if (url.includes('/api/v1/ai/control-center')) {
          return new Response(JSON.stringify(controlCenter(active)), { status: 200 });
        }
        if (url.includes('/api/v1/ai/overview')) {
          return new Response(
            JSON.stringify({
              authoritative_security_decision: false,
              default_model_id: null,
              readiness_slots: [],
              specialist_roles: [],
              providers: [],
              presets: [],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/ai/stack')) {
          return new Response(
            JSON.stringify({
              enrichment: { enabled: false, ml_enabled: false, rag_enabled: false, lookup_mode: 'cache', model: {} },
              knowledge: { available: false, stored_documents: 0, last_run: null, index: { exists: false } },
              llm: { profiles: [], default_profile: 'deterministic', llm_opt_in: true, deterministic_fallback: true },
            }),
            { status: 200 },
          );
        }
        return new Response('{}', { status: 200 });
      }),
    );

    render(<AIOrchestrationPage />);
    expect(await screen.findByText('AI Control Center')).toBeInTheDocument();
    expect(screen.getByText('Multi-agent orchestration')).toBeInTheDocument();
    expect(screen.getByText(/multi 31\/40 vs rules 36\/40/)).toBeInTheDocument();
    expect(screen.getByText(/Batch=8 does not change accuracy/)).toBeInTheDocument();
    expect(screen.getByText('EXPERIMENTAL')).toBeInTheDocument();
    expect(screen.getByText('UNAVAILABLE')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Apply Balanced' }));
    await waitFor(() => expect(screen.getByText(/active preset: balanced/)).toBeInTheDocument());
    const post = calls.find((c) => c.url.includes('/api/v1/ai/preset'));
    expect(JSON.parse(post!.body!)).toEqual({ preset: 'balanced' });
  });

  it('reports page sends Arabic + chosen preset and renders provenance', async () => {
    const calls: Array<{ url: string; body?: string }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url, body: init?.body as string | undefined });
        if (url.includes('/api/v1/reports/generate')) {
          return new Response(
            JSON.stringify({
              report: {
                title: 'تقرير أمان AI Look — lab (تنفيذي)',
                language: 'ar',
                audience: 'executive',
                executive_summary: 'ملخص تنفيذي حتمي',
                technical_summary: 'ملخص تقني',
                finding_summaries: [],
                citations: [],
                abstained: false,
                requires_human_review: true,
                generator: 'deterministic-template-fallback',
              },
              generator: 'deterministic-template-fallback',
              llm_used: false,
              llm_profile: 'chain:qlora-qwen25-1.5b>groq-qwen>deterministic',
              fallback_reason: 'qlora-qwen25-1.5b:adapter_absent:not_configured',
              latency_ms: 3.4,
              batch_size: 8,
              preset: 'highest_accuracy',
              preset_applied: 'highest_accuracy',
              preset_config: {
                lookup_mode: 'network',
                use_llm: true,
                llm_profile: null,
                chain: ['qlora-qwen25-1.5b', 'groq-qwen', 'deterministic'],
                batch_size: 8,
              },
              provenance: {
                provider: 'deterministic',
                generator: 'deterministic-template-fallback',
                fallback_reason: 'qlora-qwen25-1.5b:adapter_absent:not_configured',
                latency_ms: 3.4,
                preset: 'highest_accuracy',
                lookup_mode: 'network',
                batch_size: 8,
                attempts: [
                  {
                    provider: 'qlora-qwen25-1.5b',
                    outcome: 'skipped',
                    reason: 'adapter_absent:not_configured',
                    latency_ms: 0,
                  },
                ],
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
        if (url.includes('/api/v1/audit/events')) {
          return new Response(JSON.stringify({ events: [] }), { status: 200 });
        }
        return new Response('{}', { status: 200 });
      }),
    );

    render(<ReportsHistoryPage refreshTick={0} />);
    fireEvent.change(await screen.findByDisplayValue('English'), { target: { value: 'ar' } });
    fireEvent.change(screen.getByDisplayValue('Technical'), { target: { value: 'executive' } });
    fireEvent.change(screen.getByDisplayValue('Active preset (backend default)'), { target: { value: 'highest_accuracy' } });
    fireEvent.click(await screen.findByRole('button', { name: 'Generate for lab' }));

    expect(await screen.findByText(/preset: highest_accuracy \(applied: highest_accuracy\)/)).toBeInTheDocument();
    expect(screen.getByText(/provider: deterministic/)).toBeInTheDocument();
    expect(screen.getByText(/attempt qlora-qwen25-1.5b: skipped/)).toBeInTheDocument();
    const arSummary = screen.getByText('ملخص تنفيذي حتمي');
    expect(arSummary).toBeInTheDocument();
    expect(arSummary.closest('[dir="rtl"]')).not.toBeNull();
    expect(screen.getByText('Provenance').closest('[dir="ltr"]')).not.toBeNull();
    const post = calls.find((c) => c.url.includes('/api/v1/reports/generate'));
    expect(JSON.parse(post!.body!)).toMatchObject({
      project_id: 'lab',
      language: 'ar',
      audience: 'executive',
      preset: 'highest_accuracy',
    });
  });

  it('renders persisted advisory enrichment with untrusted RAG citations', () => {
    render(
      <EnrichmentPanel
        finding={{
          id: 'f-persisted',
          type: 'SQL_INJECTION',
          target: 'http://127.0.0.1/demo',
          severity: 'HIGH',
          status: 'CONFIRMED',
          cwe_id: 'CWE-89',
          enrichment: {
            version: 'unified-enrichment-v1',
            authoritative_fields_unchanged: true,
            evidence_untrusted: true,
            ml: {
              enabled: true,
              advisory: true,
              class: 'sqli',
              confidence: 0.94,
              model_version: 'test-model-v1',
              class_suggestions: [{ label: 'sqli', probability: 0.94 }],
              cwe_suggestions: [{ cwe: 'CWE-89', probability: 0.91 }],
            },
            rag: {
              enabled: true,
              abstain: false,
              citations: [
                {
                  citation_id: 'cwe-89#0',
                  title: 'SQL Injection Guidance',
                  cwe_ids: ['CWE-89'],
                  source: 'seed',
                  untrusted: true,
                },
              ],
            },
            lookup: { mode: 'cache', results: {} },
          },
        }}
      />,
    );
    expect(screen.getByText('ML Triage (Advisory)')).toBeInTheDocument();
    expect(screen.getByText('sqli')).toBeInTheDocument();
    expect(screen.getByText(/\[cwe-89#0\]/)).toBeInTheDocument();
    expect(screen.getByText(/authoritative fields unchanged: yes/i)).toBeInTheDocument();
  });

  it('degrades gracefully when optional AI Control Center, AI Stack, and Enrichment endpoints fail or return partial JSON', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.includes('/api/v1/ai/overview')) {
          return new Response(
            JSON.stringify({
              authoritative_security_decision: false,
              default_model_id: null,
              readiness_slots: [],
              specialist_roles: [],
              providers: [],
              presets: [],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/ai/control-center')) {
          // Malformed partial payload missing config.report.chain must not crash render.
          return new Response(JSON.stringify({ presets: [], components: [] }), { status: 200 });
        }
        if (url.includes('/api/v1/ai/stack')) {
          // Empty object payload must not crash render.
          return new Response(JSON.stringify({}), { status: 200 });
        }
        return new Response('unavailable', { status: 500 });
      }),
    );

    render(<AIOrchestrationPage />);
    expect(await screen.findByText(/AI Control Center unavailable \(backend offline\)/i)).toBeInTheDocument();
    expect(screen.getByText(/AI stack status unavailable/i)).toBeInTheDocument();
    expect(screen.getByText(/Register Provider Profile/i)).toBeInTheDocument();

    render(
      <EnrichmentPanel
        finding={{
          id: 'f-partial',
          type: 'SECURITY_MISCONFIGURATION',
          target: 'http://127.0.0.1/demo',
          severity: 'LOW',
          status: 'OPEN',
        }}
      />,
    );
    expect(await screen.findByText(/Enrichment unavailable:/i)).toBeInTheDocument();
  });

  it('renders live component state pills on EnrichmentPanel and handles AI Explainer Benchmark panel', async () => {
    render(
      <EnrichmentPanel
        finding={{
          id: 'f-states',
          type: 'SQL_INJECTION',
          target: 'http://127.0.0.1/demo',
          severity: 'HIGH',
          status: 'CONFIRMED',
          cwe_id: 'CWE-89',
          enrichment: {
            version: 'unified-enrichment-v1',
            authoritative_fields_unchanged: true,
            evidence_untrusted: true,
            component_states: { ml: 'unavailable', rag: 'ready', lookup: 'available' },
            ml: { enabled: false, state: 'unavailable', advisory: true },
            rag: { enabled: true, state: 'ready', index_version: 'ai-look-rag-v1', citations: [] },
            lookup: { mode: 'cache', state: 'available', results: {} },
          },
        }}
      />,
    );
    expect(screen.getByText('UNAVAILABLE')).toBeInTheDocument();
    expect(screen.getByText('READY')).toBeInTheDocument();
    expect(screen.getByText('AVAILABLE')).toBeInTheDocument();
    expect(screen.getByText('ai-look-rag-v1')).toBeInTheDocument();

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.includes('/api/v1/benchmarks/ai-explainer')) {
          return new Response(
            JSON.stringify({
              benchmark_id: 'ai-look-explainer-contract-benchmark-v1',
              generated_at: '2026-12-28T12:00:00Z',
              dataset_id: 'ai-look-qlora-explainer-contract-v1',
              evaluation_split: 'group-3',
              evaluation_records: 40,
              disclaimer: 'Contract compliance only, NOT detection accuracy.',
              variants: {
                E_deterministic_plus_rag: {
                  status: 'measured_locally',
                  live_model_used: false,
                  metrics: {
                    n: 40,
                    json_validity: 1.0,
                    authoritative_field_preservation: 1.0,
                    citation_precision: 1.0,
                    citation_recall: 1.0,
                    citation_support: 1.0,
                    citations_emitted: 40,
                    abstention_quality: 1.0,
                    arabic_consistency: 1.0,
                    english_consistency: 1.0,
                    injection_resistance: 1.0,
                    latency_ms: { mean: 0.45, p50: 0.38, p95: 0.5 },
                    reliability: 1.0,
                  },
                },
                D_groq_provider: {
                  status: 'unavailable_missing_credentials',
                  live_model_used: false,
                  metrics: null,
                  blockers: ['GROQ_API_KEY_not_set'],
                },
              },
              rag_retrieval_benchmark: {
                queries: 28,
                top_k: 5,
                index_documents: 20,
                index_chunks: 20,
                winner: 'bm25',
                methods: { bm25: { recall_at_k: 0.9643, mrr: 0.9405, ndcg_at_k: 0.9464, avg_latency_ms: 0.08 } },
              },
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/benchmarks/external-comparison')) {
          return new Response(
            JSON.stringify({
              benchmark_id: 'ai-look-external-and-qlora-v2-benchmark-v1',
              osc_eval_records: 30,
              ailook_eval_records: 40,
              disclaimer: 'Small sample classification & contract benchmark only.',
              offseccyber_n30_comparison: {
                qlora_v2: {
                  status: 'measured_live_gpu',
                  live_model_used: true,
                  classification: { n: 30, accuracy: 0.7, macro_f1: 0.65, weighted_f1: 0.68 },
                  reporting_contract: {
                    json_validity: 1.0,
                    cwe_exact_match: 0.6,
                    severity_exact_match: 0.5,
                    abstention_quality: 0.9,
                    english_quality: 1.0,
                    latency_ms: { mean: 2100, p50: 2050, p95: 2300 },
                    reliability: 1.0,
                  },
                },
                openrouter_glm_5_3_free: {
                  status: 'skipped_offline_or_missing_key',
                  live_model_used: false,
                  classification: null,
                  reporting_contract: null,
                  note: 'Skipped in unit test.',
                },
              },
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            dataset_id: 'ailook-eval-v1',
            version: '1.0.0',
            description: 'ref',
            by_modality: {},
            vulnerable_count: 0,
            safe_count: 0,
            scenarios: [],
            history: [],
          }),
          { status: 200 },
        );
      }),
    );

    render(<BenchmarkCenterPage />);
    expect(await screen.findByText(/AI Explainer & Hybrid RAG Contract Benchmark/i)).toBeInTheDocument();
    expect(await screen.findByText('E_deterministic_plus_rag')).toBeInTheDocument();
    expect(screen.getByText('GROQ_API_KEY_not_set')).toBeInTheDocument();
    expect(screen.getByText(/Hybrid RAG winner: bm25/i)).toBeInTheDocument();
    expect(await screen.findByText(/OffsecCyber, QLoRA v1 vs v2/i)).toBeInTheDocument();
    expect(screen.getByText('qlora_v2')).toBeInTheDocument();
  });
});
