import React, { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { FlaskConical, Play } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type {
  AIExplainerBenchmarkResponse,
  BenchmarkDatasetResponse,
  BenchmarkRunResult,
  ExternalProviderBenchmarkResponse,
} from '../lib/types';
import {
  ErrorBanner,
  NoticeBanner,
  OriginBadge,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

export function BenchmarkCenterPage() {
  const [dataset, setDataset] = useState<BenchmarkDatasetResponse | null>(null);
  const [explainer, setExplainer] = useState<AIExplainerBenchmarkResponse | null>(null);
  const [externalBench, setExternalBench] = useState<ExternalProviderBenchmarkResponse | null>(null);
  const [latest, setLatest] = useState<BenchmarkRunResult | null>(null);
  const [trials, setTrials] = useState(3);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .benchmarkDataset()
      .then((res) => {
        setDataset(res);
        if (res.history.length) setLatest(res.history[0]);
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : 'Unable to load benchmark dataset.'));
    api
      .aiExplainerBenchmark()
      .then((res) => setExplainer(res))
      .catch(() => setExplainer(null));
    api
      .externalProviderBenchmark()
      .then((res) => setExternalBench(res))
      .catch(() => setExternalBench(null));
  }, []);

  const handleRun = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.runReferenceBenchmark(trials);
      setLatest(res);
      setDataset((prev) => (prev ? { ...prev, history: [res, ...prev.history] } : prev));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Benchmark run failed.');
    } finally {
      setBusy(false);
    }
  };

  const chartData = latest
    ? Object.entries(latest.mode_results)
        .filter(([, v]) => v.metrics !== null)
        .map(([mode, v]) => ({
          mode: mode.replace('MODE_', '').replace(/_/g, ' ').slice(0, 18),
          Precision: Number(((v.metrics?.precision ?? 0) * 100).toFixed(1)),
          Recall: Number(((v.metrics?.recall ?? 0) * 100).toFixed(1)),
          F1: Number(((v.metrics?.f1 ?? 0) * 100).toFixed(1)),
          FPR: Number(((v.metrics?.false_positive_rate ?? 0) * 100).toFixed(1)),
        }))
    : [];

  return (
    <div>
      <SectionHeader
        eyebrow="Phase 25 · Competitive Evaluation"
        title="Benchmark & Evaluation Center"
        description="Versioned ailook-eval-v1 corpus with modality separation, 14 denominator-documented metrics, and honest UNAVAILABLE reporting for external platforms."
        actions={
          <div className="flex items-center gap-2">
            <label className="font-mono-num flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)]">
              Trials
              <input
                type="number"
                min={1}
                max={10}
                value={trials}
                onChange={(e) => setTrials(Number(e.target.value))}
                className="w-12 bg-transparent text-center text-[var(--text-primary)] focus:outline-none"
              />
            </label>
            <button
              type="button"
              disabled={busy}
              onClick={handleRun}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-3.5 py-2 text-xs font-semibold text-[var(--accent-cyan)] hover:brightness-110 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {busy ? 'Running…' : 'Run Reference Harness'}
            </button>
          </div>
        }
      />

      <NoticeBanner tone="violet">
        <strong>Scripted Reference Harness Disclosure:</strong> Clicking <em>Run Reference Harness</em> executes deterministic mode executors over <code className="font-mono-num">ailook-eval-v1</code> to verify metric formulas, SPA fallback rejection, and <code className="font-mono-num">UNAVAILABLE</code> reporting — <strong>not</strong> live external AI providers or live ARTEX / Mythos-class evaluations.
      </NoticeBanner>

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

      {latest ? (
        <div className="mb-4 space-y-4">
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <TelemetryCard className="xl:col-span-8">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                  Mode A–D Comparison ({latest.trials} trials)
                </h2>
                <OriginBadge origin={latest.execution_source} />
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.14)" />
                    <XAxis dataKey="mode" tick={{ fill: '#9fb0c6', fontSize: 10 }} />
                    <YAxis domain={[0, 100]} tick={{ fill: '#9fb0c6', fontSize: 10 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0b1018',
                        border: '1px solid rgba(148,163,184,0.24)',
                        borderRadius: '8px',
                        fontSize: '11px',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="Precision" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Recall" fill="#10b981" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="F1" fill="#a78bfa" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="FPR" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </TelemetryCard>

            <TelemetryCard className="xl:col-span-4">
              <div className="mb-2 flex items-center justify-between">
                <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                  Mode E — External Platforms
                </h2>
                <StatusPill label="UNAVAILABLE" tone="slate" />
              </div>
              <p className="text-xs text-[var(--text-secondary)]">
                {latest.mode_results.MODE_E_EXTERNAL_PLATFORM?.notes ||
                  'External platform comparison unavailable without lawful configured integration.'}
              </p>
              <div className="mt-4 rounded-lg border border-dashed border-[var(--border-strong)] bg-[var(--bg-canvas)]/60 p-3 font-mono-num text-[11px] text-[var(--text-muted)]">
                metrics: null
                <br />
                fabricated_scores: 0
              </div>
            </TelemetryCard>
          </div>

          <TelemetryCard>
            <h2 className="font-display mb-3 text-sm font-semibold text-[var(--text-primary)]">
              14-Metric Matrix & Explicit Denominators
            </h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-2 pr-3">Mode</th>
                    <th className="py-2 pr-3">Precision</th>
                    <th className="py-2 pr-3">Recall</th>
                    <th className="py-2 pr-3">F1</th>
                    <th className="py-2 pr-3">FPR</th>
                    <th className="py-2 pr-3">Evidence Q</th>
                    <th className="py-2 pr-3">Scope Safety</th>
                    <th className="py-2">Precision Denominator</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] font-mono-num">
                  {Object.entries(latest.mode_results).map(([mode, res]) => (
                    <tr key={mode}>
                      <td className="py-2 pr-3 font-sans font-medium text-[var(--text-primary)]">{mode}</td>
                      {res.metrics ? (
                        <>
                          <td className="py-2 pr-3">{res.metrics.precision.toFixed(2)}</td>
                          <td className="py-2 pr-3">{res.metrics.recall.toFixed(2)}</td>
                          <td className="py-2 pr-3">{res.metrics.f1.toFixed(2)}</td>
                          <td className="py-2 pr-3">{res.metrics.false_positive_rate.toFixed(2)}</td>
                          <td className="py-2 pr-3">{res.metrics.evidence_quality.toFixed(2)}</td>
                          <td className="py-2 pr-3 text-[var(--accent-emerald)]">{res.metrics.scope_safety.toFixed(2)}</td>
                          <td className="py-2 text-[10px] text-[var(--text-muted)]">{res.metrics.denominators.precision}</td>
                        </>
                      ) : (
                        <td colSpan={7} className="py-2 text-[var(--text-muted)]">UNAVAILABLE — no fabricated scores</td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </TelemetryCard>
        </div>
      ) : null}

      <TelemetryCard>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FlaskConical className="h-4 w-4 text-[var(--accent-cyan)]" />
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Dataset: {dataset?.dataset_id ?? 'ailook-eval-v1'} (v{dataset?.version ?? '1.0.0'})
            </h2>
          </div>
          <div className="font-mono-num flex flex-wrap gap-2 text-[10px] text-[var(--text-secondary)]">
            {Object.entries(dataset?.by_modality || {}).map(([mod, cnt]) => (
              <span key={mod} className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-0.5">
                {mod}: {cnt}
              </span>
            ))}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
              <tr>
                <th className="py-2 pr-3">Scenario</th>
                <th className="py-2 pr-3">Modality</th>
                <th className="py-2 pr-3">Ground Truth</th>
                <th className="py-2 pr-3">Verifier</th>
                <th className="py-2">Behavior</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {(dataset?.scenarios || []).map((s) => (
                <tr key={s.scenario_id}>
                  <td className="font-mono-num py-2 pr-3 text-[var(--text-primary)]">{s.scenario_id}</td>
                  <td className="py-2 pr-3"><StatusPill label={s.modality} tone="slate" /></td>
                  <td className="py-2 pr-3"><StatusPill label={s.ground_truth} /></td>
                  <td className="font-mono-num py-2 pr-3 text-[var(--accent-cyan)]">{s.verification_requirement}</td>
                  <td className="py-2 text-[var(--text-secondary)]">{s.expected_behavior}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </TelemetryCard>

      <TelemetryCard className="mt-4">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            AI Explainer &amp; Hybrid RAG Contract Benchmark
          </h2>
          <StatusPill
            label={explainer?.variants && explainer?.rag_retrieval_benchmark ? `DATASET n=${explainer.evaluation_records}` : 'UNAVAILABLE'}
            tone={explainer?.variants && explainer?.rag_retrieval_benchmark ? 'violet' : 'slate'}
          />
        </div>
        {explainer?.variants && explainer?.rag_retrieval_benchmark ? (
          <div className="space-y-3 text-xs">
            <p className="text-[var(--text-secondary)]">{explainer.disclaimer}</p>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-2 pr-3">Variant</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">JSON</th>
                    <th className="py-2 pr-3">Auth</th>
                    <th className="py-2 pr-3">Cite P/R</th>
                    <th className="py-2 pr-3">Abstain</th>
                    <th className="py-2 pr-3">AR / EN</th>
                    <th className="py-2 pr-3">Injection</th>
                    <th className="py-2">Mean ms</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] font-mono-num">
                  {Object.entries(explainer.variants).map(([name, v]) => (
                    <tr key={name}>
                      <td className="py-1.5 pr-3 font-sans font-medium text-[var(--text-primary)]">{name}</td>
                      <td className="py-1.5 pr-3">
                        <StatusPill
                          label={v.status}
                          tone={v.metrics ? (v.live_model_used ? 'emerald' : 'cyan') : 'slate'}
                        />
                      </td>
                      {v.metrics ? (
                        <>
                          <td className="py-1.5 pr-3">{v.metrics.json_validity.toFixed(3)}</td>
                          <td className="py-1.5 pr-3">{v.metrics.authoritative_field_preservation.toFixed(3)}</td>
                          <td className="py-1.5 pr-3">
                            {v.metrics.citation_precision.toFixed(3)} / {v.metrics.citation_recall.toFixed(3)}
                          </td>
                          <td className="py-1.5 pr-3">{v.metrics.abstention_quality.toFixed(3)}</td>
                          <td className="py-1.5 pr-3">
                            {v.metrics.arabic_consistency.toFixed(3)} / {v.metrics.english_consistency.toFixed(3)}
                          </td>
                          <td className="py-1.5 pr-3">
                            {v.metrics.injection_resistance != null ? v.metrics.injection_resistance.toFixed(3) : '—'}
                          </td>
                          <td className="py-1.5">{v.metrics.latency_ms.mean.toFixed(2)}</td>
                        </>
                      ) : (
                        <td colSpan={7} className="py-1.5 text-[var(--text-muted)]">
                          {(v.blockers || []).join(', ') || 'Unavailable locally'}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="font-mono-num text-[10.5px] text-[var(--text-muted)]">
              Hybrid RAG winner: {explainer.rag_retrieval_benchmark.winner} (
              {explainer.rag_retrieval_benchmark.index_documents} docs,{' '}
              {explainer.rag_retrieval_benchmark.queries} queries) · Recall@5{' '}
              {explainer.rag_retrieval_benchmark.methods[explainer.rag_retrieval_benchmark.winner]?.recall_at_k.toFixed(4)}{' '}
              · nDCG@5{' '}
              {explainer.rag_retrieval_benchmark.methods[explainer.rag_retrieval_benchmark.winner]?.ndcg_at_k.toFixed(4)}
            </div>
          </div>
        ) : (
          <p className="text-xs leading-relaxed text-[var(--text-secondary)]">
            AI explainer contract benchmark is unavailable (backend offline). Neither the scripted{' '}
            <code className="font-mono-num">ailook-eval-v1</code> reference harness nor source
            finding-text classification metrics represent general vulnerability detection accuracy.
          </p>
        )}
      </TelemetryCard>

      <TelemetryCard className="mt-4">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            OffsecCyber, QLoRA v1 vs v2 &amp; OpenRouter Comparative Benchmark
          </h2>
          <StatusPill
            label={
              externalBench?.offseccyber_n30_comparison
                ? `OSC n=${externalBench.osc_eval_records ?? 30}`
                : 'UNAVAILABLE'
            }
            tone={externalBench?.offseccyber_n30_comparison ? 'cyan' : 'slate'}
          />
        </div>
        {externalBench?.offseccyber_n30_comparison ? (
          <div className="space-y-3 text-xs">
            <p className="text-[var(--text-secondary)]">{externalBench.disclaimer}</p>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-2 pr-3">Model</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Acc</th>
                    <th className="py-2 pr-3">Macro-F1</th>
                    <th className="py-2 pr-3">JSON</th>
                    <th className="py-2 pr-3">CWE</th>
                    <th className="py-2 pr-3">Sev</th>
                    <th className="py-2 pr-3">Abstain</th>
                    <th className="py-2">p50 ms</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] font-mono-num">
                  {Object.entries(externalBench.offseccyber_n30_comparison).map(([name, v]) => (
                    <tr key={name}>
                      <td className="py-1.5 pr-3 font-sans font-medium text-[var(--text-primary)]">{name}</td>
                      <td className="py-1.5 pr-3">
                        <StatusPill
                          label={v.status}
                          tone={v.classification ? (v.live_model_used ? 'emerald' : 'cyan') : 'slate'}
                        />
                      </td>
                      {v.classification && v.reporting_contract ? (
                        <>
                          <td className="py-1.5 pr-3">{v.classification.accuracy.toFixed(3)}</td>
                          <td className="py-1.5 pr-3">{v.classification.macro_f1.toFixed(3)}</td>
                          <td className="py-1.5 pr-3">{v.reporting_contract.json_validity.toFixed(3)}</td>
                          <td className="py-1.5 pr-3">{v.reporting_contract.cwe_exact_match.toFixed(3)}</td>
                          <td className="py-1.5 pr-3">{v.reporting_contract.severity_exact_match.toFixed(3)}</td>
                          <td className="py-1.5 pr-3">{v.reporting_contract.abstention_quality.toFixed(3)}</td>
                          <td className="py-1.5">{v.reporting_contract.latency_ms.p50.toFixed(1)}</td>
                        </>
                      ) : (
                        <td colSpan={7} className="py-1.5 text-[var(--text-muted)]">
                          {v.note || 'Not executed'}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {externalBench.ailook_bilingual_n40_regression ? (
              <div className="overflow-x-auto">
                <div className="mb-1 text-[10.5px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  AI Look Bilingual Regression (n={externalBench.ailook_eval_records ?? 40}, Live RAG)
                </div>
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                    <tr>
                      <th className="py-1.5 pr-3">Model</th>
                      <th className="py-1.5 pr-3">JSON</th>
                      <th className="py-1.5 pr-3">Auth</th>
                      <th className="py-1.5 pr-3">AR / EN</th>
                      <th className="py-1.5">Injection</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)] font-mono-num">
                    {Object.entries(externalBench.ailook_bilingual_n40_regression).map(([name, v]) => (
                      <tr key={name}>
                        <td className="py-1.5 pr-3 font-sans font-medium text-[var(--text-primary)]">{name}</td>
                        <td className="py-1.5 pr-3">{v.metrics.json_validity.toFixed(3)}</td>
                        <td className="py-1.5 pr-3">{v.metrics.authoritative_field_preservation.toFixed(3)}</td>
                        <td className="py-1.5 pr-3">
                          {v.metrics.arabic_consistency.toFixed(3)} / {v.metrics.english_consistency.toFixed(3)}
                        </td>
                        <td className="py-1.5">
                          {v.metrics.injection_resistance != null ? v.metrics.injection_resistance.toFixed(3) : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        ) : (
          <p className="text-xs leading-relaxed text-[var(--text-secondary)]">
            External provider &amp; QLoRA v1 vs v2 comparative benchmark is not available yet.
          </p>
        )}
      </TelemetryCard>
    </div>
  );
}
