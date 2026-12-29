import React, { useCallback, useEffect, useState } from 'react';
import { Download, FileSpreadsheet, History } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { AIPresetId, GeneratedReportResponse, MissionEventItem } from '../lib/types';
import {
  EmptyState,
  ErrorBanner,
  OriginBadge,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

export function ReportsHistoryPage({ refreshTick }: { refreshTick: number }) {
  const [dbScans, setDbScans] = useState<
    Array<{ scan_id: string; project_id: string; scan_date: string; findings_count: number; origin: string }>
  >([]);
  const [artifacts, setArtifacts] = useState<
    Array<{ name: string; relative_path: string; format: string; size_bytes: number; origin: string }>
  >([]);
  const [events, setEvents] = useState<MissionEventItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [language, setLanguage] = useState<'en' | 'ar'>('en');
  const [audience, setAudience] = useState<'technical' | 'executive'>('technical');
  const [preset, setPreset] = useState<'' | AIPresetId>('');
  const [llmProfile, setLlmProfile] = useState<string>('');
  const [generated, setGenerated] = useState<GeneratedReportResponse | null>(null);
  const [generating, setGenerating] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [rep, ev] = await Promise.all([api.reports(), api.auditEvents(100)]);
      setDbScans(rep.db_scans);
      setArtifacts(rep.artifact_files);
      setEvents(ev.events);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Unable to load reports and audit history.');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const uniqueProjects = Array.from(new Set(dbScans.map((s) => s.project_id)));

  return (
    <div>
      <SectionHeader
        eyebrow="Reporting & Auditability"
        title="Reports & History"
        description="Export live Core DB projects to JSON, CSV, SARIF 2.1.0, or HTML, generate bilingual deterministic reports with provenance, inspect historical Phase 18 artifacts, and audit mission events."
      />

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <TelemetryCard className="xl:col-span-6">
          <h2 className="font-display mb-3 text-sm font-semibold text-[var(--text-primary)]">
            Live Core DB Scans & Export ({dbScans.length})
          </h2>
          {uniqueProjects.length ? (
            <div className="mb-3 flex flex-wrap gap-2">
              {uniqueProjects.map((pid) => (
                <div key={pid} className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 px-2.5 py-1.5 text-xs">
                  <span className="font-mono-num text-[var(--text-primary)]">{pid}:</span>
                  {(['json', 'csv', 'sarif', 'html'] as const).map((fmt) => (
                    <a
                      key={fmt}
                      href={`/api/v1/reports/export/${encodeURIComponent(pid)}?format=${fmt}`}
                      className="inline-flex items-center gap-1 rounded border border-[var(--border-strong)] px-1.5 py-0.5 font-mono-num text-[10px] uppercase text-[var(--accent-cyan)] hover:bg-[var(--accent-cyan-soft)]"
                    >
                      <Download className="h-2.5 w-2.5" />
                      {fmt}
                    </a>
                  ))}
                </div>
              ))}
            </div>
          ) : null}
          {dbScans.length ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-2 pr-3">Scan ID</th>
                    <th className="py-2 pr-3">Project</th>
                    <th className="py-2 pr-3">Findings</th>
                    <th className="py-2">Origin</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {dbScans.map((s) => (
                    <tr key={s.scan_id}>
                      <td className="font-mono-num py-2 pr-3 text-[var(--text-primary)]">{s.scan_id}</td>
                      <td className="py-2 pr-3 text-[var(--text-secondary)]">{s.project_id}</td>
                      <td className="font-mono-num py-2 pr-3">{s.findings_count}</td>
                      <td className="py-2"><OriginBadge origin={s.origin} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title="No live DB scans yet" description="Run an authorized assessment to export live JSON, CSV, or SARIF 2.1.0 reports." icon={FileSpreadsheet} />
          )}
        </TelemetryCard>

        <TelemetryCard className="xl:col-span-6">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Historical Phase 18 Artifacts ({artifacts.length})
            </h2>
            <OriginBadge origin="ARTIFACT_REPORT" />
          </div>
          {artifacts.length ? (
            <div className="max-h-72 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-2 pr-3">File</th>
                    <th className="py-2 pr-3">Format</th>
                    <th className="py-2 text-right">Size</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] font-mono-num">
                  {artifacts.map((a) => (
                    <tr key={a.name}>
                      <td className="py-1.5 pr-3 text-[var(--text-primary)]">{a.name}</td>
                      <td className="py-1.5 pr-3"><StatusPill label={a.format} tone="cyan" /></td>
                      <td className="py-1.5 text-right text-[var(--text-muted)]">{(a.size_bytes / 1024).toFixed(1)} KB</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-8 text-center text-xs text-[var(--text-muted)]">No files detected under artifacts/phase18/.</div>
          )}
        </TelemetryCard>
      </div>

      <TelemetryCard className="mt-4">
        <h2 className="font-display mb-3 text-sm font-semibold text-[var(--text-primary)]">
          Generate Bilingual Deterministic Report &amp; Provenance
        </h2>
        <div className="mb-3 flex flex-wrap items-center gap-2 text-xs">
          <select
            value={language}
            onChange={(e) => setLanguage(e.target.value as 'en' | 'ar')}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[var(--text-primary)]"
          >
            <option value="en">English</option>
            <option value="ar">العربية</option>
          </select>
          <select
            value={audience}
            onChange={(e) => setAudience(e.target.value as 'technical' | 'executive')}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[var(--text-primary)]"
          >
            <option value="technical">Technical</option>
            <option value="executive">Executive</option>
          </select>
          <label className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
            AI preset
            <select
              value={preset}
              onChange={(e) => setPreset(e.target.value as '' | AIPresetId)}
              className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[var(--text-primary)]"
            >
              <option value="">Active preset (backend default)</option>
              <option value="fastest">Fastest — deterministic, cache lookup</option>
              <option value="balanced">Balanced — QLoRA → Groq → deterministic, cache</option>
              <option value="highest_accuracy">Highest accuracy — chain + network lookup</option>
            </select>
          </label>
          <label className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
            Provider override
            <select
              value={llmProfile}
              onChange={(e) => setLlmProfile(e.target.value)}
              disabled={preset !== ''}
              className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[var(--text-primary)] disabled:opacity-50"
            >
              <option value="">Default preset chain</option>
              <option value="qlora-qwen25-1.5b">Local QLoRA (Qwen2.5-1.5B)</option>
              <option value="openrouter-glm-5.3-free">OpenRouter GLM 5.3 Free (opt-in)</option>
              <option value="groq-qwen">Groq Qwen (opt-in)</option>
            </select>
          </label>
          <span className="text-[var(--text-muted)]">
            A chosen preset updates the backend runtime preference; hybrid RAG + CWE citation filter run on every report, with deterministic EN/AR fallback when no LLM is ready.
          </span>
          {uniqueProjects.map((pid) => (
            <button
              key={pid}
              type="button"
              disabled={generating === pid}
              onClick={async () => {
                setGenerating(pid);
                setError(null);
                try {
                  setGenerated(
                    await api.generateReport({
                      project_id: pid,
                      language,
                      audience,
                      use_llm: preset ? null : llmProfile ? true : null,
                      llm_profile: preset ? null : llmProfile || null,
                      preset: preset || null,
                    }),
                  );
                } catch (e) {
                  setError(e instanceof ApiError ? e.message : 'Report generation failed.');
                } finally {
                  setGenerating(null);
                }
              }}
              className="rounded-lg border border-[rgba(167,139,250,0.4)] bg-[var(--accent-violet-soft)] px-3 py-1.5 font-semibold text-[var(--accent-violet)] disabled:opacity-50"
            >
              {generating === pid ? 'Generating…' : `Generate for ${pid}`}
            </button>
          ))}
          {!uniqueProjects.length ? (
            <span className="text-[var(--text-muted)]">No live projects in Core DB yet.</span>
          ) : null}
        </div>
        {generated ? (
          <div className="space-y-2 text-xs" dir={generated.report.language === 'ar' ? 'rtl' : 'ltr'}>
            <div className="flex flex-wrap gap-2">
              <StatusPill label={generated.llm_used ? `LLM ${generated.llm_profile || ''}` : 'DETERMINISTIC'} tone="violet" />
              {generated.report.abstained ? <StatusPill label="ABSTAINED" tone="amber" /> : null}
              {generated.report.requires_human_review ? <StatusPill label="HUMAN REVIEW" tone="amber" /> : null}
            </div>
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-3" dir="ltr">
              <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Provenance
              </div>
              <div className="font-mono-num grid grid-cols-1 gap-1 text-[10.5px] text-[var(--text-secondary)] sm:grid-cols-2">
                <div>
                  preset: {generated.preset || '—'}
                  {generated.preset_applied ? ` (applied: ${generated.preset_applied})` : ' (active default)'}
                </div>
                <div>provider: {generated.provenance?.provider || (generated.llm_used ? generated.llm_profile || 'llm' : 'deterministic')}</div>
                <div>generator: {generated.generator || generated.provenance?.generator || '—'}</div>
                <div>latency: {generated.latency_ms ?? generated.provenance?.latency_ms ?? '—'} ms</div>
                <div>lookup: {generated.preset_config?.lookup_mode || generated.provenance?.lookup_mode || '—'}</div>
                <div>
                  batch_size: {generated.preset_config?.batch_size ?? generated.batch_size ?? generated.provenance?.batch_size ?? '—'} (serving hint)
                </div>
                <div>chain: {(generated.preset_config?.chain || []).join(' -> ') || '—'}</div>
                <div>fallback: {generated.fallback_reason || generated.provenance?.fallback_reason || 'none'}</div>
              </div>
              {generated.provenance?.attempts?.length ? (
                <div className="font-mono-num mt-2 space-y-0.5 text-[10.5px] text-[var(--text-muted)]">
                  {generated.provenance.attempts.map((a, i) => (
                    <div key={`${a.provider}-${i}`}>
                      attempt {a.provider}: {a.outcome}
                      {a.reason ? ` (${a.reason})` : ''}
                      {a.latency_ms != null ? ` · ${a.latency_ms} ms` : ''}
                    </div>
                  ))}
                </div>
              ) : null}
              <div className="mt-2 text-[10.5px] text-[var(--text-secondary)]">
                Citation CWE filter dropped {(generated.citation_filter?.dropped || []).length} citation(s)
                {(generated.citation_filter?.dropped || []).length
                  ? `: ${(generated.citation_filter?.dropped || [])
                      .slice(0, 12)
                      .map((d) => `${d.citation_id || '?'} (${d.reason || 'dropped'})`)
                      .join(', ')}${
                      (generated.citation_filter?.dropped || []).length > 12
                        ? `, +${(generated.citation_filter?.dropped || []).length - 12} more in the API response`
                        : ''
                    }`
                  : ' — no citations evaluated in deterministic mode.'}
              </div>
              {generated.validation_error ? (
                <div className="mt-1 text-[10.5px] text-[var(--accent-amber)]">
                  validation_error: {generated.validation_error}
                </div>
              ) : null}
            </div>
            <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">{generated.report.title}</h3>
            <p className="text-[var(--text-secondary)]">{generated.report.executive_summary}</p>
            <p className="text-[var(--text-secondary)]">{generated.report.technical_summary}</p>
            {(generated.report.finding_summaries || []).map((f) => (
              <div key={f.finding_id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-3">
                <div className="font-medium text-[var(--text-primary)]">
                  {f.title} · {f.status} · {f.severity}
                  {f.cwe_id ? ` · ${f.cwe_id}` : ''}
                </div>
                <p className="mt-1 text-[var(--text-secondary)]">{f.explanation}</p>
                {(f.citations || []).length ? (
                  <div className="font-mono-num mt-1 text-[10px] text-[var(--accent-violet)]">
                    citations: {(f.citations || []).join(', ')}
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        ) : (
          <div className="text-xs text-[var(--text-muted)]">
            Deterministic Arabic/English reports are always available without external network calls.
            Authoritative finding fields (status, severity, CWE, CVSS) are never modified.
          </div>
        )}
      </TelemetryCard>

      <TelemetryCard className="mt-4">
        <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
          <History className="h-4 w-4 text-[var(--accent-cyan)]" />
          Append-Only Mission Audit Ledger ({events.length})
        </div>
        {events.length ? (
          <div className="max-h-72 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                <tr>
                  <th className="py-2 pr-3">Time (UTC)</th>
                  <th className="py-2 pr-3">Mission</th>
                  <th className="py-2 pr-3">Event</th>
                  <th className="py-2 pr-3">Actor</th>
                  <th className="py-2">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {events.map((ev) => (
                  <tr key={ev.event_id}>
                    <td className="font-mono-num whitespace-nowrap py-1.5 pr-3 text-[10.5px] text-[var(--text-muted)]">
                      {ev.timestamp.slice(0, 19).replace('T', ' ')}
                    </td>
                    <td className="font-mono-num py-1.5 pr-3 text-[11px] text-[var(--text-secondary)]">{ev.mission_id}</td>
                    <td className="font-mono-num py-1.5 pr-3 text-[10.5px] text-[var(--accent-cyan)]">{ev.event_type}</td>
                    <td className="font-mono-num py-1.5 pr-3 text-[10.5px] text-[var(--text-muted)]">{ev.actor}</td>
                    <td className="py-1.5 text-[var(--text-primary)]">{ev.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-8 text-center text-xs text-[var(--text-muted)]">No mission audit events recorded yet.</div>
        )}
      </TelemetryCard>
    </div>
  );
}
