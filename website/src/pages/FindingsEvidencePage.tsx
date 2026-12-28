import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { CandidateItem, FindingItem } from '../lib/types';
import { InspectorDrawer } from '../components/shell/InspectorDrawer';
import { EnrichmentPanel } from '../components/EnrichmentPanel';
import {
  EmptyState,
  ErrorBanner,
  NoticeBanner,
  OriginBadge,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

export function FindingsEvidencePage({ refreshTick }: { refreshTick: number }) {
  const [tab, setTab] = useState<'confirmed' | 'candidates'>('confirmed');
  const [confirmed, setConfirmed] = useState<FindingItem[]>([]);
  const [candidates, setCandidates] = useState<CandidateItem[]>([]);
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [originFilter, setOriginFilter] = useState('ALL');
  const [selected, setSelected] = useState<FindingItem | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [retesting, setRetesting] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await api.findings(true);
      setConfirmed(res.confirmed_findings);
      setCandidates(res.unverified_candidates);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Unable to load findings.');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const filteredConfirmed = useMemo(() => {
    return confirmed.filter((f) => {
      if (severityFilter !== 'ALL' && f.severity.toUpperCase() !== severityFilter) return false;
      if (originFilter !== 'ALL' && f.origin !== originFilter) return false;
      if (query.trim()) {
        const q = query.toLowerCase();
        return (
          f.type.toLowerCase().includes(q) ||
          f.target.toLowerCase().includes(q) ||
          (f.parameter || '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [confirmed, severityFilter, originFilter, query]);

  const filteredCandidates = useMemo(() => {
    if (!query.trim()) return candidates;
    const q = query.toLowerCase();
    return candidates.filter(
      (c) =>
        c.finding_type.toLowerCase().includes(q) ||
        c.target.toLowerCase().includes(q) ||
        (c.parameter || '').toLowerCase().includes(q),
    );
  }, [candidates, query]);

  const handleRetest = async (finding: FindingItem) => {
    if (!finding.project_id) {
      setNotice('Retest requires a live Core DB finding with a project_id.');
      return;
    }
    setRetesting(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.retestFindings({
        project_id: finding.project_id,
        target_url: finding.target,
        scope: { scope_file: 'lab/lab-scope.json', allow_private_ips: true },
        enable_lab_fixtures: false,
        seed_params: {},
      });
      setNotice(`Retest ${res.scan_id}: present=${res.present}, fixed=${res.fixed}, reopened=${res.reopened}, uncertain=${res.uncertain}.`);
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Retest failed.');
    } finally {
      setRetesting(false);
    }
  };

  return (
    <div>
      <SectionHeader
        eyebrow="Core Engine · Authoritative Finding Lifecycle"
        title="Findings & Evidence"
        description="Confirmed Findings are strictly isolated from unverified DetectionCandidates. Live SQLite records and historical Phase 18 Docker artifacts are explicitly badged."
      />

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}
      {notice ? <NoticeBanner tone="cyan">{notice}</NoticeBanner> : null}

      {/* Strict Tab Separation */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1">
          <button
            type="button"
            onClick={() => setTab('confirmed')}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
              tab === 'confirmed'
                ? 'bg-[var(--accent-emerald-soft)] text-[var(--accent-emerald)]'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Confirmed Findings
            <span className="font-mono-num rounded-full bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[10px]">
              {confirmed.length}
            </span>
          </button>
          <button
            type="button"
            onClick={() => setTab('candidates')}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
              tab === 'candidates'
                ? 'bg-[var(--accent-amber-soft)] text-[var(--accent-amber)]'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            Unverified Candidates
            <span className="font-mono-num rounded-full bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[10px]">
              {candidates.length}
            </span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search type, URL, parameter…"
              className="w-56 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] py-1.5 pl-8 pr-3 text-xs text-[var(--text-primary)]"
            />
          </div>
          {tab === 'confirmed' ? (
            <>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
              >
                <option value="ALL">All severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="INFO">INFO</option>
              </select>
              <select
                value={originFilter}
                onChange={(e) => setOriginFilter(e.target.value)}
                className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
              >
                <option value="ALL">All origins</option>
                <option value="LIVE_CORE_DB">LIVE CORE DB</option>
                <option value="ARTIFACT_REPORT">ARTIFACT REPORT</option>
              </select>
            </>
          ) : null}
        </div>
      </div>

      {tab === 'confirmed' ? (
        <TelemetryCard>
          {filteredConfirmed.length ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-2 pr-3">Vulnerability</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Target</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">ML Advisory</th>
                    <th className="py-2">Origin</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {filteredConfirmed.map((f, idx) => (
                    <tr
                      key={f.id || f.fingerprint || idx}
                      onClick={() => setSelected(f)}
                      className="cursor-pointer transition hover:bg-[var(--bg-hover)]/60"
                    >
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-[var(--text-primary)]">{f.type}</div>
                        <div className="font-mono-num text-[10px] text-[var(--text-muted)]">
                          {f.parameter || 'UNKNOWN'} {f.cwe_id ? `· ${f.cwe_id}` : ''}
                        </div>
                      </td>
                      <td className="py-2.5 pr-3"><StatusPill label={f.severity} /></td>
                      <td className="font-mono-num max-w-[300px] truncate py-2.5 pr-3 text-[var(--text-secondary)]">{f.target}</td>
                      <td className="py-2.5 pr-3"><StatusPill label={f.status} /></td>
                      <td className="font-mono-num py-2.5 pr-3 text-[var(--accent-violet)]">
                        {f.ml_class ? `${f.ml_class} ${f.ml_confidence != null ? `${(f.ml_confidence * 100).toFixed(0)}%` : ''}` : '—'}
                      </td>
                      <td className="py-2.5"><OriginBadge origin={f.origin} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title="No matching confirmed findings" description="Adjust filters or execute an authorized assessment." icon={ShieldCheck} />
          )}
        </TelemetryCard>
      ) : (
        <TelemetryCard className="border-[rgba(245,158,11,0.3)]">
          <NoticeBanner tone="amber">
            Unverified candidates have <strong>NOT</strong> passed deterministic proof verification and are never promoted to Confirmed Findings.
          </NoticeBanner>
          {filteredCandidates.length ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-2 pr-3">Candidate Type</th>
                    <th className="py-2 pr-3">Target</th>
                    <th className="py-2 pr-3">Parameter</th>
                    <th className="py-2 pr-3">Outcome</th>
                    <th className="py-2">Origin</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {filteredCandidates.map((c, idx) => (
                    <tr key={idx} className="hover:bg-[var(--bg-hover)]/40">
                      <td className="py-2.5 pr-3 font-medium text-[var(--accent-amber)]">{c.finding_type}</td>
                      <td className="font-mono-num max-w-[280px] truncate py-2.5 pr-3 text-[var(--text-secondary)]">{c.target}</td>
                      <td className="font-mono-num py-2.5 pr-3 text-[var(--text-muted)]">{c.parameter || '—'}</td>
                      <td className="py-2.5 pr-3"><StatusPill label={c.verification_outcome || 'UNVERIFIED'} tone="amber" /></td>
                      <td className="py-2.5"><OriginBadge origin={c.origin} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title="No unverified candidates" description="All screening candidates appear here separately from confirmed findings." icon={ShieldAlert} />
          )}
        </TelemetryCard>
      )}

      <InspectorDrawer
        open={Boolean(selected)}
        title={selected?.type ?? ''}
        subtitle={selected?.target}
        onClose={() => setSelected(null)}
      >
        {selected ? (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill label={selected.severity} />
              <StatusPill label={selected.status} />
              <OriginBadge origin={selected.origin} />
              {selected.artifact_file ? (
                <span className="font-mono-num text-[10px] text-[var(--text-muted)]">{selected.artifact_file}</span>
              ) : null}
            </div>

            <div className="grid grid-cols-2 gap-3 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-3 font-mono-num">
              <div><span className="text-[var(--text-muted)]">Method:</span> {selected.method || 'GET'}</div>
              <div><span className="text-[var(--text-muted)]">Param:</span> {selected.parameter || 'UNKNOWN'}</div>
              <div><span className="text-[var(--text-muted)]">Confidence:</span> {selected.confidence ?? '—'}</div>
              <div><span className="text-[var(--text-muted)]">Risk Score:</span> {selected.risk_score ?? '—'}</div>
            </div>

            {selected.remediation ? (
              <div>
                <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">Remediation</div>
                <p className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-3 text-[var(--text-primary)]">
                  {selected.remediation}
                </p>
              </div>
            ) : null}

            {selected.ai_interpretation ? (
              <div>
                <div className="mb-1 flex items-center gap-2 text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-violet)]">
                  AI Advisory Interpretation (Non-Authoritative)
                </div>
                <p className="rounded-lg border border-[rgba(167,139,250,0.3)] bg-[var(--accent-violet-soft)] p-3 text-[var(--text-primary)]">
                  {selected.ai_interpretation}
                </p>
              </div>
            ) : null}

            <EnrichmentPanel finding={selected} />

            <div>
              <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Structured Redacted Evidence ({(selected.evidence || []).length})
              </div>
              <pre className="font-mono-num max-h-64 overflow-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-[10.5px] text-[var(--text-secondary)]">
                {JSON.stringify(selected.evidence || [], null, 2)}
              </pre>
            </div>

            {selected.origin === 'LIVE_CORE_DB' ? (
              <button
                type="button"
                disabled={retesting}
                onClick={() => void handleRetest(selected)}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-4 py-2 text-xs font-semibold text-[var(--accent-cyan)] disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${retesting ? 'animate-spin' : ''}`} />
                Run Scope-Gated Retest
              </button>
            ) : null}
          </div>
        ) : null}
      </InspectorDrawer>
    </div>
  );
}
