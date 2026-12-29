import React, { useEffect, useState } from 'react';
import { api, ApiError } from '../lib/api';
import type { FindingEnrichment, FindingItem } from '../lib/types';
import { NoticeBanner, StatusPill } from './ui/Primitives';

/**
 * Advisory ML/RAG/lookup enrichment panel. Deterministic verification remains
 * the sole authority; everything rendered here is advisory/untrusted.
 */
function advisoryTone(state?: string): 'emerald' | 'cyan' | 'amber' | 'slate' | 'violet' | 'crimson' {
  switch ((state || '').toLowerCase()) {
    case 'ready':
      return 'emerald';
    case 'available':
      return 'cyan';
    case 'experimental':
      return 'amber';
    case 'failed':
      return 'crimson';
    case 'disabled':
    case 'unavailable':
    default:
      return 'slate';
  }
}

export function EnrichmentPanel({ finding }: { finding: FindingItem }) {
  const [enrichment, setEnrichment] = useState<FindingEnrichment | null>(
    finding.enrichment && Object.keys(finding.enrichment).length ? finding.enrichment : null,
  );
  const [unavailableReason, setUnavailableReason] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const initial =
      finding.enrichment && Object.keys(finding.enrichment).length ? finding.enrichment : null;
    setEnrichment(initial);
    setUnavailableReason(null);
    setError(null);
    const id = finding.id || finding.fingerprint;
    if (!id || initial) return;
    let cancelled = false;
    setLoading(true);
    api
      .findingEnrichment(id)
      .then((res) => {
        if (cancelled) return;
        if (res.enrichment && Object.keys(res.enrichment).length) {
          setEnrichment(res.enrichment);
        } else {
          setEnrichment(null);
          setUnavailableReason(res.reason || 'advisory_enrichment_pipeline_not_integrated');
        }
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof ApiError ? e.message : 'Enrichment unavailable.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [finding]);

  if (loading) {
    return <NoticeBanner tone="violet">Loading advisory ML/RAG enrichment status…</NoticeBanner>;
  }
  if (error) {
    return <NoticeBanner tone="amber">Enrichment unavailable: {error}</NoticeBanner>;
  }
  if (!enrichment) {
    return (
      <NoticeBanner tone="amber">
        No advisory ML/RAG/lookup enrichment is stored for this finding. Deterministic verification
        remains authoritative; the advisory enrichment pipeline is not integrated in this build
        {unavailableReason ? ` (${unavailableReason})` : ''}.
      </NoticeBanner>
    );
  }

  const ml = enrichment.ml;
  const citations = enrichment.rag?.citations || [];
  const lookup = enrichment.lookup?.results || {};

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-3">
        <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
          Enrichment provenance
        </div>
        <div className="font-mono-num grid grid-cols-1 gap-1 text-[10.5px] text-[var(--text-secondary)] sm:grid-cols-2">
          <div>version: {enrichment.version || '—'}</div>
          <div>enriched_at: {enrichment.enriched_at || '—'}</div>
          <div>source_path: {enrichment.source_path || '—'}</div>
          <div>latency: {enrichment.latency_ms != null ? `${enrichment.latency_ms} ms` : '—'}</div>
          <div>rag latency: {enrichment.rag?.latency_ms != null ? `${enrichment.rag.latency_ms} ms` : '—'}</div>
          <div>lookup mode: {enrichment.lookup?.mode || '—'}</div>
          <div>
            authoritative fields unchanged:{' '}
            {enrichment.authoritative_fields_unchanged == null
              ? '—'
              : enrichment.authoritative_fields_unchanged
                ? 'yes'
                : 'NO'}
          </div>
          <div>evidence untrusted: {enrichment.evidence_untrusted ? 'yes' : '—'}</div>
        </div>
        {enrichment.rag?.authority_order?.length ? (
          <div className="font-mono-num mt-1.5 text-[10.5px] text-[var(--text-muted)]">
            authority order: {enrichment.rag.authority_order.join(' > ')}
          </div>
        ) : null}
        {enrichment.citation_filter ? (
          <div className="mt-1.5 text-[10.5px] text-[var(--text-secondary)]">
            Citation CWE filter dropped {(enrichment.citation_filter.dropped || []).length} citation(s)
            {(enrichment.citation_filter.dropped || []).length
              ? `: ${(enrichment.citation_filter.dropped || [])
                  .slice(0, 12)
                  .map((d) => `${d.citation_id || '?'} (${d.reason || 'dropped'})`)
                  .join(', ')}${
                  (enrichment.citation_filter.dropped || []).length > 12
                    ? `, +${enrichment.citation_filter.dropped.length - 12} more`
                    : ''
                }`
              : '.'}
          </div>
        ) : null}
      </div>

      <div className="rounded-lg border border-[rgba(167,139,250,0.3)] bg-[var(--accent-violet-soft)] p-3">
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-violet)]">
            ML Triage (Advisory)
          </span>
          <StatusPill label="ADVISORY" tone="violet" />
          {ml?.state || enrichment.component_states?.ml ? (
            <StatusPill
              label={String(ml?.state || enrichment.component_states?.ml).toUpperCase()}
              tone={advisoryTone(ml?.state || enrichment.component_states?.ml)}
            />
          ) : null}
          {ml?.model_version ? (
            <span className="font-mono-num text-[10px] text-[var(--text-muted)]">{ml.model_version}</span>
          ) : null}
        </div>
        {ml?.enabled && ml.class ? (
          <div className="space-y-1 text-[var(--text-primary)]">
            <div>
              Class: <strong>{ml.class}</strong>
              {ml.confidence != null ? ` · ${(ml.confidence * 100).toFixed(1)}%` : ''}
              {ml.false_positive_risk != null
                ? ` · FP risk ${(ml.false_positive_risk * 100).toFixed(1)}% (experimental)`
                : ''}
            </div>
            {ml.class_suggestions?.length ? (
              <div className="font-mono-num text-[10.5px] text-[var(--text-secondary)]">
                Top classes:{' '}
                {ml.class_suggestions
                  .slice(0, 3)
                  .map((s) => `${s.label} ${(s.probability * 100).toFixed(1)}%`)
                  .join(' · ')}
              </div>
            ) : null}
            {ml.cwe_suggestions?.length ? (
              <div className="font-mono-num text-[10.5px] text-[var(--text-secondary)]">
                CWE suggestions:{' '}
                {ml.cwe_suggestions
                  .slice(0, 3)
                  .map((s) => `${s.cwe} ${(s.probability * 100).toFixed(1)}%`)
                  .join(' · ')}
              </div>
            ) : null}
            {enrichment.priority ? (
              <div className="text-[10.5px] text-[var(--text-secondary)]">
                Priority: {enrichment.priority.score ?? '—'}
                {enrichment.priority.reasons?.length
                  ? ` (${enrichment.priority.reasons.join('; ')})`
                  : ''}
              </div>
            ) : null}
          </div>
        ) : (
          <div className="text-[var(--text-secondary)]">ML model unavailable or disabled for this finding.</div>
        )}
      </div>

      <div className="rounded-lg border border-[rgba(167,139,250,0.3)] bg-[var(--accent-violet-soft)] p-3">
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-violet)]">
            RAG Citations (Untrusted Retrieved Text)
          </span>
          {enrichment.rag?.state || enrichment.component_states?.rag ? (
            <StatusPill
              label={String(enrichment.rag?.state || enrichment.component_states?.rag).toUpperCase()}
              tone={advisoryTone(enrichment.rag?.state || enrichment.component_states?.rag)}
            />
          ) : null}
          {enrichment.rag?.index_version ? (
            <span className="font-mono-num text-[10px] text-[var(--text-muted)]">
              {enrichment.rag.index_version}
            </span>
          ) : null}
        </div>
        {citations.length ? (
          <ul className="space-y-2">
            {citations.map((c) => (
              <li key={c.citation_id} className="text-[var(--text-primary)]">
                <span className="font-mono-num text-[10.5px] text-[var(--accent-violet)]">
                  [{c.citation_id}]
                </span>{' '}
                {c.title || c.doc_id}
                {c.source ? <span className="text-[var(--text-muted)]"> · {c.source}</span> : null}
                {c.injection_flags?.length ? (
                  <span className="text-[var(--accent-amber)]">
                    {' '}
                    · injection flags: {c.injection_flags.join(', ')}
                  </span>
                ) : null}
                <div className="font-mono-num mt-0.5 text-[10px] text-[var(--text-muted)]">
                  chunk CWE: {c.cwe_ids?.length ? c.cwe_ids.join(', ') : 'none (dropped by CWE filter in reports)'}
                  {finding.cwe_id
                    ? ` · finding CWE: ${finding.cwe_id} · ${
                        c.cwe_ids?.includes(finding.cwe_id) ? 'match' : 'no match'
                      }`
                    : ''}
                  {c.score != null ? ` · score ${c.score}` : ''}
                  {c.license ? ` · license ${c.license}` : ''}
                  {c.matched_queries?.length
                    ? ` · matched: ${c.matched_queries.map((m) => `${m.origin}#${m.rank}`).join(', ')}`
                    : ''}
                </div>
                {c.text ? (
                  <p className="mt-1 text-[11px] leading-relaxed text-[var(--text-secondary)]">
                    {c.text.slice(0, 360)}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <div className="text-[var(--text-secondary)]">
            {enrichment.rag?.abstain
              ? 'RAG abstained: no citation passed retrieval for this finding.'
              : 'No RAG citations recorded.'}
          </div>
        )}
      </div>

      <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-3">
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Authoritative Lookup ({enrichment.lookup?.mode || 'cache'})
          </span>
          {enrichment.lookup?.state || enrichment.component_states?.lookup ? (
            <StatusPill
              label={String(enrichment.lookup?.state || enrichment.component_states?.lookup).toUpperCase()}
              tone={advisoryTone(enrichment.lookup?.state || enrichment.component_states?.lookup)}
            />
          ) : null}
        </div>
        {Object.keys(lookup).length ? (
          <ul className="space-y-1">
            {Object.entries(lookup).map(([name, res]) => (
              <li key={name} className="text-[var(--text-secondary)]">
                <span className="font-mono-num uppercase">{name}</span> {res.identifier || ''}:{' '}
                {res.available ? (
                  <span className="text-[var(--accent-emerald)]">
                    available
                    {res.provenance?.cache_status ? ` (${res.provenance.cache_status})` : ''}
                  </span>
                ) : (
                  <span className="text-[var(--accent-amber)]">
                    unavailable{res.reason ? ` — ${res.reason}` : ''}
                  </span>
                )}
                {res.provenance ? (
                  <span className="font-mono-num text-[10px] text-[var(--text-muted)]">
                    {res.provenance.authoritative != null
                      ? ` · authoritative=${String(res.provenance.authoritative)}`
                      : ''}
                    {res.provenance.fetched_at ? ` · fetched ${res.provenance.fetched_at}` : ''}
                    {res.provenance.license ? ` · ${res.provenance.license}` : ''}
                    {res.provenance.source_url ? ` · ${res.provenance.source_url}` : ''}
                  </span>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <div className="text-[var(--text-secondary)]">
            No authoritative identifiers on this finding to look up.
          </div>
        )}
        {enrichment.injection_flags?.length ? (
          <div className="mt-2 text-[var(--accent-amber)]">
            Evidence prompt-injection flags: {enrichment.injection_flags.join(', ')} (treated as data, never
            instructions)
          </div>
        ) : null}
      </div>
    </div>
  );
}
