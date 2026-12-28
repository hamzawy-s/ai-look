import React, { useCallback, useEffect, useState } from 'react';
import { BrainCircuit, Lock, Play, Plus, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type {
  AIComponentState,
  AIControlCenterResponse,
  AIOverviewResponse,
  AIPresetId,
  AIStackStatus,
} from '../lib/types';
import {
  ErrorBanner,
  NoticeBanner,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

function isValidAIStack(value: unknown): value is AIStackStatus {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  const llm = v.llm as Record<string, unknown> | undefined;
  return Boolean(
    v.enrichment &&
      typeof v.enrichment === 'object' &&
      v.knowledge &&
      typeof v.knowledge === 'object' &&
      llm &&
      typeof llm === 'object' &&
      Array.isArray(llm.profiles),
  );
}

function isValidControlCenter(value: unknown): value is AIControlCenterResponse {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  const cfg = v.config as Record<string, unknown> | undefined;
  const rep = cfg?.report as Record<string, unknown> | undefined;
  return Boolean(
    typeof v.active_preset === 'string' &&
      Array.isArray(v.presets) &&
      Array.isArray(v.components) &&
      rep &&
      Array.isArray(rep.chain),
  );
}

export function AIOrchestrationPage() {
  const [data, setData] = useState<AIOverviewResponse | null>(null);
  const [stack, setStack] = useState<AIStackStatus | null>(null);
  const [control, setControl] = useState<AIControlCenterResponse | null>(null);
  const [presetBusy, setPresetBusy] = useState<AIPresetId | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [presetId, setPresetId] = useState('ollama');
  const [modelId, setModelId] = useState('local-ollama-1');
  const [modelIdentifier, setModelIdentifier] = useState('llama3.2');
  const [endpoint, setEndpoint] = useState('http://127.0.0.1:11434');
  const [apiKey, setApiKey] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api.aiOverview();
      setData(res);
      try {
        const st = await api.aiStack();
        setStack(isValidAIStack(st) ? st : null);
      } catch {
        setStack(null);
      }
      try {
        const cc = await api.aiControlCenter();
        setControl(isValidControlCenter(cc) ? cc : null);
      } catch {
        setControl(null);
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Unable to load AI orchestration state.');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleApplyPreset = async (preset: AIPresetId) => {
    setPresetBusy(preset);
    setError(null);
    setNotice(null);
    try {
      const res = await api.applyAIPreset(preset);
      setControl(isValidControlCenter(res) ? res : null);
      setNotice(
        `Preset "${preset}" applied at runtime: lookup=${res.config.lookup_mode}, ` +
          `report chain=${res.config.report.chain.join(' -> ')}, batch=${res.config.batch_size}. ` +
          'Multi-agent/critic remain experimental and disabled.',
      );
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to apply preset.');
    } finally {
      setPresetBusy(null);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyId('register');
    setError(null);
    setNotice(null);
    try {
      await api.registerProvider({
        model_id: modelId.trim(),
        preset_id: presetId || null,
        endpoint: endpoint.trim() || undefined,
        model_identifier: modelIdentifier.trim(),
        api_key: apiKey || null,
      });
      setApiKey(''); // Immediately wipe from memory; never persisted in browser storage.
      setNotice(`Registered "${modelId}" in encrypted backend store. Connection test is required before enabling.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to register provider.');
    } finally {
      setBusyId(null);
    }
  };

  const handleTest = async (id: string) => {
    setBusyId(id);
    setError(null);
    setNotice(null);
    try {
      const res = await api.testProvider(id);
      if (res.ok) {
        setNotice(`Connection test passed for ${id}.`);
      } else {
        setError(`Connection test failed for ${id}: ${res.message}`);
      }
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Connection test failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggle = async (id: string, enabled: boolean) => {
    setBusyId(id);
    setError(null);
    try {
      await api.toggleProvider(id, enabled, false);
      setNotice(`Provider ${id} ${enabled ? 'enabled' : 'disabled'}.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Toggle rejected.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div>
      <SectionHeader
        eyebrow="Phases 8 & 24 · Multi-Model Orchestration"
        title="AI Intelligence & Model Orchestration"
        description="Provider-agnostic routing across 7 specialist agent roles with an independent Critic model. Credentials stay encrypted on the backend and are never echoed to the browser."
      />

      <NoticeBanner tone="violet">
        <strong>Non-authoritative invariant enforced:</strong>{' '}
        <code className="font-mono-num">authoritative_security_decision = false</code> is hardcoded in the orchestrator. Models may propose hypotheses and critique evidence — only deterministic verifiers confirm findings.
      </NoticeBanner>

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}
      {notice ? <NoticeBanner tone="emerald">{notice}</NoticeBanner> : null}

      {/* AI Control Center: runtime presets + honest component states */}
      <TelemetryCard className="mb-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            AI Control Center
          </h2>
          {control ? (
            <span className="font-mono-num text-[10px] text-[var(--text-muted)]">
              active preset: {control.active_preset} · lookup: {control.config.lookup_mode} · report:{' '}
              {control.config.report.chain.join(' -> ')} · batch: {control.config.batch_size} (serving
              hint, no accuracy effect)
            </span>
          ) : (
            <span className="font-mono-num text-[10px] text-[var(--text-muted)]">control center unavailable</span>
          )}
        </div>
        {control ? (
          <>
            <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-3">
              {control.presets.map((preset) => {
                const active = preset.preset === control.active_preset;
                return (
                  <div
                    key={preset.preset}
                    className={`rounded-lg border p-3 text-xs ${
                      active
                        ? 'border-[rgba(167,139,250,0.55)] bg-[var(--accent-violet-soft)]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[var(--text-primary)]">{preset.name}</span>
                      <StatusPill label={active ? 'ACTIVE' : preset.preset} tone={active ? 'violet' : 'slate'} />
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-[var(--text-secondary)]">{preset.summary}</p>
                    <div className="font-mono-num mt-2 space-y-0.5 text-[10.5px] text-[var(--text-muted)]">
                      <div>lookup: {preset.lookup_mode}</div>
                      <div>report: {preset.report.use_llm ? preset.report.chain.join(' -> ') : 'deterministic (no LLM)'}</div>
                      <div>batch_size: {preset.batch_size}</div>
                    </div>
                    <ul className="mt-2 list-disc space-y-1 pl-4 text-[10.5px] text-[var(--accent-amber)]">
                      {preset.warnings.map((w) => (
                        <li key={w}>{w}</li>
                      ))}
                    </ul>
                    <button
                      type="button"
                      disabled={active || presetBusy !== null}
                      onClick={() => void handleApplyPreset(preset.preset)}
                      className="mt-3 w-full rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-3 py-1.5 text-xs font-semibold text-[var(--accent-cyan)] disabled:opacity-50"
                    >
                      {active ? 'Active preset' : presetBusy === preset.preset ? 'Applying…' : `Apply ${preset.name}`}
                    </button>
                  </div>
                );
              })}
            </div>
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-2 pr-3">Component</th>
                    <th className="py-2 pr-3">State</th>
                    <th className="py-2 pr-3">Enabled</th>
                    <th className="py-2">Health / readiness</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {control.components.map((c) => (
                    <tr key={c.id} className="align-top">
                      <td className="py-2 pr-3">
                        <div className="font-medium text-[var(--text-primary)]">{c.name}</div>
                        <div className="mt-0.5 max-w-xl text-[11px] leading-relaxed text-[var(--text-secondary)]">{c.detail}</div>
                        {c.evidence ? (
                          <div className="mt-0.5 max-w-xl text-[10.5px] text-[var(--text-muted)]">Evidence: {c.evidence}</div>
                        ) : null}
                        {c.enable_steps.length ? (
                          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[10.5px] text-[var(--text-muted)]">
                            {c.enable_steps.map((step) => (
                              <li key={step}>{step}</li>
                            ))}
                          </ul>
                        ) : null}
                      </td>
                      <td className="py-2 pr-3">
                        <StatusPill label={c.state.toUpperCase()} tone={componentTone(c.state)} />
                      </td>
                      <td className="py-2 pr-3">
                        <StatusPill label={c.enabled ? 'ON' : 'OFF'} tone={c.enabled ? 'emerald' : 'slate'} />
                      </td>
                      <td className="font-mono-num py-2 text-[10.5px] text-[var(--text-secondary)]">{c.health}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : (
          <div className="text-xs text-[var(--text-muted)]">
            AI Control Center unavailable (backend offline). Presets are applied on the backend at runtime;
            nothing here is a local-only toggle.
          </div>
        )}
      </TelemetryCard>

      {/* Frontier Readiness Slots */}
      <TelemetryCard className="mb-4">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            Frontier Model Readiness Registry ({data?.readiness_slots.length ?? 0} slots)
          </h2>
          <span className="font-mono-num text-[10px] text-[var(--text-muted)]">Honest status · zero unconfigured probing</span>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
          {(data?.readiness_slots || []).map((slot) => (
            <div
              key={slot.slot_id}
              className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 p-3 text-xs"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="font-semibold text-[var(--text-primary)]">{slot.provider}</div>
                {slot.state === 'ACCESS_RESTRICTED_UNAVAILABLE' ? (
                  <Lock className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" />
                ) : slot.state === 'CONFIGURED_AND_TESTED' ? (
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--accent-emerald)]" />
                ) : null}
              </div>
              <div className="mt-0.5 text-[10.5px] text-[var(--text-muted)]">{slot.model_family}</div>
              <div className="mt-2">
                <StatusPill
                  label={
                    slot.state === 'ACCESS_RESTRICTED_UNAVAILABLE'
                      ? 'RESTRICTED'
                      : slot.state === 'CONFIGURED_AND_TESTED'
                        ? 'READY'
                        : 'UNCONFIGURED'
                  }
                  tone={
                    slot.state === 'CONFIGURED_AND_TESTED'
                      ? 'emerald'
                      : slot.state === 'ACCESS_RESTRICTED_UNAVAILABLE'
                        ? 'slate'
                        : 'amber'
                  }
                />
              </div>
              <div className="mt-1.5 text-[10px] text-[var(--text-muted)]">{slot.notes}</div>
            </div>
          ))}
        </div>
      </TelemetryCard>

      {/* Advisory AI Stack Status (read-only honesty card) */}
      <TelemetryCard className="mb-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            Advisory AI Stack Status — ML Triage · RAG · Knowledge · LLM
          </h2>
          <span className="font-mono-num text-[10px] text-[var(--text-muted)]">
            Live backend status · operator-triggered updates only
          </span>
        </div>
        {stack ? (
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-[rgba(167,139,250,0.3)] bg-[var(--accent-violet-soft)] p-3 text-xs">
              <div className="font-semibold text-[var(--text-primary)]">Classical ML Triage</div>
              <div className="mt-1 text-[var(--text-secondary)]">
                {stack.enrichment.ml_enabled ? 'Ready (loaded)' : 'Unavailable (artifact missing)'}
                {stack.enrichment.model?.version ? ` · ${stack.enrichment.model.version}` : ''}
              </div>
              <div className="font-mono-num mt-1 text-[10px] text-[var(--text-muted)]">
                {stack.enrichment.model?.class_labels ?? 0} classes ·{' '}
                {stack.enrichment.model?.cwe_labels ?? 0} CWE labels · advisory only
              </div>
            </div>
            <div className="rounded-lg border border-[rgba(167,139,250,0.3)] bg-[var(--accent-violet-soft)] p-3 text-xs">
              <div className="font-semibold text-[var(--text-primary)]">Hybrid RAG</div>
              <div className="mt-1 text-[var(--text-secondary)]">
                {stack.enrichment.rag_enabled ? 'Ready' : 'Unavailable'}
                {stack.enrichment.rag_source ? ` · ${stack.enrichment.rag_source}` : ''}
              </div>
              <div className="font-mono-num mt-1 text-[10px] text-[var(--text-muted)]">
                lookup mode: {stack.enrichment.lookup_mode || 'cache'}
              </div>
            </div>
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 p-3 text-xs">
              <div className="font-semibold text-[var(--text-primary)]">Knowledge Updater</div>
              <div className="mt-1 text-[var(--text-secondary)]">
                {stack.knowledge.available === false
                  ? 'Unavailable'
                  : `${stack.knowledge.stored_documents ?? 0} stored docs · index ${
                      stack.knowledge.index?.exists ? 'published' : 'seed only'
                    }`}
              </div>
              <div className="font-mono-num mt-1 text-[10px] text-[var(--text-muted)]">
                last run:{' '}
                {typeof stack.knowledge.last_run === 'string'
                  ? stack.knowledge.last_run
                  : stack.knowledge.last_run?.finished_at ||
                    stack.knowledge.last_run?.started_at ||
                    'never'}
              </div>
              <button
                type="button"
                disabled={busyId === 'rollback'}
                onClick={async () => {
                  setBusyId('rollback');
                  setError(null);
                  setNotice(null);
                  try {
                    const rb = await api.knowledgeRollback();
                    setNotice(
                      rb.rolled_back
                        ? 'RAG index rolled back to validated previous snapshot.'
                        : `Rollback skipped: ${rb.reason || 'no previous index'}.`,
                    );
                    await load();
                  } catch (err) {
                    setError(err instanceof ApiError ? err.message : 'Rollback failed.');
                  } finally {
                    setBusyId(null);
                  }
                }}
                className="mt-2 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 py-0.5 text-[10px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] disabled:opacity-50"
              >
                Rollback Index
              </button>
            </div>
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 p-3 text-xs">
              <div className="font-semibold text-[var(--text-primary)]">Report LLM Profiles (Opt-In)</div>
              <div className="mt-1 space-y-0.5 text-[var(--text-secondary)]">
                {stack.llm.profiles.length ? (
                  stack.llm.profiles.slice(0, 4).map((pr) => (
                    <div key={pr.name} className="font-mono-num text-[10.5px]">
                      {pr.name}: {pr.model}
                      {pr.api_key_present != null ? (pr.api_key_present ? ' · key stored' : ' · no key') : ''}
                    </div>
                  ))
                ) : (
                  <div className="text-[11px] text-[var(--text-muted)]">No live report LLM wired.</div>
                )}
              </div>
              <div className="mt-1 text-[10px] text-[var(--text-muted)]">
                Default {stack.llm.default_profile} · deterministic fallback always available
              </div>
            </div>
          </div>
        ) : (
          <div className="text-xs text-[var(--text-muted)]">
            AI stack status unavailable (backend offline).
          </div>
        )}
      </TelemetryCard>

      {/* Specialist Roles & Provider Management */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <TelemetryCard className="xl:col-span-7">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
            <BrainCircuit className="h-4 w-4 text-[var(--accent-violet)]" />
            7 Specialist Agent Roles (Proposer → Distinct Critic → Policy Gate)
          </div>
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
            {(data?.specialist_roles || []).map((r) => (
              <div key={r.role} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono-num text-[11px] font-semibold text-[var(--accent-violet)]">{r.role}</span>
                  <span className="font-mono-num rounded border border-[var(--border-subtle)] px-1.5 py-0.5 text-[9px] text-[var(--text-muted)]">
                    ADVISORY
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-[var(--text-secondary)]">{r.purpose}</p>
                <div className="font-mono-num mt-2 text-[9.5px] text-[var(--text-muted)]">
                  schema: {r.schema} ({r.fields.length} strict fields)
                </div>
              </div>
            ))}
          </div>
        </TelemetryCard>

        <div className="space-y-4 xl:col-span-5">
          <TelemetryCard glow>
            <form onSubmit={handleRegister} className="space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
                <Plus className="h-4 w-4 text-[var(--accent-cyan)]" />
                Register Provider Profile
              </div>
              <div className="grid grid-cols-2 gap-2">
                <label className="block text-xs">
                  <span className="mb-1 block text-[var(--text-secondary)]">Preset</span>
                  <select
                    value={presetId}
                    onChange={(e) => {
                      const pid = e.target.value;
                      setPresetId(pid);
                      const pr = data?.presets.find((p) => p.preset_id === pid);
                      if (pr) setEndpoint(pr.default_endpoint);
                    }}
                    className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                  >
                    {(data?.presets || []).map((p) => (
                      <option key={p.preset_id} value={p.preset_id}>{p.provider_name}</option>
                    ))}
                  </select>
                </label>
                <label className="block text-xs">
                  <span className="mb-1 block text-[var(--text-secondary)]">Model ID</span>
                  <input
                    value={modelId}
                    onChange={(e) => setModelId(e.target.value)}
                    required
                    className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                  />
                </label>
              </div>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Model Identifier</span>
                <input
                  value={modelIdentifier}
                  onChange={(e) => setModelIdentifier(e.target.value)}
                  required
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Endpoint URL</span>
                <input
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  required
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">API Key (optional · stored encrypted server-side, never in browser)</span>
                <input
                  type="password"
                  autoComplete="off"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Sent once to backend EncryptedSecretStore"
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                />
              </label>
              <button
                type="submit"
                disabled={busyId === 'register'}
                className="w-full rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-4 py-2 text-xs font-semibold text-[var(--accent-cyan)] hover:brightness-110 disabled:opacity-50"
              >
                Save Provider (Untested Gate)
              </button>
            </form>
          </TelemetryCard>

          <TelemetryCard>
            <h3 className="font-display mb-2.5 text-sm font-semibold text-[var(--text-primary)]">
              Registered Providers ({data?.providers.length ?? 0})
            </h3>
            {data?.providers.length ? (
              <div className="space-y-2">
                {data.providers.map((p) => (
                  <div key={p.model_id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-num font-semibold text-[var(--text-primary)]">{p.model_id}</span>
                      <StatusPill
                        label={p.connection_tested ? (p.enabled ? 'ENABLED' : 'TESTED') : 'UNTESTED'}
                        tone={p.connection_tested && p.enabled ? 'emerald' : 'amber'}
                      />
                    </div>
                    <div className="font-mono-num mt-1 text-[10.5px] text-[var(--text-muted)]">
                      {p.provider_name} · {p.model_identifier} · key={p.has_secret ? 'STORED' : 'NONE'}
                    </div>
                    {p.last_test_error ? (
                      <div className="mt-1 text-[10.5px] text-[var(--accent-crimson)]">{p.last_test_error}</div>
                    ) : null}
                    <div className="mt-2 flex gap-2">
                      <button
                        type="button"
                        disabled={busyId === p.model_id}
                        onClick={() => void handleTest(p.model_id)}
                        className="inline-flex items-center gap-1 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11px] hover:bg-[var(--bg-hover)]"
                      >
                        <Play className="h-3 w-3" />
                        Test Connection
                      </button>
                      <button
                        type="button"
                        disabled={busyId === p.model_id}
                        onClick={() => void handleToggle(p.model_id, !p.enabled)}
                        className="rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11px] hover:bg-[var(--bg-hover)]"
                      >
                        {p.enabled ? 'Disable' : 'Enable'}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="py-4 text-center text-xs text-[var(--text-muted)]">No providers registered in this DB yet.</p>
            )}
          </TelemetryCard>
        </div>
      </div>
    </div>
  );
}

function componentTone(state: AIComponentState): 'emerald' | 'cyan' | 'amber' | 'slate' | 'violet' {
  switch (state) {
    case 'default':
      return 'emerald';
    case 'optional':
      return 'cyan';
    case 'experimental':
      return 'amber';
    case 'unavailable':
      return 'slate';
    default:
      return 'violet';
  }
}
