import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  ArrowRight,
  BrainCircuit,
  Cpu,
  Database,
  GitBranch,
  Layers,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Target,
} from 'lucide-react';
import type { Adapter1StatusResponse, Adapter3StatusResponse, GovernanceStatusResponse, HealthResponse, OverviewResponse, PageId } from '../lib/types';
import { api } from '../lib/api';
import {
  EmptyState,
  OriginBadge,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

const TOPOLOGY_STAGES = [
  { id: 'scope', label: 'Scope Guard', sub: 'Fail-closed policy', icon: Lock, tone: 'emerald' },
  { id: 'dag', label: 'Mission DAG', sub: 'CAS leases & recovery', icon: GitBranch, tone: 'cyan' },
  { id: 'req', label: 'RequestEngine', sub: 'DNS-pinned canonical', icon: Activity, tone: 'cyan' },
  { id: 'ver', label: 'Verifiers', sub: 'Deterministic proof', icon: ShieldCheck, tone: 'emerald' },
  { id: 'core', label: 'Core Findings', sub: 'Authoritative lifecycle', icon: Database, tone: 'amber' },
];

export function CommandCenterPage({
  health,
  overview,
  onNavigate,
  onSelectMission,
}: {
  health: HealthResponse | null;
  overview: OverviewResponse | null;
  onNavigate: (page: PageId) => void;
  onSelectMission: (missionId: string) => void;
}) {
  const counts = overview?.counts;
  const hasRunning = (overview?.counts.missions_active ?? 0) > 0 || (health?.active_background_jobs ?? 0) > 0;
  const [a1Status, setA1Status] = useState<Adapter1StatusResponse | null>(null);
  const [a1Loading, setA1Loading] = useState(true);
  const [a1Error, setA1Error] = useState<string | null>(null);
  const [a3Status, setA3Status] = useState<Adapter3StatusResponse | null>(null);
  const [govStatus, setGovStatus] = useState<GovernanceStatusResponse | null>(null);

  useEffect(() => {
    let active = true;
    setA1Loading(true);
    setA1Error(null);
    api
      .adapter1Status()
      .then((res) => {
        if (active) {
          setA1Status(res);
          setA1Loading(false);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setA1Status(null);
          setA1Error(err instanceof Error ? err.message : 'Status endpoint unavailable');
          setA1Loading(false);
        }
      });
    api
      .adapter3Status()
      .then((res) => {
        if (active) setA3Status(res);
      })
      .catch(() => {
        if (active) setA3Status(null);
      });
    api
      .governanceStatus()
      .then((res) => {
        if (active) setGovStatus(res);
      })
      .catch(() => {
        if (active) setGovStatus(null);
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="space-y-6">
      {/* Hero Posture Strip */}
      <div className="relative overflow-hidden rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 sm:p-6">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-24 -top-24 h-72 w-72 rounded-full bg-[radial-gradient(circle,var(--accent-cyan-soft)_0%,transparent_70%)]"
        />
        <div className="relative flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <div className="font-mono-num mb-1.5 inline-flex items-center gap-2 text-[10px] font-medium uppercase tracking-[0.2em] text-[var(--accent-cyan)]">
              <span className={`h-1.5 w-1.5 rounded-full bg-[var(--accent-cyan)] ${hasRunning ? 'animate-radar-pulse' : ''}`} />
              Autonomous Security Command Center
            </div>
            <h1 className="font-display text-2xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-3xl">
              Autonomy explores. <span className="text-[var(--accent-cyan)]">Evidence decides.</span>
            </h1>
            <p className="mt-1.5 max-w-2xl text-sm text-[var(--text-secondary)]">
              Local loopback control plane for AI Look&apos;s authorized Adapter 2 engine, persistent mission DAGs, passive application state graphs, and deterministic Core Finding verification.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => onNavigate('missions')}
              className="inline-flex items-center gap-2 rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-4 py-2 text-xs font-semibold text-[var(--accent-cyan)] transition hover:brightness-110"
            >
              <Target className="h-3.5 w-3.5" />
              Open Mission Center
            </button>
            <button
              type="button"
              onClick={() => onNavigate('assessments')}
              className="inline-flex items-center gap-2 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-4 py-2 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
            >
              New Assessment
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* System Execution Topology Ribbon */}
        <div className="relative mt-6 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 p-4">
          <div className="mb-3 flex items-center justify-between text-[10.5px]">
            <span className="font-mono-num uppercase tracking-[0.16em] text-[var(--text-muted)]">
              Canonical Execution Authority Chain
            </span>
            <span className="font-mono-num text-[var(--text-muted)]">
              AI Decision Authority: <span className="text-[var(--accent-violet)]">FALSE (ADVISORY)</span>
              {govStatus?.cli_mode ? ` · CLI: ${govStatus.cli_mode}` : ''}
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-5">
            {TOPOLOGY_STAGES.map((stage, idx) => {
              const Icon = stage.icon;
              return (
                <div key={stage.id} className="relative flex items-center">
                  <motion.div
                    initial={{ opacity: 0.85, y: 4 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.18, delay: idx * 0.03 }}
                    className="flex w-full items-center gap-2.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2.5"
                  >
                    <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-1.5 text-[var(--accent-cyan)]">
                      <Icon className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold text-[var(--text-primary)]">{stage.label}</div>
                      <div className="truncate text-[10px] text-[var(--text-muted)]">{stage.sub}</div>
                    </div>
                  </motion.div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <TelemetryCard>
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
            <span>Missions</span>
            <Target className="h-3.5 w-3.5 text-[var(--accent-cyan)]" />
          </div>
          <div className="font-mono-num mt-2 text-3xl font-semibold text-[var(--text-primary)]">
            {counts?.missions_total ?? 0}
          </div>
          <div className="mt-1 flex items-center gap-2 text-[11px] text-[var(--text-secondary)]">
            <span>{counts?.missions_active ?? 0} active</span>
            {(counts?.waiting_approvals ?? 0) > 0 ? (
              <span className="text-[var(--accent-amber)]">· {counts?.waiting_approvals} awaiting approval</span>
            ) : null}
          </div>
        </TelemetryCard>

        <TelemetryCard>
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
            <span>Confirmed (Live DB)</span>
            <ShieldCheck className="h-3.5 w-3.5 text-[var(--accent-emerald)]" />
          </div>
          <div className="font-mono-num mt-2 text-3xl font-semibold text-[var(--text-primary)]">
            {counts?.confirmed_findings_live ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
            +{counts?.confirmed_findings_artifacts ?? 0} historical artifacts
          </div>
        </TelemetryCard>

        <TelemetryCard>
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
            <span>Candidates</span>
            <ShieldAlert className="h-3.5 w-3.5 text-[var(--accent-amber)]" />
          </div>
          <div className="font-mono-num mt-2 text-3xl font-semibold text-[var(--accent-amber)]">
            {counts?.unverified_candidates ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
            Unverified · kept separate
          </div>
        </TelemetryCard>

        <TelemetryCard>
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
            <span>Assets / Graph</span>
            <Layers className="h-3.5 w-3.5 text-[var(--accent-cyan)]" />
          </div>
          <div className="font-mono-num mt-2 text-3xl font-semibold text-[var(--text-primary)]">
            {counts?.discovered_assets ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
            {counts?.app_graph_nodes ?? 0} state-graph nodes
          </div>
        </TelemetryCard>

        <TelemetryCard>
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
            <span>AI Readiness</span>
            <BrainCircuit className="h-3.5 w-3.5 text-[var(--accent-violet)]" />
          </div>
          <div className="font-mono-num mt-2 text-3xl font-semibold text-[var(--text-primary)]">
            {counts?.ai_models_ready ?? 0}
            <span className="text-base font-normal text-[var(--text-muted)]">/{counts?.ai_slots_total ?? 10}</span>
          </div>
          <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
            {(counts?.ai_models_ready ?? 0) === 0 ? 'No live models configured' : 'Tested provider slots'}
          </div>
        </TelemetryCard>
      </div>

      {/* 3-Adapter Lifecycle Separation */}
      <div>
        <div className="font-mono-num mb-2.5 text-[10px] font-medium uppercase tracking-[0.18em] text-[var(--text-muted)]">
          Platform Lifecycle Architecture (Separated Responsibilities)
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {(health?.adapters ?? [
            { id: 'adapter1', name: 'Pre-Deployment Analysis', status: 'PRE_DEPLOYMENT_SEPARATED', ui_connected: false },
            { id: 'adapter2', name: 'Authorized Live Pentesting', status: 'LIVE_ENGINE_ACTIVE', ui_connected: true },
            { id: 'adapter3', name: 'Continuous Security Partner', status: 'CONTINUOUS_SEPARATED', ui_connected: false },
          ]).map((a) => (
            <TelemetryCard key={a.id} glow={a.ui_connected}>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Cpu className={`h-4 w-4 ${a.ui_connected ? 'text-[var(--accent-emerald)]' : 'text-[var(--text-muted)]'}`} />
                  <span className="font-display text-sm font-semibold text-[var(--text-primary)]">{a.name}</span>
                </div>
                <StatusPill label={a.ui_connected ? 'CONNECTED' : 'SEPARATED'} tone={a.ui_connected ? 'emerald' : 'amber'} />
              </div>
              <p className="mt-2 text-xs text-[var(--text-secondary)]">
                {a.id === 'adapter1'
                  ? a1Loading
                    ? 'Loading Adapter 1 readiness status...'
                    : a1Error
                      ? `Adapter 1 status unavailable (${a1Error}). No capabilities assumed ready.`
                      : a1Status?.sast && a1Status?.sandbox
                        ? `Canonical SAST (${a1Status.sast.builtin_engine}), SCA & hardened ZIP upload ready. Sandbox: ${a1Status.sandbox.available ? 'ready' : 'deferred / unavailable'}. Advisory OPEN findings only.`
                        : 'SAST, SCA & isolated pre-deployment checks. Kept architecturally separate from Adapter 2.'
                  : a.id === 'adapter2'
                    ? 'Active local engine wired to Missions, DAG Tasks, App State Graph, Verifiers, and Core Findings.'
                    : a3Status?.m1_implemented
                      ? 'M1 foundation ready (persistent SQLite schedules & historical regression bookkeeping). M2–M4 pending; does not execute scans.'
                      : 'M1 foundation (schedules & historical bookkeeping) / M2–M4 pending. Kept outside Adapter 2.'}
              </p>
              {a.id === 'adapter1' && !a1Loading && !a1Error && a1Status?.sast && a1Status?.sandbox ? (
                <div className="mt-3 space-y-1.5 border-t border-[var(--border-subtle)] pt-2.5 text-[10.5px]">
                  {a1Status.acceptance_status ? (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[var(--text-muted)]">Acceptance</span>
                      <StatusPill
                        label={a1Status.acceptance_status.replace(/_/g, ' ')}
                        tone={a1Status.acceptance_status === 'ACCEPTED' ? 'emerald' : 'amber'}
                      />
                    </div>
                  ) : null}
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">Python AST SAST</span>
                    <span className="font-mono-num text-[var(--accent-emerald)]">{a1Status.sast.builtin_engine}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">JS/TS/PHP checks</span>
                    <span className="font-mono-num text-[var(--accent-amber)]">limited (intra-line)</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">Semgrep (optional)</span>
                    <span className="font-mono-num text-[var(--text-secondary)]">
                      {a1Status.sast.semgrep_optional?.binary_available ? 'installed · off by default' : 'not installed · off by default'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">SCA (PyPI / npm / PHP)</span>
                    <span className="font-mono-num text-[var(--accent-emerald)]">ready</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">SCA (Go/Rust/Java/Ruby/.NET)</span>
                    <span className="font-mono-num text-[var(--text-muted)]">unavailable</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">DockerSandbox</span>
                    <span className="font-mono-num text-[var(--accent-amber)]">
                      {a1Status.sandbox.available ? 'ready' : 'deferred / unavailable'}
                    </span>
                  </div>
                  {a1Status.documentation?.completion_audit ? (
                    <div className="pt-1 font-mono-num text-[9.5px] text-[var(--text-muted)]">
                      Audit: {a1Status.documentation.completion_audit}
                    </div>
                  ) : null}
                </div>
              ) : null}
            </TelemetryCard>
          ))}
        </div>
      </div>

      {/* Lower Split: Missions / Findings / Audit Stream */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <TelemetryCard className="xl:col-span-1">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">Recent Missions</h2>
            <button type="button" onClick={() => onNavigate('missions')} className="text-[11px] text-[var(--accent-cyan)] hover:underline">
              View all
            </button>
          </div>
          {overview?.recent_missions?.length ? (
            <div className="space-y-2">
              {overview.recent_missions.map((m) => (
                <button
                  key={m.mission_id}
                  type="button"
                  onClick={() => onSelectMission(m.mission_id)}
                  className="flex w-full items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 px-3 py-2.5 text-left transition hover:border-[var(--border-accent)]"
                >
                  <div className="min-w-0">
                    <div className="font-mono-num truncate text-xs font-medium text-[var(--text-primary)]">
                      {m.mission_id}
                    </div>
                    <div className="truncate text-[11px] text-[var(--text-muted)]">{m.target_url}</div>
                  </div>
                  <StatusPill label={m.status} pulse={m.status === 'RUNNING'} />
                </button>
              ))}
            </div>
          ) : (
            <EmptyState
              title="No missions yet"
              description="Create an authorized mission in Mission Center to populate the live task DAG."
              icon={Target}
            />
          )}
        </TelemetryCard>

        <TelemetryCard className="xl:col-span-1">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">Recent Confirmed Findings</h2>
            <button type="button" onClick={() => onNavigate('findings')} className="text-[11px] text-[var(--accent-cyan)] hover:underline">
              Investigate
            </button>
          </div>
          {overview?.recent_findings?.length ? (
            <div className="space-y-2">
              {overview.recent_findings.map((f, i) => (
                <button
                  key={f.id || f.fingerprint || i}
                  type="button"
                  onClick={() => onNavigate('findings')}
                  className="flex w-full flex-col gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 px-3 py-2 text-left hover:border-[var(--border-strong)]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-medium text-[var(--text-primary)]">{f.type}</span>
                    <StatusPill label={f.severity} />
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-num truncate text-[10.5px] text-[var(--text-muted)]">{f.target}</span>
                    <OriginBadge origin={f.origin} />
                  </div>
                </button>
              ))}
            </div>
          ) : (
            <EmptyState title="No findings recorded" description="Run an authorized assessment or check Phase 18 artifact reports." icon={ShieldCheck} />
          )}
        </TelemetryCard>

        <TelemetryCard className="xl:col-span-1">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">Mission Event Stream</h2>
            <button type="button" onClick={() => onNavigate('reports')} className="text-[11px] text-[var(--accent-cyan)] hover:underline">
              Full ledger
            </button>
          </div>
          {overview?.recent_events?.length ? (
            <div className="space-y-2">
              {overview.recent_events.slice(0, 6).map((ev) => (
                <div key={ev.event_id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 px-3 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-num text-[10px] font-medium text-[var(--accent-cyan)]">{ev.event_type}</span>
                    <span className="font-mono-num text-[9.5px] text-[var(--text-muted)]">{ev.mission_id}</span>
                  </div>
                  <div className="mt-0.5 truncate text-[11px] text-[var(--text-secondary)]">{ev.summary}</div>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="Awaiting mission events" description="Append-only MissionStore events appear here in real time via SSE." icon={Activity} />
          )}
        </TelemetryCard>
      </div>
    </div>
  );
}
