# Adapter 2 Reference Repository Analysis

**Analysis Date:** 2026-12-25  
**Scope:** Source-code-level inspection of five autonomous penetration testing repositories to inform AI Look's clean-room Adapter 2 architecture.

> [!IMPORTANT]
> **License boundary:** No source code, prompt text, or templates from **AGPL-3.0** repositories (`BaaRai/ARTEX`, `KeygraphHQ/shannon`, or PentAGI's AGPL Cloud SDK) may be copied into AI Look. Every capability adopted in AI Look is designed and implemented cleanly from first principles in Python on top of AI Look's existing Core Engine and security contracts.

---

## 1. Repository Overviews & Inspected Source Files

### 1.1 ARTEX (`BaaRai/ARTEX`)

- **Language / Stack:** Go backend (`pgx/v5`, PostgreSQL), Python `jepa_service`, Next.js/TypeScript web UI, Docker sandbox runners.
- **Activity:** Active daily commits; inspected HEAD `339f198` (`2026-12-25T13:50:51Z`), 52,546 stars.
- **License:** **`AGPL-3.0`** (strict network copyleft — **conceptual adoption only; zero code copying**).
- **Inspected Source Files:**
  - `db/assets.go` — Unified `Asset` struct (`domain`, `root_domain`, `ip`, `c_segment`, `port`, `open_ports`, `service`, `technologies`, `auth`, `method`, `params`, `last_seen`, `task_source*`) and `AssetStore.withCompanyScopeMutation`, serializing scope resolution and asset writes inside one transaction.
  - `db/constants.go`, `db/exploration.go`, `db/fact_subtypes.go` — Typed exploration graph (`exploration_nodes` kinds `goal|intent|fact|finding|hint|digest`, `exploration_edges` relations `spawns|derived_from|yields|proves|covers`), `exploration_anchors` checked under `FOR KEY SHARE` locks (`checkAnchorAssetsContext`), worker claim leasing (`IntentClaimTTL = 90s`, 128-bit hex `unclaim_token` CAS fencing), PostgreSQL safety helpers (`utf8Clean`, `jsonbClean`), and subtype-indexed ledgers (`FactsBySubtype` for `hypothesis`, `capability`, `gate_constant`, `discovery_coverage`).
  - `agent/planner.go` — Debounced event-driven `Planner` acting as the sole `intent` generator, reading graph/assets/passive signals, checking a deterministic `frontierGate` anti-loop completeness check before stopping, and persisting a todo scratchpad per exploration.
  - `agent/hypothesis.go` — `upsert_hypothesis` enforcing `close_reason` when closing a hypothesis and requiring **both** `new_evidence` and `reopen_reason` before reopening a closed hypothesis.
  - `agent/data_envelope.go` — Code-owned `dataEnvelope` framing untrusted tool/target text with a per-message 128-bit hex nonce (`[[ARTEX_DATA nonce=...]]` / `[[END_ARTEX_DATA nonce=...]]`), `smuggledRunesRe` stripping invisible Unicode tag characters (`U+E0000`–`U+E007F`) and bidi overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`), `chatTokenRe` defanging `<|im_start|>`/`<|system|>`/`</tool_output>` tokens, and `dataMarkerNeutraliser` rewriting embedded marker stems.
  - `evidence/store.go` — Content-addressed blob storage (`blobs/<sha256[:2]>/<sha256>.bin`) with `.staging` temp write, `fsync`, and SHA-256 verification (`verifyFile`), separating durable finding evidence from disposable traffic logs.
  - `docs/clean-room-retest.md` — Optional clean-room blind re-verification (`ARTEX_CLEAN_ROOM_RETEST`) giving a separate session only up to 3 proof HTTP exchanges and expected quotes (no finding title, class, severity, or notes), requiring a negative control and fresh server-generated browser marker for XSS.
  - `agent/provider.go` — Multi-format LLM `Config` (OpenAI, Anthropic, keyless Ollama), explicit `MaxTokensField`, `RatePerSecond`/`RatePerMinute`, `ContextWindowK`, and proxy/header controls.

### 1.2 Xalgorix (`xalgorix/xalgorix`)

- **Language / Stack:** Go single binary + embedded React `webui` + atomic filesystem JSON storage.
- **Activity:** Active daily commits; inspected HEAD `8924633` (`2026-12-25T17:39:43Z`), 1,738 stars.
- **License:** **`Apache-2.0`** (permissive; Go-to-Python architecture means independent Python implementation).
- **Inspected Source Files:**
  - `docs/ARCHITECTURE.md` — Layered runtime (`cmd/xalgorix` → `internal/web` → `internal/agent` → `internal/tools` → `internal/llm`/`internal/providers`), scan-isolated `internal/scanctx`, coordinator + up to 3 disjoint hypothesis-driven specialists.
  - `internal/methodology/registry.go` — Canonical 22-phase taxonomy (`Phases[1..22]`) shared across planner, reporting, and UI; explicitly defines phase numbers as **taxonomy, not chronology**, requiring every applicable phase to receive an obligation or explicit disposition.
  - `internal/scanctx/ledger.go` — `Hypothesis` keyed by `VulnClass × Target × Endpoint × Parameter × Role`, statuses `queued|testing|proven|rejected|blocked|exhausted`, `maxEvidencePerHypothesis = 40` with non-evictable `EvidenceFindingRef`, engine-only `Evidence.Source` separating deterministic verifier output from model-written text, persisted atomically to `<scanDir>/ledger.json`.
  - `internal/agent/verifier.go` — Independent skeptical Verifier invoked at the `report_vulnerability` choke point with `verifierMaxTurns = 8`, `verifierDeadline = 3m`, read-only restricted tool registry (no `report_vulnerability`, no `spawn_agent`), and fail-safe default where unrecognized verdicts map to `inconclusive` rather than `rejected`.
  - `internal/agent/authz_matrix.go` — Deterministic `authz_matrix` replaying one request across `role-a`, `role-b`, and `anonymous`, comparing outcomes for horizontal (IDOR/BOLA) and vertical (BFLA/auth bypass) access-control differentials.
  - `internal/scopeguard/scopeguard.go` — Leaf `IsLocalOrListener` preventing scans against the operator's own dashboard listener while intentionally allowing RFC1918/link-local SSRF probes unless matching a local interface. **Critical contrast:** AI Look's `ScopeEngine` + `RequestEngine` default-deny allowlist (`allow_private_ips=False`) is strictly safer and remains authoritative.
  - `internal/llm/router.go` — `Router` resolving `provider/model` names via catalog lookup + `KeyStore` + `TestRoute()` preflight inspection.

### 1.3 Shannon (`KeygraphHQ/shannon`)

- **Language / Stack:** TypeScript monorepo (`apps/cli`, `apps/worker`), Temporal durable workflows, ephemeral Chainguard Docker worker containers, `@earendil-works/pi-coding-agent` harness.
- **Activity:** Active; inspected HEAD `3bee258` (`2026-12-21T06:46:00Z`), 55,213 stars.
- **License:** **`AGPL-3.0`** (with `THIRD_PARTY_NOTICES.md` noting MIT `pi` and Apache-2.0 Google `Mantis` Capella SAST prompt derivatives — **conceptual adoption only; zero code or prompt copying**).
- **Inspected Source Files:**
  - `CLAUDE.md` — Documents dual CLI, Temporal workflow orchestration (five-phase pipeline: Pre-Recon → Recon → 5 parallel vuln lanes → 5 parallel exploit lanes → Reporting + optional Capella agentic SAST child workflow), workspace resume, and crash-safe `.shannon/` audit structure.
  - `apps/worker/src/ai/reconciliation/contracts.ts` — Strong typed SAST-to-DAST reconciliation contract: `SastProducerFields` carrying exact `SastSourceLocation {file, line, column, rule_id}` merged with `VulnAnalysisProducerFields`, deduplicated with `primary_preference`, and tracked by content-addressed `ArtifactRef` with `ArtifactInputDigest` lineage verification.
  - `apps/worker/src/ai/pi/permission-system.ts` — Cross-cutting global `code_path` deny config enforced across all tools and child tasks outside the scanned repository.
  - `apps/worker/src/services/validate-authentication.ts` (documented in `CLAUDE.md`) — Single preflight login validation writing ephemeral `auth-state.json`, verifying cookies/storage exist, sharing across opted-in agents, and deleting on workflow completion.
  - `apps/worker/src/ai/models.ts` — `<provider>:<model-id>` splitting on the first colon (preserving Bedrock colons), in-memory `RuntimeCredentialStore` so secrets never touch disk, and optional `--models-config` overlay.
- **Key Takeaway for AI Look:** Adopt optional **Adapter 1 → Adapter 2 source-hint ingestion** (untrusted hypothesis seeds carrying file/line/route/sink metadata) while keeping Adapter 2 100% functional in pure black-box mode and avoiding Temporal/Node container sprawl.

### 1.4 Strix (`usestrix/strix`)

- **Language / Stack:** Python 3.12 (`openai-agents[litellm]`, `litellm`, `pydantic`, `docker`, `caido-sdk-client`), Go `strix-tui` sidecar, React live viewer.
- **Activity:** Active; inspected HEAD `1435efc` (`2026-12-24T17:42:39Z`), 82,158 stars.
- **License:** **`Apache-2.0`** (permissive; independent Python design aligned with AI Look's Python 3.10 + `httpx` stack).
- **Inspected Source Files:**
  - `pyproject.toml` — Note supply-chain cooldown `exclude-newer = "5 days"` (referencing a poisoned `litellm` release), strict `mypy`, `ruff`, `bandit`.
  - `strix/core/agents.py` — `AgentCoordinator` owning statuses (`running|waiting|completed|stopped|crashed|failed|budget_paused`), mailboxes, `budget_paused` vs. `operator_hold` separation, and atomic snapshot persistence.
  - `strix/tools/agents_graph/tools.py` — `_filed_reports_by()` reading authoritative report IDs from `report.state` rather than trusting child agent narrative prose.
  - `strix/core/action_approvals.py` — `ActionApprovalGuard` gating high-impact tools (`exec_command`, `write_stdin`, `repeat_request`, `call_mcp`, `apply_patch`) by risk category (`deletes_data|changes_target|disrupts_service|safe`), explicitly noting it is a safety rail rather than a hostile-agent boundary.
  - `strix/tools/coverage/tools.py` — Per-run coverage ledger separating agent self-reported coverage (`reported|no_issue_found|ruled_out|not_applicable|needs_follow_up`) from machine-observed telemetry, persisted atomically via temp file + `Path.replace`.
  - `strix/tools/proxy/tools.py` — Caido GraphQL client serialized via `_CAIDO_CALL_LOCK`, credential header secret extraction (`_secrets`), 64 KiB checked-body cap.
  - `strix/report/sarif.py` — SARIF 2.1.0 export.
- **Key Takeaway for AI Look:** Adopt declarative tool risk categories, human approval gates, authoritative report-ID reconciliation, and future SARIF 2.1.0 export — while **rejecting** unrestricted Docker `exec_command` shells and direct Caido `repeat_request` paths that bypass `ScopeEngine`/`BudgetManager`/`RequestEngine`.

### 1.5 PentAGI (`vxcontrol/pentagi`)

- **Language / Stack:** Go backend (REST + GraphQL/`gqlgen` + `sqlc`), React/TS frontend, PostgreSQL/`pgvector`, optional Neo4j/Graphiti, optional ClickHouse/OTel/Langfuse/Jaeger.
- **Activity:** Active; inspected HEAD `bfe9bf1` (`2026-12-05T15:16:54Z`), 36,918 stars.
- **License:** **`MIT` core (`LICENSE`)**, plus **`EULA.md`** (VXControl L.L.C-FZ usage/update-telemetry terms for PentAGI software and Docker images) and **`NOTICE`** stating `VXControl Cloud SDK` is **`AGPL-3.0`** with a PentAGI-only exception.
- **Inspected Source Files:**
  - `CLAUDE.md` — Documents `Flow → Task → Subtask → Msgchain` hierarchy across 12 specialist roles (`primary_agent`, `generator`, `refiner`, `pentester`, `coder`, `searcher`, `installer`, `memorist`, `adviser`, `reflector`, `enricher`, `reporter`, `summarizer`, `assistant`, `tool_call_fixer`).
  - `backend/pkg/providers/routing.go` — `CheckRouting()` verifying configured provider URLs, keys, federated bearer auth, and served model catalogs against shipped catalogs ("Unchecked is not clean").
  - `backend/pkg/providers/provider/failover.go` — `WithFailover(primary, backup, notifier)` wrapping provider calls to fail over cleanly while ignoring `context.Canceled`/`DeadlineExceeded`.
  - `backend/pkg/providers/provider/agents.go` — `DetermineToolCallIDTemplate()` probing provider tool-call-ID format compatibility dynamically.
  - `backend/pkg/graphiti/client.go` — Optional temporal knowledge graph client with bounded context calls (no-op when disabled).
- **Key Takeaway for AI Look:** Adopt **per-role model routing, connection/catalog health checks, budget-guarded failover, and bounded context compaction**, while **rejecting** 12-role proliferation, Neo4j/Graphiti/ClickHouse operational dependencies, and phone-home update checks.

---

## 2. 18-Dimension Technical Comparison Matrix

| Dimension | ARTEX | Xalgorix | Shannon | Strix | PentAGI |
|---|---|---|---|---|---|
| **Architecture** | Go monolith + PG + Next.js + sandbox workers | Single Go binary + embedded React UI | TS monorepo + Temporal + ephemeral Docker workers | Python 3.12 engine + Go TUI + React viewer + Docker | Go REST/GraphQL + React + PG/pgvector + optional stacks |
| **Main modules** | `agent/`, `db/`, `traffic/`, `evidence/`, `server/` | `cmd/xalgorix/`, `internal/{agent,scanctx,tools,methodology,llm}` | `apps/cli/`, `apps/worker/src/{temporal,ai,services,collectors}` | `strix/{agents,core,llm,runtime,tools,report,skills}` | `backend/pkg/{controller,providers,tools,database,csum,graphiti}` |
| **Agent design** | Event-driven `Planner` + task workers + clean-room retester | Coordinator + up to 3 specialists + independent `Verifier` | 5-phase pipeline + 5–6 parallel class lanes + Capella SAST | Root + dynamic child agent graph with mailboxes | 12+ specialized roles (`generator`, `refiner`, `pentester`, etc.) |
| **Data storage** | PostgreSQL + content-addressed blob files | Filesystem atomic JSON (`ledger.json`) + scan dirs | Workspace `.shannon/` files + git checkpoints + Temporal | `state_dir/*.json` atomic temp-file replace + run dirs | PostgreSQL + `pgvector` (+ optional Neo4j/ClickHouse) |
| **Graph implementation** | Dual relational graphs (`assets` + `exploration_nodes`/`edges`) | Typed hypothesis ledger JSON keyed by surface tuple | Stage-lineage DAG (`ArtifactInputDigest`) | Parent/child `AgentCoordinator` tree | Neo4j via optional Graphiti sidecar |
| **Execution model** | Async worker pool claiming intents with 90s TTL + CAS token | Goroutine per scan + bounded turn/time loops | Durable Temporal workflows with activity heartbeats | Asyncio coordinator + Docker sandbox backend | Hierarchical `Flow → Task → Subtask` |
| **Tool system** | Catalog + RAG tool discovery + shell/HTTP/MCP/browser | `internal/tools/registry.go` (shell, browser, HTTP, `authz_matrix`) | Pi harness custom tools + `playwright-cli` + bash | `@function_tool` + MCP registry + Caido + Docker shell | `backend/pkg/tools/registry.go` + Docker terminal/browser |
| **Browser system** | Playwright MCP + recording proxy | Headless browser + dialog `execsignals.go` XSS proof | `playwright-cli` with session isolation | `agent_browser` inside sandbox | Headless browser tool inside container |
| **Evidence handling** | MITM proxy + SHA-256 `blobs/` + clean-room proof check | Append-only `Evidence` (`max 40`), engine-only `Source` tag | Content-addressed `ArtifactRef` + `SastSourceLocation` | Caido proxy records + 64 KiB cap + redaction + SARIF | Msgchain/toolcall/screenshot logs in PG |
| **Verification design** | Proof quotes matched in traffic + optional blind retest | Dedicated read-only `Verifier` (`8 turns / 3m`) + `verify_*` | Dedicated exploitation agents proving real impact | Agent-driven PoC + `counterevidence` / `fix_verification` skills | Adviser/reflector loop (no deterministic promotion gate) |
| **Security boundaries** | Scope tables + egress proxy + `dataEnvelope` + sandbox | `scopeguard` (operator self-protection) + phase/rate guards | Container isolation + global `code_path` deny extension | Docker sandbox + `ActionApprovalGuard` | Docker sandbox + auth policies |
| **Budget controls** | Per-host/turn/rate/token budgets + compaction | Duration, iterations, tokens, tool calls atomically reserved | `SHANNON_MAX_CONCURRENCY`, `SHANNON_AGENT_TIMEOUT_HOURS` | `--max-budget`, `budget_paused` vs. `operator_hold` | Token/context compaction + retries |
| **Model provider system** | Multi-format (`openai`, `anthropic`, `ollama`) + per-profile rate/fields | `Router` + catalog + `KeyStore` + OAuth drivers | Pi `ModelRuntime` + in-memory `RuntimeCredentialStore` | LiteLLM + `openai-agents` + per-effort overrides | 12+ provider packages + `CheckRouting` + `WithFailover` |
| **Test strategy** | Extensive Go unit + PG integration tests | Go unit, scope, ledger, and verifier oracle tests | TS unit tests + pipeline-testing prompt mode | `pytest`, `mypy --strict`, `ruff`, `bandit` | Go unit + build-tagged PG tests + 3-tier Playwright e2e |
| **Maintainability** | High complexity (2,596 files, heavy DB migrations) | Moderate-high (single binary, clear packages) | Moderate (Temporal/Node ops burden) | High for Python teams, but heavy Docker/LiteLLM deps | High ops overhead (PG + pgvector + optional Neo4j/OTel) |
| **Dependencies** | Go, PG, Next.js, Docker, optional Python JEPA | Go, React (compiled), Chrome | Node >=22, pnpm, Temporal, Docker, Typst | Python >=3.12, LiteLLM, Docker, Caido, Go TUI | Go, PG/pgvector, Docker, optional Neo4j/Langfuse/ClickHouse |
| **Maintenance activity** | Very active (`2026-12-25`) | Very active (`2026-12-25`) | Active (`2026-12-21`) | Very active (`2026-12-24`) | Active (`2026-12-08`) |
| **License** | `AGPL-3.0` | `Apache-2.0` | `AGPL-3.0` (notices for MIT/Apache parts) | `Apache-2.0` | `MIT` core + `EULA.md` + `AGPL-3.0` Cloud SDK |

---

## 3. Capability Classification Matrix

| Capability | Classification | AI Look Strategy |
|---|---|---|
| Strict fail-closed URL/host/port/path scope | Already implemented in AI Look | Keep `ScopeEngine` (`scope.py`) authoritative |
| DNS validation, IP pinning, TLS SNI, bounded responses | Already implemented in AI Look | Keep `RequestEngine` (`request.py`) canonical |
| Atomic per-scan/per-origin request budget & concurrency gate | Already implemented in AI Look | Keep `BudgetManager` (`budget.py`) shared |
| Candidate vs. confirmed `Finding` separation & stable fingerprinting | Already implemented in AI Look | Keep `core_engine.py` + `AssessmentOrchestrator` |
| Safe Boolean SQLi & isolated Chromium reflected-XSS verification | Already implemented in AI Look | Keep Phases 5–6; generalize verifier contract in Phase 11 |
| Coverage precedence (`PRESENT > INCONCLUSIVE > BLOCKED > ERROR > SKIPPED > ABSENT`) | Partially implemented | Link `CoverageRecord` fingerprints to `AssetRecord` (Phase 7) |
| Evidence redaction & integrity hashing | Partially implemented | Add SHA-256 `EvidenceArtifact` hashing + tamper check (Phase 7) |
| Persistent Asset Graph (relational SQLite) | Suitable for conceptual adoption | Clean-room `AssetInventory` + `AssetRelationship` in `assets.py` (Phase 7) |
| Persistent Exploration & Hypothesis Ledger | Suitable for conceptual adoption | Clean-room `ExplorationLedger` + `AssessmentLedgerStore` (Phase 7) |
| Prompt-injection untrusted-data nonce envelope | Suitable for conceptual adoption | Clean-room `UntrustedDataEnvelope` in `data_envelope.py` (Phase 7) |
| Model-agnostic Provider Manager & Per-Role Router | Suitable for conceptual adoption | Clean-room shared package replacing hardcoded `AIAnalysisLayer` (Phase 8) |
| Tool Registry & Human Approval Gates | Suitable for conceptual adoption | Declarative `ToolSpec` + risk/approval enum without arbitrary shell (Phase 9) |
| Bounded Autonomous Planner & 5 Specialist Workers | Requires independent implementation | Structured `TestIntent` queue + deterministic offline mode (Phase 9) |
| Multi-role `AuthzMatrix` & Session Vault | Requires independent implementation | Operator-authorized session replay via `RequestEngine` (Phase 10) |
| Clean-room Blind Retest & Finding Retesting | Suitable for conceptual adoption | Deterministic fingerprint-preserving `RetestEngine` (Phase 12) |
| Optional SAST-to-DAST Source Hint Ingestion | Suitable for conceptual adoption | Read-only Adapter 1 → Adapter 2 bridge; optional for black-box (Phase 12) |
| SARIF 2.1.0 report export | Suitable for conceptual adoption | Clean-room exporter behind `Reporter` (Phase 13) |
| Unrestricted Docker shell execution (`exec_command`) | Not appropriate for AI Look | Violates Core rule #12 (no shell bypass) |
| Direct Caido/proxy/curl HTTP bypass paths | Not appropriate for AI Look | Violates Core rule #2 (must use `RequestEngine`) |
| Neo4j / Graphiti / ClickHouse / Temporal stack | Not appropriate for AI Look | Disproportionate operational complexity; SQLite + asyncio suffices |
| Xalgorix-style Email/Cloud/Infrastructure/CMS takeover lanes | Not appropriate for AI Look | Outside Adapter 2 web application/API scope |
| PentAGI phone-home update checks | Not appropriate for AI Look | Violates self-hosted privacy expectations |

### Xalgorix 22-Phase Methodology Mapping

| Xalgorix Phases | Mapping in AI Look |
|---|---|
| 1 (Recon/Surface), 2 (Manual anomalies), 3 (Dir/file discovery) | **Adapter 2** — Phase 7 bounded surface discovery + Phase 9 planner-guided discovery |
| 4 (CORS/Cookie), 5 (Auth/Session), 6 (Injection), 7 (SSRF/XXE), 8 (IDOR/BAC), 9 (API/GraphQL), 10 (File Upload), 12 (Race/Logic), 14 (Open Redirect), 17 (WebSocket) | **Adapter 2** — Staged verification contracts in Phases 10–11 (see Unified Architecture §7) |
| 11 (Deserialization/RCE) | **Adapter 1 (SAST/SCA)** preferred; active RCE payloads forbidden on live targets unless disposable controlled fixture |
| 13 (Subdomain takeover), 15 (Email), 16 (Cloud/Infra), 18 (CMS), 19 (Broken link hijacking) | **Deferred / Out of Adapter 2 core scope** (separate infrastructure assessments) |
| 20 (Exploit verification) | **Adapter 2 Core** — Deterministic verification choke point (`AssessmentOrchestrator`, Phases 5–6 & 11) |
| 21 (Novel anomaly exploration) | **Adapter 2** — Bounded Phase 9 planner hypothesis loop |
| 22 (Final report) | **Core + Reporting** — `FindingsPipeline` + `Reporter` (JSON/CSV now, SARIF 2.1.0 Phase 13) |

---

## 4. Adopted Architectural Ideas Register

| Idea | Reference Repo | Source Files & Symbols | Source Behavior | AI Look Clean-Room Design | Integration Point | Security Implication |
|---|---|---|---|---|---|---|
| Dual Asset + Exploration Graph with asset anchors | ARTEX (`AGPL-3.0`) | `db/assets.go` (`Asset`), `db/exploration.go` (`ExplorationStore`, `checkAnchorAssetsContext`), `db/constants.go` (`Rel*`) | Separate asset inventory and reasoning graph linked by FK-validated anchor rows | `AssetInventory` + `ExplorationLedger` in `assets.py` / `ledger.py`, persisted in 7 SQLite tables (`session.py`) | `AssessmentOrchestrator`, `CoverageCollector`, `Reporter` | Every active `INTENT` must anchor to an `AUTHORIZED` asset (fail-closed `LedgerScopeError`) |
| Worker CAS claim fencing | ARTEX (`AGPL-3.0`) | `db/exploration.go` (`unclaim_token`, `IntentClaimTTL`) | 128-bit random token prevents stale/crashed workers from overwriting settled intents | `claim_intent()` / `start_intent()` / `complete_intent()` / `fail_intent()` enforcing `owner_worker` + 128-bit `claim_token` | `ExplorationLedger` (`ledger.py`) | Prevents race corruption and duplicate active probes |
| Hypothesis close/reopen anti-loop contract | ARTEX (`AGPL-3.0`) | `agent/hypothesis.go` (`upsertHypothesis`) | Requires `close_reason` on close and `new_evidence` + `reopen_reason` to reopen | `transition_hypothesis()` requires linked evidence + `reason` to reject, and `evidence_node_id` + `reopen_reason` to reopen | `ExplorationLedger` (`ledger.py`) | Prevents endless planner loops and unsupported negative claims |
| Nonce-framed untrusted-data envelope | ARTEX (`AGPL-3.0`) | `agent/data_envelope.go` (`dataEnvelope`, `smuggledRunesRe`, `chatTokenRe`) | Random nonce delimiters + stripping invisible Unicode/chat tokens | `UntrustedDataEnvelope` + `sanitize_utf8_text()` (`data_envelope.py`), also applying `redaction.sanitize_snippet()` | `ExplorationLedger.render_for_planner()`, future Phase 8–9 LLM prompts | Defense-in-depth against prompt injection and secret leakage |
| Content-addressed evidence hashing | ARTEX (`AGPL-3.0`) | `evidence/store.go` (`verifyFile`) | Atomic write + SHA-256 verification on read | `EvidenceArtifact.create()` computing canonical `content_sha256` + `verify_hash()` on `load_session()` | `ledger.py`, `session.py` | Detects tampering or corruption of persisted evidence |
| Engine-only proof provenance & hypothesis ledger | Xalgorix (`Apache-2.0`) | `internal/scanctx/ledger.go` (`Hypothesis`, `Evidence.Source`, `EvidenceFindingRef`) | Separates deterministic verifier evidence from model text; links findings by ID | `EvidenceArtifact.is_deterministic_proof` gate required for `PROVES` edges & `HypothesisStatus.PROVEN` | `AssessmentOrchestrator`, `core_engine.Finding` | AI or unverified candidates can never self-promote |
| Multi-role authorization matrix | Xalgorix (`Apache-2.0`) | `internal/agent/authz_matrix.go` (`authzMatrixTool`) | Replays one request across `role-a`, `role-b`, and `anonymous` | Phase 10 `AuthzMatrix` using `RequestEngine` + isolated `SessionVault` | `RequestEngine`, `BudgetManager`, `ExplorationLedger` | Raw credentials never enter prompts, logs, or reports |
| SAST-to-DAST hint reconciliation | Shannon (`AGPL-3.0`) | `apps/worker/src/ai/reconciliation/contracts.ts` (`SastSourceLocation`, `ArtifactInputDigest`) | Content-digested static evidence seeds dynamic verification | Phase 12 optional `SourceHintBundle` from Adapter 1 into Adapter 2 | Adapter 1 → Adapter 2 boundary | Static hints create hypotheses only; never bypass dynamic verification |
| Action risk levels & authoritative report IDs | Strix (`Apache-2.0`) | `strix/core/action_approvals.py`, `strix/tools/agents_graph/tools.py` | Risk-classified approval gates; coordinator reads authoritative store IDs | Phase 9 `ToolSpec` risk/approval metadata; `AssessmentOrchestrator` syncs Core `Finding.id` onto `FINDING_REF` | `orchestrator.py`, Phase 9 `tool_registry.py` | Prevents child/model hallucination of confirmed findings |
| Provider routing checks & non-blocking failover | PentAGI (`MIT` core) | `backend/pkg/providers/routing.go`, `provider/failover.go` | Explicit endpoint/catalog validation + failover honoring context cancellation | Phase 8 shared `ModelProviderManager` + `ModelRouter` | Core / shared AI infrastructure | Prevents silent misconfiguration or budget-overrun failover |

---

## 5. License & Code Reuse Compliance Policy

1. **Zero AGPL contamination:** Do **not** copy code, schemas, SQL, regexes, or prompt templates from `BaaRai/ARTEX` (`AGPL-3.0`), `KeygraphHQ/shannon` (`AGPL-3.0`), or PentAGI's `VXControl Cloud SDK` (`AGPL-3.0`).
2. **Permissive repos (`Apache-2.0`, `MIT`):** Even though `Xalgorix` (`Apache-2.0`), `Strix` (`Apache-2.0`), and `PentAGI` core (`MIT`, subject to `EULA.md` for official binaries/SaaS) permit reuse with copyright/notice retention, AI Look maintains a **clean-room Python implementation** to preserve its stricter security invariants (`ScopeEngine`, DNS-pinned `RequestEngine`, atomic `BudgetManager`, deterministic promotion gates).
3. **Attribution:** This document records architectural lineage and attribution for every conceptually adopted design pattern. Any future direct reuse of a permissively licensed third-party library must add its license text and dependency review before merging.
