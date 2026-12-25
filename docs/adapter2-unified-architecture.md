# Adapter 2 Unified Architecture Blueprint

**Status:** Target Architecture (Phase 7 implemented; Phases 8–13 specified)  
**Design Goal:** Evolve Adapter 2 into a unified, model-agnostic, evidence-driven autonomous live web application and API penetration testing engine without weakening AI Look's Core Engine, security invariants, or lifecycle boundaries.

---

## 1. System Context & Lifecycle Separation

AI Look keeps one authoritative **Core Engine** (`core_engine.py`) and three strictly separated lifecycle adapters. **Adapter 3 responsibilities (scheduling, cross-scan regression comparison, client monitoring SDK, and notification dispatch) MUST NOT move into Adapter 2.**

```mermaid
flowchart TD
    subgraph CORE["Shared Core Engine and Infrastructure"]
        FP["FindingsPipeline and DatabaseManager"]
        DEDUP["DeduplicationEngine and RiskScoringEngine"]
        AI["Shared ModelProviderManager and ModelRouter (Phase 8)"]
        BUS["Notification EventBus"]
    end

    subgraph A1["Adapter 1: Pre-Deployment Analysis"]
        SAST["SAST / SCA / Secrets / Sandbox"]
        HINTS["Optional SourceHintBundle (read-only)"]
    end

    subgraph A2["Adapter 2: Authorized Live Pentesting"]
        SCOPE["ScopeEngine (fail-closed)"]
        BUDGET["BudgetManager and Concurrency Gate"]
        REQ["Canonical RequestEngine (DNS-pinned)"]
        SESS["AssessmentSession: AssetInventory and ExplorationLedger (Phase 7)"]
        PLAN["Planner and 5 Specialist Workers (Phase 9)"]
        TOOLS["Declarative ToolRegistry and Approval Gates (Phase 9)"]
        AUTH["SessionVault and AuthzMatrix (Phase 10)"]
        VER["Deterministic Verifiers (SQLi, XSS, Phase 11+)"]
        ORCH["AssessmentOrchestrator (single promotion gate)"]
        RET["RetestEngine (Phase 12)"]
    end

    subgraph A3["Adapter 3: Continuous Security Partner"]
        SCHED["Scan Scheduler"]
        REG["Regression Engine"]
        SDK["Client Monitoring SDK"]
    end

    SAST --> FP
    HINTS -. "optional untrusted seeds (Phase 12)" .-> SESS
    SCOPE --> REQ
    BUDGET --> REQ
    PLAN --> TOOLS
    TOOLS --> AUTH
    TOOLS --> REQ
    REQ --> VER
    SESS <--> PLAN
    SESS <--> ORCH
    VER --> ORCH
    AUTH --> ORCH
    RET --> ORCH
    ORCH --> DEDUP
    ORCH --> FP
    AI -. "advisory planning and explanation only" .-> PLAN
    AI -. "eligible PRESENT findings only" .-> FP
    SCHED -. "triggers" .-> A1
    SCHED -. "triggers" .-> A2
    FP -. "history" .-> REG
    SDK -. "events" .-> BUS
```

---

## 2. Core Non-Negotiable Security Rules

1. Scope authorization runs **before** DNS resolution or network access (`ScopeEngine`).
2. All HTTP/browser requests flow through `BaseVulnerabilityAdapter.execute_request()` → `RequestEngine`.
3. All detectors, verifiers, discovery adapters, and workers share one per-scan `BudgetManager`.
4. DNS validation, single-hop IP pinning, TLS verification, and `trust_env=False` remain enforced.
5. Redirects undergo per-hop authorization (or explicit `follow_redirects=False` where required for exact budget/proof guarantees).
6. Response sizes, request sizes, timeouts, and concurrency remain strictly bounded.
7. `DetectionCandidate` objects remain separate from confirmed Core `Finding` records.
8. Only a matching deterministic `VERIFIED` report with `is_deterministic_proof=True` evidence may promote a candidate.
9. `INCONCLUSIVE`, `BLOCKED`, `SKIPPED`, `NOT_TESTED`, and `ERROR` are never treated as proof of security.
10. Evidence is redacted, SHA-256 hashed, and linked to its asset, hypothesis, candidate, and assessment.
11. AI models may plan, correlate, explain, and recommend, but **never** confirm vulnerabilities or expand scope.
12. No unrestricted shell or direct browser/proxy network path may bypass `ScopeEngine`, `BudgetManager`, or `RequestEngine`.

---

## 3. Subsystem Specifications (Workstreams A–I)

### A. Asset Intelligence (`adapters/adapter2/assets.py` — Phase 7)

- **Storage Decision:** SQLite relational tables with typed in-memory adjacency (`AssetInventory` + `AssetRelationship`), **not** Neo4j. AI Look's single-node Python/SQLite footprint needs zero extra database daemons, preserves transactional consistency with `core_engine.py`, and supports fast indexed queries by `asset_id`, `scope_status`, `asset_type`, and `coverage_fingerprint`.
- **10 Asset Types:** `ROOT_DOMAIN`, `SUBDOMAIN`, `HOST`, `IP_ADDRESS`, `SERVICE`, `APPLICATION`, `API`, `ENDPOINT`, `PARAMETER`, `AUTH_SURFACE`.
- **Identity & Deduplication:** Canonical 64-char SHA-256 `compute_asset_id(asset_type, canonical_key)`. Trailing slashes, default ports (`80`/`443`), hostname case, and trailing DNS dots are normalized. Duplicate observations preserve `first_seen`, advance `last_seen`, and increment `observation_count`.
- **Relationships:** `CONTAINS` (hierarchy root → subdomain/host → service → app/api → endpoint → parameter), `RESOLVES_TO` (host → pinned IP), `PROTECTED_BY` (endpoint → auth surface), `LINKS_TO` (endpoint → discovered endpoint).
- **Scope Classification:** Always computed fail-closed from `ScopeEngine` (`AUTHORIZED` or `OUT_OF_SCOPE`; missing/erroring scope marks everything `OUT_OF_SCOPE`). Out-of-scope links discovered passively are cataloged as `OUT_OF_SCOPE` and never fetched.
- **Provenance & Coverage:** Tracks `DiscoverySource` (`TARGET_SEED`, `PASSIVE_HTTP`, `PASSIVE_HTML`, `PASSIVE_HEADER`, `DNS_PIN`, `ADAPTER_OBSERVATION`, `OPERATOR_DECLARED`), sanitized provenance, passive `BackendFingerprinter` technologies, and linked `CoverageRecord` fingerprints.
- **Bounded Discovery:** `TargetSurfaceDiscoveryAdapter` inherits `BaseVulnerabilityAdapter`, caps seed requests (`MAX_DISCOVERY_REQUESTS = 16`), sends GET with `follow_redirects=False` through `execute_request()`, and feeds analyzable responses into zero-network `PassiveAssetExtractor`.

### B. Exploration & Hypothesis Ledger (`adapters/adapter2/ledger.py`, `session.py` — Phase 7)

- **Node Kinds:** `GOAL`, `INTENT`, `HYPOTHESIS`, `OBSERVATION`, `EVIDENCE`, `CANDIDATE`, `FINDING_REF`.
- **Edge Relations:** `SPAWNS`, `DERIVED_FROM`, `YIELDS`, `PROVES`, `TESTED_AGAINST`.
- **Hypothesis Lifecycle:** `OPEN`, `TESTING`, `SUPPORTED`, `PROVEN`, `REJECTED`, `INCONCLUSIVE`, `BLOCKED`, `EXHAUSTED`.
  - `SUPPORTED` is reached when a `DetectionCandidate` is linked — **never** `PROVEN`.
  - `PROVEN` requires a `PROVES` edge to a `FINDING_REF` backed by `EvidenceArtifact.is_deterministic_proof == True`.
  - `REJECTED` requires non-empty `reason` and at least one linked `OBSERVATION` or `EVIDENCE` node (negative control). `INCONCLUSIVE`/`BLOCKED`/`SKIPPED`/`ERROR` never reject a hypothesis.
  - Reopening `REJECTED`/`EXHAUSTED` requires **both** `evidence_node_id` and `reopen_reason`.
- **Worker Ownership & CAS Fencing:** `claim_intent()` validates all anchored assets are `AUTHORIZED` (raising `LedgerScopeError` otherwise), checks `depends_on` intents are `COMPLETED`, assigns `owner_worker`, and mints a 128-bit `claim_token`. `start_intent()`, `complete_intent()`, and `fail_intent()` verify both `owner_worker` and `claim_token` (`ClaimConflictError` on mismatch).
- **Persistence:** `AssessmentLedgerStore` (`aiosqlite`, `PRAGMA foreign_keys = ON`) persists 7 tables (`assessment_sessions`, `assessment_assets`, `assessment_asset_edges`, `assessment_evidence`, `assessment_ledger_nodes`, `assessment_ledger_edges`, `assessment_node_anchors`) inside atomic transactions, verifies every `EvidenceArtifact.content_sha256` on load (`EvidenceIntegrityError` on tampering), and re-evaluates `AssetScopeStatus` against the live `ScopeEngine` on reload.

### C. Autonomous Planner (`adapters/adapter2/planner.py` — Phase 9 Target)

- Reads `AssetInventory`, `CoverageCollector`, `ExplorationLedger` (via `render_for_planner(UntrustedDataEnvelope)`), remaining `BudgetManager` reservations, and LLM token/cost allowance.
- Emits schema-validated `TestIntent` proposals targeting **only** `AUTHORIZED` assets and registered `ToolSpec` capabilities.
- **Deterministic Offline Mode:** When `ai.enabled: false`, a rule-based planner generates standard intents from discovered `ENDPOINT`, `PARAMETER`, and `AUTH_SURFACE` assets so AI Look works reliably without any LLM.
- **Stopping Rules:** Stops deterministically when (1) no actionable `PENDING` intents or eligible hypotheses remain, (2) all remaining hypotheses are terminal or `BLOCKED`, or (3) the request/time/token budget floor is reached.
- **Authority Boundary:** The planner **cannot** mutate `ScopeEngine`, override tool approval gates, or mark findings `PROVEN`.

### D. Worker Coordination (`adapters/adapter2/workers.py` — Phase 9 Target)

Consolidates specialist execution into **5 non-overlapping workers** (avoiding PentAGI's 12-role overhead):

| Worker | Responsibility | Allowed Capabilities |
|---|---|---|
| `ReconDiscoveryWorker` | Bounded surface discovery, passive HTML/header/JS extraction, technology tagging | `PASSIVE`, `SAFE_ACTIVE` GET discovery |
| `AuthzSessionWorker` | Authenticated surface mapping, multi-role `AuthzMatrix` (IDOR/BOLA, BFLA, session hygiene) | `SAFE_ACTIVE` approved-identity replay |
| `ServerInjectionWorker` | Safe SQLi screening, SSRF/LFI/CMDi controlled-fixture probes, API/GraphQL checks | `SAFE_ACTIVE` bounded parameter checks |
| `ClientBrowserWorker` | Isolated Chromium reflected/DOM/stored XSS screening and proof capture | `SAFE_ACTIVE` `RequestEngine`-routed browser |
| `IndependentVerificationWorker` | Skeptical replay/verification of candidates using class-specific deterministic contracts | Read-only verification contracts only (no spawning, no direct finding submission) |

Every worker operates with explicit `claim_token` ownership, bounded turn/time deadlines, cancellation propagation, the shared `BudgetManager` semaphore, and structured `WorkerResult` outputs written back to `ExplorationLedger`.

### E. Tool Registry (`adapters/adapter2/tool_registry.py` — Phase 9 Target)

Every capability registers a declarative `ToolSpec`:
- `name`, `description`, `purpose`.
- Pydantic `input_schema` and `output_schema` (strict validation; reject unknown fields).
- `scope_extractor`: extracts every target URL/method prior to invocation and verifies `ScopeEngine.is_authorized()`.
- `risk_level`: `PASSIVE`, `SAFE_ACTIVE`, `STATE_CHANGING`, `PRIVILEGED`.
- `approval_level`: `AUTO`, `OPERATOR_REQUIRED`, `FORBIDDEN`.
- `resource_cost`: estimated HTTP request reservations + max duration + token budget.
- `supported_evidence_kinds`: e.g. `HTTP_EXCHANGE`, `BOOLEAN_DIFFERENTIAL`, `BROWSER_EXECUTION`, `CALLBACK_MATCH`.

No arbitrary model-generated shell commands are exposed.

### F. Traffic & Evidence Intelligence (Phase 7 Foundation + Phase 11 Extension)

- **Why `RequestEngine` over an external MITM proxy:** Routing both HTTP adapters and Playwright Chromium through `RequestEngine` enforces single-hop DNS validation, IP pinning, TLS verification, `trust_env=False`, and atomic budget accounting *inside* the process — eliminating an entire class of proxy SSRF/DNS-rebinding bypasses and avoiding external daemon dependencies (e.g., Caido).
- **Evidence Artifact Contract (`EvidenceArtifact` in `ledger.py`):** Stores `evidence_id`, `session_id`, `kind`, sanitized `summary`, `source`, `is_deterministic_proof`, canonical `content_sha256`, redacted `request_method`/`request_url`, `response_status`, `matched_signature`, `elapsed_ms`, and 4-way linkage (`asset_ids`, `hypothesis_id`, `candidate_fingerprint`, `finding_fingerprint`).
- **Retention & Hygiene:** Full raw request/response bodies containing ambient credentials are never retained in ledger metadata or reports. Future Phase 11 extensions add optional redacted screenshot hashes and bounded retention/GC policies for artifact blobs.

### G. Authenticated Assessment (`adapters/adapter2/auth_session.py` — Phase 10 Target)

- **Identity Profiles:** Operator-declared `IdentityProfile` entries (`anonymous`, `role_a`, `role_b`, `admin`) stored inside an isolated `SessionVault` (encrypted at rest or ephemeral in-memory).
- **Import & Lifecycle:** Supports browser session export (`storage_state`), HAR header/cookie import, expiration tracking, and automatic revocation detection (unexpected `401`/`302 -> /login` marks the identity `EXPIRED` and pauses dependent intents as `BLOCKED`).
- **Transport Isolation:** Adds an opt-in per-call ephemeral header/cookie injection contract to `RequestEngine` while keeping ambient `httpx.AsyncClient` cookie clearing and cross-origin credential stripping enabled.
- **Credential Protection:** Every imported cookie/bearer/token secret is registered with redaction scrubbing before execution so raw secrets never enter LLM prompts, logs, `EvidenceArtifact`s, or JSON/CSV reports.
- **Phased Workflow:** Passive authenticated endpoint inventory runs first; active `AuthzMatrix` replay compares identical authorized requests across identities via `ScopeEngine` + `BudgetManager`.

### H. Independent Verification (`adapters/adapter2/verification.py` — Phase 11 Target)

- Generalizes Phase 5 (`SQLiVerifier`) and Phase 6 (`XSSVerifier`) behind a shared `VerificationContract` / `VerificationReport` protocol returning `VERIFIED`, `REJECTED` / `NOT_CONFIRMED`, `INCONCLUSIVE`, `BLOCKED`, `NOT_TESTED`, or `ERROR`.
- Verifier receives: candidate fingerprint, original input context, verification contract, `ScopeEngine`, shared `BudgetManager`, and original redacted evidence.
- Single promotion choke point in `AssessmentOrchestrator`: only a matching `VERIFIED` report with `is_deterministic_proof=True` promotes a `DetectionCandidate` into `core_engine.FindingsPipeline`.
- Optional clean-room blind replay pass (inspired by ARTEX) may run for `HIGH`/`CRITICAL` findings before final human sign-off.

### I. Retest Engine (`adapters/adapter2/retest.py` — Phase 12 Target)

- Accepts a target finding fingerprint (from `DeduplicationEngine.fingerprint_for`) or a list of previously confirmed `Finding`s.
- Re-executes the stored deterministic `VerificationContract` using fresh scope/budget authorization.
- Compares prior vs. new `EvidenceArtifact` SHA-256 hashes and outcomes:
  - `VERIFIED` → `PRESENT` (Core transitions `OPEN`/`CONFIRMED`, or `FIXED` → `REOPENED`).
  - Complete negative-control `REJECTED`/`NOT_CONFIRMED` → `ABSENT` (Core transitions to `FIXED`).
  - `INCONCLUSIVE`/`BLOCKED`/`NOT_TESTED`/`ERROR` → `NOT_TESTED` (preserves prior status; never marks `FIXED`).
- Core `FindingsPipeline` remains the sole authority for lifecycle transitions and persistence.

---

## 4. Vulnerability Assessment Expansion Contracts

| # | Vulnerability Family | Discovery Method | Candidate Generation | Deterministic Verification Contract | Safety Restrictions | Evidence Requirements | Coverage Semantics | Key Limitations | Controlled Fixture & Tests |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **SQLi (Boolean — Phase 5 done)** | `scan_parameter_safe` AND controls | Differential on 3 interleaved rounds | `SQLiVerifier`: 9 usable exchanges, baseline==TRUE != FALSE | GET-only, numeric/bare string, no redirects, no writes/sleep | Sample hashes, lengths, statuses, neutralization flags | `VERIFIED→PRESENT`, `NOT_CONFIRMED→ABSENT`, else `INCONCLUSIVE/SKIPPED/ERROR` | Conservative grammar; SQLite fixture only | `tests/test_phase5_sqli_verification.py` (51 tests) |
| 2 | **Reflected XSS HTML body (Phase 6 done)** | Inert `AILOOKREFLECT` marker | Unique parsed HTML body text node | `XSSVerifier`: fresh Chromium executes exact 192-bit token | Unauth GET, RequestEngine-routed, no WS/SW/downloads/redirects | Token SHA-256, parsed proof flag, complete route telemetry, cleanup | `VERIFIED→PRESENT`, else `INCONCLUSIVE/BLOCKED/SKIPPED/ERROR` | HTML body text only | `tests/test_phase6_xss_verification.py` (25 tests) |
| 3 | **Stored XSS** | Inert marker submitted to owned test object | Marker re-read on subsequent GET | Fresh isolated Chromium executes token on render endpoint | `OPERATOR_REQUIRED` on non-test-object writes; cleanup required | Submit + render exchanges, token SHA-256, cleanup flag | Same as XSS | Needs tracked disposable test objects | Local submit+view SQLite fixture; unit + browser integration |
| 4 | **DOM-based XSS** | Passive JS sink/source analysis + inert marker | URL hash/query lands in DOM sink | Chromium executes unique token via client-side sink | Same browser isolation as Phase 6 | Sink trace + token SHA-256 + complete telemetry | Same as XSS | Dynamic frameworks may evade static hint | Local SPA sink fixture; unit + browser integration |
| 5 | **Reflected XSS (Attr / JS string)** | Inert marker in attribute/script-string AST | Context classifier confirms breakout-relevant unescaped chars | Context-specific minimal token proof in Chromium | Same as Phase 6 | Parsed context + token SHA-256 | Same as XSS | CSP/nonces may block execution | Local attr & JS-string fixtures; unit + browser |
| 6 | **SSRF** | URL-like parameter discovery | Benign probe using **owned allowlisted callback** | Exact nonce received by owned callback listener | Zero metadata (`169.254.169.254`) or internal-IP probes unless disposable local fixture | Request record + matching callback nonce timestamp | `PRESENT` only on nonce match; no callback server → `SKIPPED` | Requires owned callback receiver | Local loopback callback fixture; unit + integration |
| 7 | **LFI / Path Traversal** | File/path parameter discovery | Relative traversal toward **test-owned sentinel file** | Exact unique sentinel token returned + missing-file negative control | Zero `/etc/passwd`, `win.ini`, or OS file probes | Control vs. sentinel body hashes | No disposable fixture → `SKIPPED` | Fixture-scoped unless explicit policy | Temp sentinel file fixture; unit + integration |
| 8 | **Command Injection** | Command/exec-like parameter heuristic | Inert syntax indicator against controlled fixture | Exact unique deterministic marker echoed without shell side effects | Zero arbitrary commands or destructive syntax on live targets | Control vs. marker differential | Unconfigured → `SKIPPED` | Never sends live shell exploits | Controlled local fixture returning fixed marker |
| 9 | **Broken Authentication** | Auth-surface discovery (`AUTH_SURFACE`) | Missing lockout/default-token/bypass differential | Repeated deterministic unauthenticated vs. authenticated access comparison | Strictly bounded attempts (no credential stuffing/brute force) | Redacted status/body differential | `PRESENT` only on proven bypass | Low-rate policy avoids lockout DoS | Local auth-bypass fixture; unit + integration |
| 10 | **IDOR / BOLA** | Resource ID params + `AuthzMatrix` | Role B / anonymous receives 2xx matching Role A | Multi-role replay with object-owned marker check + negative nonexistent-ID control | Operator-provisioned test accounts only; read-only GET first | Redacted 3-way matrix (Role A / Role B / Anon) + ownership marker | Requires ≥2 identities; else `SKIPPED` | Needs test accounts owning distinct objects | Local 2-user REST fixture; unit + integration |
| 11 | **BFLA** | Privileged route discovery | Lower-role identity reaches admin endpoint | Role differential + non-existent route control | Read-only methods by default; writes require approval | Redacted role matrix | Requires ≥2 identities | State-changing admin routes gated | Local RBAC fixture; unit + integration |
| 12 | **REST API Security** | OpenAPI/JSON path discovery | Mass-assignment / unexpected method / schema drift | Controlled field reflection on owned test object | No destructive mutations on foreign records | Request/response schema diff | Missing spec/write approval → `SKIPPED` | Semantic authz needs roles | Local OpenAPI fixture; unit + integration |
| 13 | **GraphQL Security** | `/graphql` passive discovery | Introspection enabled / unauth field access | Deterministic introspection response / role matrix query | Bounded query depth (no DoS nesting) | Redacted GraphQL response diff | Disabled introspection = `ABSENT` for that check only | Schema exposure alone is `INFO`/config | Local GraphQL fixture; unit + integration |
| 14 | **Business Logic** | Declared workflow/state discovery | Out-of-order step or negative-quantity anomaly | Replay against operator-declared invariant on disposable test object | Strictly `OPERATOR_REQUIRED` for financial/order flows | Step sequence + invariant violation proof | Undeclared invariants → `SKIPPED` | Cannot infer domain rules blindly | Local cart/workflow fixture; unit + integration |
| 15 | **File Upload Security** | `<input type="file">` / multipart forms | Benign MIME/extension test file accepted & served | Upload benign inert marker, fetch back verifying unsafe Content-Type/execution | Never upload executable shells; delete test object | Upload + retrieval headers/MIME/hash | No test-object cleanup → `INCONCLUSIVE` | Storage isolation may be async | Local upload fixture; unit + integration |
| 16 | **Session Management** | `Set-Cookie` / logout flow inspection | Missing `HttpOnly`/`Secure`/`SameSite`; session valid post-logout | Deterministic cookie-attribute check & post-logout replay | Never log raw session cookies | Attribute flags (no cookie values) + replay status | Passive check = `ABSENT`/`PRESENT`; logout needs auth | Token TTL varies per app | Local session fixture; unit + integration |
| 17 | **CSRF** | State-changing forms/endpoints + cookie auth | Missing/optional CSRF token + permissive `SameSite` | Cross-origin header replay on **disposable test object** | `OPERATOR_REQUIRED` on live state changes | Control (with token) vs. forged-origin replay | Bearer-only APIs → `NOT_APPLICABLE`/`ABSENT` | Requires cookie-auth state change | Local CSRF fixture; unit + integration |
| 18 | **Security Misconfiguration / CORS / WebSocket / Race** | Header/CORS/WS/concurrency surface | Credentialed wildcard/reflected Origin; WS missing Origin/auth; barrier race anomaly | CORS reflected Origin + `ACAC: true` check; WS handshake auth test; bounded barrier race (`OPERATOR_REQUIRED`) | Races limited to small N on disposable test objects; CORS/headers only | Exact header/handshake/timing proof | Headers alone = `INFO`; race unapproved → `SKIPPED` | Race tests sensitive to network jitter | Local CORS, WS, and balance-race fixtures |

---

## 5. Model-Agnostic AI Architecture (Shared Core Infrastructure — Phase 8)

AI Look **must not** implement a separate model manager inside Adapter 2 or lock itself to one vendor. Phase 8 introduces a shared `adapters/shared/ai/` (or `core_ai/`) layer used by Core, Adapter 1, Adapter 2, and Adapter 3.

### 5.1 Provider Categories & Profiles

| Category | Examples | Protocol |
|---|---|---|
| `OPENAI_COMPATIBLE` | OpenAI, DeepSeek, Qwen (DashScope), custom gateways | `/v1/chat/completions` (or Responses) |
| `NATIVE_PROVIDER` | Anthropic Messages, Google Gemini `generateContent` | Native REST SDK/HTTPX |
| `AGGREGATOR` | OpenRouter | OpenAI-compatible with routing headers |
| `CUSTOM_ENDPOINT` | Enterprise gateways, internal proxies | Configurable URL, headers, `max_tokens` field |
| `LOCAL_INFERENCE` | Ollama, `llama.cpp`, vLLM | Keyless or token-authenticated loopback/LAN HTTP |

Each registered model profile stores: `provider_id`, `display_name`, `category`, `base_url`, `model_id`, `protocol`, `encrypted_api_key_ref`, `enabled`, `context_window_tokens`, `max_output_tokens`, `rate_limit_rpm`, `cost_per_1k_input`, `cost_per_1k_output`, `custom_params`, `is_default`, `fallback_model_id`, and `health_state`.

### 5.2 Secret Protection & Accounting

- API keys are encrypted at rest (OS keyring or external master key via environment/secret manager) — **never** stored in `config.yaml`, SQLite plaintext, logs, or exception messages.
- `test_connection()` runs a bounded minimal probe before activating a new profile.
- Every call accounts `input_tokens`, `output_tokens`, latency, and estimated cost against **per-model** and **per-task** budgets. Failover to `fallback_model_id` honors context cancellation and refuses to silently exceed configured budgets.
- Never assume a consumer chat subscription includes programmatic API credits.

### 5.3 Per-Role Model Router

| Role | Default | Purpose |
|---|---|---|
| `assessment_planner` | Configurable (fallback: global default) | Structured `TestIntent` proposals from framed ledger |
| `recon_reasoning` | Configurable (smaller/fast model eligible) | Endpoint/parameter prioritization |
| `hypothesis_analysis` | Configurable | Hypothesis triage and deduplication hints |
| `attack_chain_reasoning` | Configurable | Correlating multi-step findings/observations |
| `evidence_interpretation` | Configurable | Summarizing redacted evidence for humans |
| `report_generation` | Configurable | Executive narrative & remediation text |
| `general_security_assistant` | Configurable | Operator Q&A over assessment state |

### 5.4 Fine-Tuned AI Look Model Strategy (Planned Research Track)

Fine-tuning is **planned, not completed**. Before spending compute on training:

1. **Define measurable tasks:** Structured `TestIntent` JSON generation, hypothesis prioritization, false-positive critique, and remediation synthesis (**never** deterministic vulnerability confirmation).
2. **Build an evaluation benchmark first:** Curated held-out scenarios comparing (a) frontier prompting, (b) prompting + RAG over OWASP/security knowledge, and (c) LoRA/QLoRA fine-tuning.
3. **Base model selection criteria:** 7B–14B permissively licensed (`Apache-2.0`) coding/reasoning models (e.g., Qwen2.5-Coder / Qwen3 class) deployable locally via vLLM, `llama.cpp`, or Ollama.
4. **Dataset design:** Permissively licensed, redacted security assessment trajectories in strict JSONL schema with human-verified labels (zero raw customer secrets or unauthorized target captures).
5. **Decision gate:** Proceed with LoRA/QLoRA only if prompting + RAG fails to meet accuracy, latency, privacy, or local-inference cost targets.

---

## 6. Autonomous Security Threat Model & Controls

| Threat | Control | Enforced By |
|---|---|---|
| Scope expansion by LLM or hostile redirect | Fail-closed allowlist check before DNS/connect; every `INTENT` must anchor to `AUTHORIZED` asset | `ScopeEngine`, `RequestEngine`, `ExplorationLedger` (`LedgerScopeError`) |
| Prompt injection inside target HTML/headers/bodies | Nonce-framed `UntrustedDataEnvelope` stripping Unicode tags, bidi overrides, chat tokens, and spoofed markers | `data_envelope.py` |
| Secret/credential leakage into LLM, ledger, or reports | Redaction of URL query secrets, headers, body patterns, and `configure_secrets()` before retention | `redaction.py`, `EvidenceArtifact.create()`, future `SessionVault` |
| Evidence tampering in SQLite | Canonical SHA-256 `content_sha256` verified on every `save_session` and `load_session` | `EvidenceArtifact.verify_hash()`, `AssessmentLedgerStore` |
| Hallucinated or unverified finding promotion | `PROVEN` requires `is_deterministic_proof=True` + `PROVES` edge + matching verification report | `AssessmentOrchestrator`, `ExplorationLedger` |
| Race condition / stale worker corruption | 128-bit `claim_token` + `owner_worker` CAS fencing on intents | `ExplorationLedger` (`ClaimConflictError`) |
| Budget exhaustion / DoS against target | Shared atomic `BudgetManager` + concurrency semaphore across all adapters/workers | `BaseVulnerabilityAdapter.execute_request()` |
| Unrestricted shell/browser bypass | Zero arbitrary shell tool; Chromium traffic routed exclusively via `RequestEngine` | `XSSVerifier`, Phase 9 `ToolRegistry` |
| Malicious provider endpoint / runaway LLM spend | Per-model + per-task token/cost caps, timeout, circuit-breaker, `test_connection()` | Phase 8 `ModelProviderManager` |
