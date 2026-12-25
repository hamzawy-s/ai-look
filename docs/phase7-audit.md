# Phase 7 Audit — Assessment Session, Asset Intelligence & Persistent Exploration Ledger

**Status: IMPLEMENTED, HARDENED, AND VERIFIED (Branch `phase7/asset-exploration-ledger`).**  
All 319 baseline Phase 0–6 tests and all 12 Phase 7 unit, concurrency, recovery, security-boundary, persistence, and real-`RequestEngine`/Chromium integration tests pass (`331 passed in 67.15s`, 0 failures, 0 skips, 0 warnings, `compileall` exit `0`).

---

## 1. Scope & Verdict

Phase 7 establishes the persistent architectural spine required before introducing an autonomous planner, tool registry, authenticated session vault, or new vulnerability verifiers:

- **Workstream A — Asset Intelligence (`adapters/adapter2/assets.py`)**: 10-type canonical asset model, SHA-256 deduplication, parent-child and typed relationships, fail-closed `ScopeEngine` classification, zero-network passive HTML/header extraction (`PassiveAssetExtractor`), and bounded GET surface discovery (`TargetSurfaceDiscoveryAdapter`) strictly routed through `BaseVulnerabilityAdapter.execute_request()`.
- **Workstream B — Persistent Exploration & Hypothesis Ledger (`adapters/adapter2/ledger.py`, `session.py`)**: Typed causal graph (`GOAL`, `INTENT`, `HYPOTHESIS`, `OBSERVATION`, `EVIDENCE`, `CANDIDATE`, `FINDING_REF`) with 5 edge relations (`SPAWNS`, `DERIVED_FROM`, `YIELDS`, `PROVES`, `TESTED_AGAINST`), 128-bit random `claim_token` worker CAS fencing, hypothesis close/reopen anti-loop guards, SHA-256 `EvidenceArtifact` integrity verification, and transactional `aiosqlite` persistence (`AssessmentLedgerStore`).
- **Prompt-Injection Defense (`adapters/adapter2/data_envelope.py`)**: Code-owned `UntrustedDataEnvelope` and `sanitize_utf8_text()` stripping NUL bytes, lone surrogates, Unicode tag characters, bidi overrides, defanging chat-template tokens, neutralizing embedded marker stems, and applying `redaction.sanitize_snippet()`.
- **Orchestrator & Reporter Integration**: Additive `AssessmentOrchestrator.discover_surface()`, automatic asset/ledger population inside `add_result()`, `assess_sqli()`, `assess_xss()`, and `finalize()`, Core `Finding.id` synchronization onto `FINDING_REF`, and backward-compatible `"assets"` / `"exploration_ledger"` sections in `Reporter.export_scan_result()`.

**No** Phase 8+ AI provider manager, autonomous planner loop, authenticated cookie vault, new vulnerability verifier, or Adapter 3 feature is included.

---

## 2. Architecture & Integration

- `AssessmentSession.from_context(context)` builds the `AssetInventory` (inheriting `allow_private_ips` from `context.request_engine.config` when present), seeds `context.target_url`, creates the `ExplorationLedger`, and adds the root `GOAL` node.
- `AssessmentOrchestrator` enforces the same 4-way identity check (`request_engine`, `scope_engine`, `budget_manager`, `scan_id`) on `discover_surface()` as on `assess_sqli()` and `assess_xss()`.
- During `assess_sqli()`, `finding.fingerprint` is now computed via `self.context.dedup_engine.generate_fingerprint(finding)` immediately prior to `self._raw_findings.setdefault(...)` (matching `assess_xss()`), eliminating a latent Phase 5 `None`-key collision risk when multiple SQLi candidates verify in one scan.
- All `add_result()`, `assess_sqli()`, and `assess_xss()` candidate paths guard `if candidate.evidence:` / `if stored_candidate.evidence:` so seeded test candidates with empty evidence tuples continue to work cleanly.
- `AssessmentLedgerStore` persists 7 SQLite tables (`assessment_sessions`, `assessment_assets`, `assessment_asset_edges`, `assessment_evidence`, `assessment_ledger_nodes`, `assessment_ledger_edges`, `assessment_node_anchors`) with `PRAGMA foreign_keys = ON`.

---

## 3. Threat Model & Enforced Security Boundaries

| Threat / Bypass Scenario | Control | Verification |
|---|---|---|
| Out-of-scope or missing asset targeted by `INTENT` | `LedgerScopeError` raised on `create_intent()` and re-checked on `claim_intent()` | `test_ledger_rejects_out_of_scope_or_missing_intent_assets` |
| Missing or raising `ScopeEngine` | `AssetInventory` fails closed to `AssetScopeStatus.OUT_OF_SCOPE` | `test_asset_scope_fails_closed_when_scope_missing_or_raises` |
| Out-of-scope link inside fetched HTML | Cataloged as `OUT_OF_SCOPE`; never fetched; zero DNS lookups | `test_discover_surface_uses_request_engine_and_never_fetches_out_of_scope` |
| Stale scope after reload from SQLite | `AssetInventory.restore()` recomputes `scope_status` from live `ScopeEngine` | `test_ledger_store_roundtrip_scope_reeval_and_tamper_detection` |
| AI or candidate self-promoting to `PROVEN` / `FINDING_REF` | `HypothesisTransitionError` unless `EvidenceArtifact.is_deterministic_proof=True` with valid SHA-256 | `test_hypothesis_lifecycle_proof_gates_and_reopen_guards` |
| Treating `INCONCLUSIVE`/`BLOCKED` as proof of safety | Cannot transition `INCONCLUSIVE`/`BLOCKED` to `REJECTED`; Phase 6 non-verification maps to `INCONCLUSIVE` | `test_hypothesis_lifecycle_proof_gates_and_reopen_guards`, `test_end_to_end_orchestration_with_asset_ledger_persistence` |
| Reopening closed hypothesis without new evidence | Requires both linked `evidence_node_id` and non-empty `reopen_reason` | `test_hypothesis_lifecycle_proof_gates_and_reopen_guards` |
| Concurrent worker claim overwrite / premature dep execution | 128-bit `claim_token` + `owner_worker` CAS fence (`ClaimConflictError`) and `depends_on` check | `test_intent_cas_claim_fencing_and_dependencies` |
| Prompt injection / hidden Unicode / spoofed markers | `UntrustedDataEnvelope` + `sanitize_utf8_text()` | `test_untrusted_data_envelope_and_secret_redaction` |
| Secret leakage in URLs, headers, HTML links, cookies | Query values omitted; headers/bodies/configured secrets redacted before storage/export | `test_asset_canonical_identity_dedup_and_hierarchy`, `test_untrusted_data_envelope_and_secret_redaction`, `test_discover_surface_uses_request_engine_and_never_fetches_out_of_scope` |
| SQLite tampering with stored evidence, node columns, or anchors | Canonical `content_sha256`, `is_deterministic_proof`, `kind`/`status` column-vs-JSON, `assessment_node_anchors`, `FINDING_REF`, and `PROVEN` proof-edge invariants checked on `save_session()` and `load_session()` (`EvidenceIntegrityError`) | `test_ledger_store_roundtrip_scope_reeval_and_tamper_detection`, `test_sqlite_hypothesis_column_and_anchor_tampering_detected` |
| Concurrent multi-threaded intent claims & interrupted worker crash recovery | Re-entrant `threading.RLock()` guards on `AssetInventory` and `ExplorationLedger`; `recover_interrupted_intents()` resets `CLAIMED`/`RUNNING` intents to `PENDING` and clears `owner_worker`/`claim_token` | `test_concurrent_claim_intent_allows_exactly_one_winner`, `test_recover_interrupted_intents_invalidates_stale_claims` |

---

## 4. Files Added & Modified

**Added:**
- `adapters/adapter2/data_envelope.py`
- `adapters/adapter2/assets.py`
- `adapters/adapter2/ledger.py`
- `adapters/adapter2/session.py`
- `tests/test_phase7_asset_exploration_ledger.py`
- `docs/adapter2-current-state-audit.md`
- `docs/adapter2-reference-repositories.md`
- `docs/adapter2-unified-architecture.md`
- `docs/adapter2-roadmap.md`
- `docs/phase7-audit.md`

**Modified (additive/backward-compatible):**
- `adapters/adapter2/orchestrator.py`
- `reporting/reporter.py`
- `tests/local_vulnerable_app.py` (added `/app/portal`, `/app/search`, `/api/items`; existing fixtures untouched)
- `README.md`

**Protected Files Verified Byte-Identical to `main` (`f938c9d`):**
- `core_engine.py`
- `adapters/adapter2/scope.py`
- `adapters/adapter2/request.py`

---

## 5. Validation Results

Environment: Windows, Python `3.10.11`, project `.venv`, `playwright==1.65.2`, Chromium `159.0.8154.6`.

| Run | Result |
|---|---|
| Pre-sync local Phase 4 snapshot (`D:\AI Look`) | `243 passed in 4.22s` (preserved on `backup/local-phase4-snapshot` `be15c00`) |
| Post-sync Phase 6 baseline (`main` `f938c9d`) | `319 passed in 65.43s`, `compileall` exit `0` |
| Phase 7 focused suite (`tests/test_phase7_asset_exploration_ledger.py`) | `12 passed in 6.71s` (0 failed, 0 skipped, 0 warnings) |
| Full `tests/` regression suite (with Phase 7 hardening) | **`331 passed in 67.15s`** (0 failed, 0 skipped, 0 warnings) |
| `python -m compileall -q core_engine.py adapters reporting tests main.py` | Exit `0` |

*Note:* During development, the first full regression run exposed two Phase 5 tests passing seeded `DetectionCandidate` objects with `evidence=()` into `assess_sqli()`. Guarding `if stored_candidate.evidence:` in `assess_sqli()` and `assess_xss()` (matching `add_result()`) resolved both cleanly without altering Phase 5/6 contracts.

---

## 6. Known Limitations

- `TargetSurfaceDiscoveryAdapter` performs bounded single-hop GET fetching of explicitly supplied seed URLs (`MAX_DISCOVERY_REQUESTS = 16`); automatic recursive crawling is intentionally deferred to the Phase 9 planner.
- `AssetInventory` stores assets in SQLite via `AssessmentLedgerStore` only when the caller supplies `ledger_store` to `AssessmentOrchestrator`; otherwise state remains in memory for the lifetime of the orchestrator.
- `PassiveAssetExtractor` parses static HTML only (`<a href>`, `<script src>`, `<form>`, `<input>`/`<select>`/`<textarea>`) and response headers; JavaScript-rendered client routes require the Phase 9/11 browser workflow.
- `UntrustedDataEnvelope` is a defense-in-depth prompt boundary; deterministic enforcement in `ScopeEngine`, `BudgetManager`, and `AssessmentOrchestrator` remains authoritative.
- `main.py` still contains its pre-existing `pipeline.db.connect()` bug (`AttributeError`; scheduled for Phase 13).
- Protected untracked local file `report_candidate-identity.json` (generated by Phase 5 test execution) is preserved untouched and excluded from commits.

---

## 7. Git Delivery

- Pre-sync local Phase 4 snapshot preserved at `backup/local-phase4-snapshot` (`be15c00`).
- Local `main` synced to `origin/main` (`f938c9d1124e76ffef77b3c47c1972bd63a7fdf4`).
- Phase 7 commits on `phase7/asset-exploration-ledger`: `a6df70f` (architecture docs), `4a34c59` (core Phase 7 implementation), `0fe0671` (initial Phase 7 audit), plus the hardening commit (`RLock`, stricter SQLite/proof tamper checks, `recover_interrupted_intents()`, stale edge/anchor cleanup, and 3 added tests).
- Delivery via Pull Request targeting `main` (see commit/PR record in repository history).
