# AI Look — Adapter 1 Completion & Engineering Acceptance Audit

**Branch:** `feature/adapter1-completion`  
**Base Commit (`main`):** `65843a97041109d79748b7df4fba842489903420` *(PR #26 merge commit)*  
**Adapter 1 Version / Schema:** `1.0.0` / `adapter1.status.v1`  
**Overall Acceptance Decision:** **`ACCEPTED WITH LIMITATIONS`**

> **Acceptance Boundary:** Adapter 1 is **NOT** declared fully complete while `DockerSandbox` remains `DEFERRED`, multi-ecosystem SCA (Go, Rust, Java/JVM, Ruby, .NET) remains `UNAVAILABLE`, JS/TS/PHP checks remain bounded intra-line patterns (not full AST), and optional Semgrep integration remains external and disabled by default. All static findings emit `FindingStatus.OPEN` with `requires_human_review=True` — Core Engine (`core_engine.py`) remains the sole authority.

---

## 1. Verified Code Baseline

| Surface | Files / Symbols | Role |
|---|---|---|
| Package exports | [`adapters/adapter1/__init__.py`](../adapters/adapter1/__init__.py) | Exports `ADAPTER1_VERSION`, `ADAPTER1_STATUS_SCHEMA_VERSION`, `ADAPTER1_API_LIMITS`, `ADAPTER1_MAX_UPLOAD_BYTES`, and canonical classes/helpers |
| Source ingestion | [`adapters/adapter1/upload.py`](../adapters/adapter1/upload.py) (`FileUploadHandler`, `PreparedWorkspace`, `UploadLimits`, `UploadValidationError`) | Two-phase ZIP & directory ingestion with streaming byte cap, traversal/ADS/reserved-name/symlink/special-file/encrypted/duplicate guards, and guaranteed cleanup |
| Static analysis (SAST) | [`adapters/adapter1/sast.py`](../adapters/adapter1/sast.py) (`SASTAdapter`, `SemgrepEngine`, `redact_snippet`) | Zero-dep Python intra-file AST taint + safe twins + secret redaction + bounded JS/TS/PHP intra-line patterns + optional isolated Semgrep (`--metrics=off`) |
| Dependency analysis (SCA) | [`adapters/adapter1/deps.py`](../adapters/adapter1/deps.py) (`DependencyAdapter`, `LocalAdvisoryProvider`, `KnowledgeOSVProvider`, `UNSUPPORTED_ECOSYSTEMS`) | Python 3.10.11 safe (`tomllib` → `tomli` → stdlib fallback) parsers for PyPI, npm, Packagist; reuses `KnowledgeService.lookup_osv()` |
| Bridge & SARIF | [`adapters/adapter1/bridge.py`](../adapters/adapter1/bridge.py) (`adapter1_status`, `analyze_workspace`, `analyze_zip_archive`, `findings_to_sarif`, `findings_to_source_hints`) | Single source of truth for API limits, honest readiness metadata, SARIF 2.1.0 export, and existing `SourceHintBundle` compatibility |
| Sandbox interface | [`adapters/adapter1/sandbox.py`](../adapters/adapter1/sandbox.py) (`DockerSandbox`) | Explicitly deferred (`available=False`, `NotImplementedError`) |
| FastAPI integration | [`api/app.py`](../api/app.py), [`api/service.py`](../api/service.py) | `GET /api/v1/adapter1/status`, `POST /api/v1/adapter1/analyze-archive` (CSRF, RBAC `X-AILook-Role`, `workspace_id` isolation, arbitrary-path rejection, streaming 10 MiB cap, optional `include_sarif` & `include_source_hints`) |
| Frontend console | [`website/src/pages/CommandCenterPage.tsx`](../website/src/pages/CommandCenterPage.tsx), [`website/src/lib/types.ts`](../website/src/lib/types.ts) | Live read-only Adapter 1 readiness card with loading, error/unavailable, deferred sandbox, and unsupported SCA ecosystem visibility |
| Optional dependencies | [`requirements-adapter1.txt`](../requirements-adapter1.txt) | Commented/optional `semgrep==1.190.0` (LGPL-2.1) excluded from core CI |

---

## 2. Component-by-Component Acceptance Matrix

| Component | Current Implementation State | Evidence | Existing Tests | Dependencies | Known Limitations | Missing Requirements | Acceptance Status |
|---|---|---|---|---|---|---|---|
| **Archive & Directory Upload** | Implemented (Hardened) | `adapters/adapter1/upload.py` (`518` lines) | `tests/test_upload.py` (`27` tests, zero skips) | Python stdlib only | Default API cap `10 MiB` compressed / `50 MiB` extracted / `2,000` files | None for non-operational offline ingestion | **`ACCEPTED`** |
| **Python AST SAST** | Implemented (Offline Zero-Dep) | `adapters/adapter1/sast.py` (`_PythonASTAnalyzer`, secret redaction, safe twins) | `tests/test_adapter1.py::test_python_ast_rules_redaction_and_safe_twins`, `test_fingerprints_invariant_across_temp_workspaces` | Python stdlib `ast` + `core_engine` | Intra-file taint only (no cross-file / inter-procedural tracking) | Cross-file taint requires external engine (e.g., Semgrep) | **`ACCEPTED WITH LIMITATIONS`** |
| **JS/TS & PHP SAST Checks** | Partially Implemented (Pattern Only) | `_JS_PATTERNS` (3 rules), `_PHP_PATTERNS` (3 rules) in `sast.py` | `tests/test_adapter1.py::test_js_and_php_bounded_checks_and_semgrep_mock` | Python stdlib `re` | Bounded intra-line regex checks; **not** full AST taint analysis | Full AST parser/taint engine for JS/TS and PHP | **`ACCEPTED WITH LIMITATIONS`** |
| **PyPI / npm / Packagist SCA** | Implemented (Offline + Cache-First) | `adapters/adapter1/deps.py` (`requirements*.txt`, `pyproject.toml`, `package*.json`, `composer.*`) | `tests/test_adapter1.py::test_sca_all_ecosystems_and_knowledge_osv_provider` | Python 3.10.11 (`tomllib`/`tomli`/stdlib fallback) | Local advisory DB requires operator-supplied JSON; transitive resolution limited to lockfiles | Richer lockfile/version-range coverage | **`ACCEPTED WITH LIMITATIONS`** |
| **KnowledgeService OSV Bridge** | Implemented (Reuses Existing Service) | `KnowledgeOSVProvider` delegates directly to `ai_intelligence.knowledge.KnowledgeService.lookup_osv()` | `tests/test_adapter1.py::test_sca_all_ecosystems_and_knowledge_osv_provider` (mocked, no network) | `ai_intelligence/knowledge.py` | Offline cache-only by default; no live OSV network test in CI | Operator-triggered cache population for live advisories | **`ACCEPTED WITH LIMITATIONS`** |
| **SARIF 2.1.0 Bridge** | Implemented | `findings_to_sarif()` in `bridge.py` (repo-relative POSIX URIs, CWE, fingerprint, `authoritative_confirmation=false`) | `tests/test_adapter1.py::test_sarif_round_trip_source_hints_and_sandbox_status` | None (stdlib) | `startLine` defaults to `1` if evidence omits `line=` | Full SARIF rule `helpUri` / `fullDescription` catalog | **`ACCEPTED`** |
| **SourceHintBundle Compatibility** | Implemented (Zero Model Duplication) | `findings_to_source_hints()` reuses `adapters.adapter2.source_hints.SourceHintBundle`; API exposes `include_source_hints=true` | `tests/test_adapter1.py` (`test_sarif_round_trip_source_hints_and_sandbox_status`, API test) | `adapters/adapter2/source_hints.py` (read-only) | Read-only untrusted hints only; never confirms findings | None (Adapter 2 ingestion remains separate) | **`ACCEPTED`** |
| **FastAPI Integration & RBAC/Workspace** | Implemented | `GET /api/v1/adapter1/status`, `POST /api/v1/adapter1/analyze-archive` (`X-AILook-Role`, `workspace_id`, CSRF, `400/403/413/415`, cleanup) | `tests/test_adapter1.py::test_adapter1_fastapi_endpoints_csrf_limits_and_cleanup` | `fastapi`, `platform_governance.rbac` | Loopback single-operator API; default role `admin` when header omitted for backward compat | External OIDC/SSO auth for multi-tenant deployment | **`ACCEPTED WITH LIMITATIONS`** |
| **Command Center UI Status** | Implemented (Read-Only) | `CommandCenterPage.tsx` shows loading, error fallback, acceptance pill, subcomponent states, deferred sandbox, and unavailable SCA | `website/src/__tests__/app.test.tsx` (status render + HTTP 503 error state tests) | React 19, `api.adapter1Status()` | Read-only visibility (no archive upload form in UI) | Interactive upload UI workflow (if later prioritized) | **`ACCEPTED WITH LIMITATIONS`** |
| **Optional Semgrep Integration** | Partially Implemented (Optional External) | `SemgrepEngine` (`--metrics=off`, explicit timeout, fails explicitly if binary missing) | `tests/test_adapter1.py::test_js_and_php_bounded_checks_and_semgrep_mock` (mocked subprocess) | `semgrep==1.190.0` (LGPL-2.1, optional) | Binary not installed in core CI; not exercised live against a ruleset | Isolated scanning environment + licensed ruleset governance | **`NOT ACCEPTED`** *(live execution unverified)* |
| **`DockerSandbox`** | Deferred | `adapters/adapter1/sandbox.py` (`available=False`, raises `NotImplementedError`) | `tests/test_adapter1.py::test_sarif_round_trip_source_hints_and_sandbox_status` | Container runtime, quotas, deny-by-default network policy, separate authorization | No container execution runtime shipped; `lab/` untouched | Full isolated sandbox runtime & security test suite | **`DEFERRED`** |
| **Go / Rust / Java / Ruby / .NET SCA** | Unavailable | `UNSUPPORTED_ECOSYSTEMS` constant in `adapters/adapter1/deps.py` | Reported honestly in `adapter1_status()` and UI | Ecosystem-specific parsers & OSV mapping | Zero manifest/lockfile parsing implemented | Dedicated parsers & tests per ecosystem | **`UNAVAILABLE`** |

---

## 3. Dependency & Configuration Governance

| Category | Declaration | Notes & Failure Behavior |
|---|---|---|
| **Required Core Runtime** | Python `>=3.10`, `pydantic>=2.0`, `core_engine` (`requirements.txt`) | Zero external scanner binaries required for upload, Python AST SAST, JS/TS/PHP patterns, local SCA, SARIF, or `SourceHintBundle`. |
| **TOML Parser (`pyproject.toml`)** | `tomllib` (Python 3.11+) → `tomli` (optional on 3.10) → bounded stdlib fallback | On Python `3.10.11`, `adapter1_status()["dependencies"]["toml_parser"]` truthfully reports `"stdlib-fallback"` (or `"tomli"` if installed). |
| **API Runtime** | `fastapi==0.162.5`, `uvicorn==0.54.0` (`requirements-api.txt`) | Required only for `/api/v1/adapter1/*` endpoints. |
| **Development / CI Only** | `pytest==9.2.0`, `pytest-asyncio==1.5.0`, `httpx==0.28.1` (`requirements-dev.txt`) | Zero-skip non-scanning tests; no Semgrep or Docker runtime needed. |
| **Optional External Tool** | `semgrep==1.190.0` (LGPL-2.1, commented in `requirements-adapter1.txt`) | Disabled by default (`enable_semgrep=False`). If requested when absent, raises `RuntimeError("semgrep_binary_unavailable")` instead of silently succeeding. |
| **Platform-Specific Notes** | Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), NTFS ADS (`:`), drive prefixes (`C:/`), and UNC paths | Rejected uniformly on **all** platforms inside `adapters/adapter1/upload.py`. |
| **Defaults & Enforced API Limits** | `ADAPTER1_MAX_UPLOAD_BYTES = 10 MiB`, `ADAPTER1_API_LIMITS`: `2,000` files, `5 MiB`/file, `50 MiB` total, depth `16`, compression ratio `100.0` | Single source of truth in `adapters/adapter1/bridge.py`, enforced identically by `api/app.py` and `api/service.py` and echoed by `GET /api/v1/adapter1/status`. |

---

## 4. Requirements-to-Test Traceability

| Requirement | Test Evidence |
|---|---|
| Safe ZIP/dir extraction, traversal/ADS/reserved/symlink/encrypted/bomb/size/cleanup | `tests/test_upload.py` (27 parameterized & lifecycle tests) |
| Python AST rules, safe twins, secret redaction, `OPEN` + human review | `tests/test_adapter1.py::test_python_ast_rules_redaction_and_safe_twins` |
| Temp-dir-invariant Core Engine fingerprints | `tests/test_adapter1.py::test_fingerprints_invariant_across_temp_workspaces` |
| Bounded JS/TS/PHP checks & explicit Semgrep failure / `--metrics=off` contract | `tests/test_adapter1.py::test_js_and_php_bounded_checks_and_semgrep_mock` |
| PyPI/npm/Packagist SCA & `KnowledgeService.lookup_osv` reuse | `tests/test_adapter1.py::test_sca_all_ecosystems_and_knowledge_osv_provider` |
| SARIF 2.1.0 round-trip, `SourceHintBundle`, `DockerSandbox` unavailable | `tests/test_adapter1.py::test_sarif_round_trip_source_hints_and_sandbox_status` |
| Package exports, version/schema, single-source API limits, dependency metadata | `tests/test_adapter1.py::test_adapter1_package_exports_and_status_governance` |
| FastAPI CSRF, RBAC (`viewer` `403`, `analyst` `200`, bad role `400`), `workspace_id`, arbitrary-path block, corrupt ZIP, oversize `413`, `include_source_hints`, cleanup | `tests/test_adapter1.py::test_adapter1_fastapi_endpoints_csrf_limits_and_cleanup` |
| Command Center honest readiness, deferred sandbox, unavailable SCA, HTTP 503 fallback | `website/src/__tests__/app.test.tsx` (2 dedicated Adapter 1 tests) |

---

## 5. Final Acceptance Decision

- **Decision:** **`ACCEPTED WITH LIMITATIONS`**
- **Scope note:** Offline pre-deployment verification tests validate software contracts, input safety, RBAC, workspace isolation, schema integrity, and honest UI status reporting. They do **not** validate live security scanning detection rates or runtime sandbox isolation.
- **Unresolved blockers before full `ACCEPTED` status:**
  1. Isolated `DockerSandbox` runtime design, resource quotas, and explicit authorization outside `lab/`.
  2. Dedicated SCA parsers and advisory mapping for Go, Rust, Java/JVM, Ruby, and .NET.
  3. Full AST taint engines for JS/TS and PHP (replacing bounded intra-line checks).
  4. Optional isolated environment verification and licensing governance for live Semgrep execution (`LGPL-2.1`).
