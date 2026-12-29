# Adapter 1 Architecture Decision Record (ADR)

- **Status:** Accepted (Phase 2 of `integration/qlora-adapter1-completion`)
- **Authority:** Core Engine (`core_engine.py`) remains sole authoritative owner of `Finding` identity, fingerprinting, deduplication, and lifecycle. Adapter 2 remains sole owner of DAST and dynamic verification.

## 1. Decision Summary

Adapter 1 adopts **Option C — Hybrid Single-Canonical Architecture**:

| Layer | Canonical Module | Choice & Rationale |
|---|---|---|
| Source Ingestion | `adapters/adapter1/upload.py` | Reworked from PR #5 `FileUploadHandler` with BOM removal, streaming cumulative byte enforcement, Windows reserved device names, ADS rejection, symlink/special-file/encrypted rejection, duplicate/case-collision/conflict guards, configurable temp root, context-manager semantics, and concurrency isolation. |
| SAST | `adapters/adapter1/sast.py` | Single canonical `SASTAdapter`. Ships a zero-dependency offline built-in engine (Python intra-file AST taint analysis adapted & hardened from `Bodaxxt/ai-look`, plus bounded JS/TS & PHP static pattern checks) AND an optional isolated `SemgrepEngine` backend (`enable_semgrep=False` by default, `--metrics=off`, explicit timeout, fail-explicit if binary missing). |
| SCA | `adapters/adapter1/deps.py` | Single canonical `DependencyAdapter` supporting PyPI (`requirements*.txt`, `pyproject.toml`), npm (`package.json`, `package-lock.json`), and Packagist (`composer.json`, `composer.lock`). Python 3.10.11 safe (`tomllib` → `tomli` → bounded stdlib fallback). Reuses existing `ai_intelligence/knowledge.py::KnowledgeService.lookup_osv()` cache-first client (no second vulnerability DB) plus offline `LocalAdvisoryProvider`. |
| Bridge / SARIF | `adapters/adapter1/bridge.py` | Emits SARIF 2.1.0 and converts static findings into the **existing** `adapters/adapter2/source_hints.py::SourceHintBundle` without duplicating data models. |
| Sandbox | `adapters/adapter1/sandbox.py` | **Deferred / Unavailable.** No isolated container execution engine is shipped in this phase; Docker Lab (`lab/`) is untouched. `DockerSandbox.status()` truthfully reports `available=False` and `run()` raises `NotImplementedError`. |
| Optional Scanner Deps | `requirements-adapter1.txt` | Optional external scanner declaration (`semgrep==1.190.0`, LGPL-2.1, commented/optional). Never added to `requirements-dev.txt` or core non-scanning CI. |

## 2. Alternatives Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| **A. PR #5 Semgrep-only** | Real Semgrep engine runner | Only 3 PHP rules; puts LGPL-2.1 `semgrep==1.190.0` in `requirements-dev.txt`; leaks temp absolute paths into `Finding.target`; collapses multiple findings per file; omits CWE, timeout, and `--metrics=off`; requires heavy binary in CI. | Rejected as standalone. Used as optional isolated engine contract only. |
| **B. `Bodaxxt/ai-look` stdlib AST + local SCA only** | Zero external deps; strong Python AST rules & safe twins; offline SCA | Python-only SAST; `tomllib` fails on Python 3.10.11; no JS/PHP basic coverage; does not reuse `KnowledgeService.lookup_osv()`; sets `FindingStatus.CONFIRMED` on static heuristics. | Adapted & hardened as built-in core engine. |
| **C. Hybrid Single-Canonical Architecture** | Zero-dep CI-safe baseline; broad Python AST + basic JS/PHP coverage; optional Semgrep isolation; reuses existing `KnowledgeService` & `SourceHintBundle`; enforces `FindingStatus.OPEN` + `requires_human_review=True`; invariant fingerprints across temp dirs. | Built-in JS/PHP checks are intra-line patterns (documented honestly); cross-file taint requires optional external engines. | **Accepted.** |

## 3. Core Engine Fingerprint & Lifecycle Contract

`core_engine.py` is **NOT modified**. Its `DeduplicationEngine.fingerprint_for(method, target, finding_type, parameter)` hashes:

```
SHA-256(f"{method}|{target}|{finding_type}|{parameter}")
```

Adapter 1 enforces:
- **SAST:** `method="SAST"`, `source="SAST"`, `target=<repo-relative POSIX path>` (never a temp extraction path), `parameter=f"{rule_id}:L{line}:{sink}"`, `status=FindingStatus.OPEN`, `requires_human_review=True`.
- **SCA:** `method="SCA"`, `source="SCA"`, `target=f"{ecosystem}:{package}"`, `parameter=f"{manifest}:{advisory_id}"`, `status=FindingStatus.OPEN`, `requires_human_review=True`.

Consequences:
1. Fingerprints are 100% invariant across temporary extraction workspace names.
2. Multiple findings of the same rule in the same file produce distinct fingerprints.
3. Static findings and dependency advisories never masquerade as confirmed vulnerabilities.
4. Evidence snippets redact detected secret literals (`<redacted>`).

## 4. Supported vs Unsupported Languages & Ecosystems

| Domain | Supported | Limitations / Unsupported |
|---|---|---|
| SAST (built-in offline) | **Python** (intra-file AST taint: SQLi, CMDi, code injection, unsafe deserialization, path traversal, SSRF, hardcoded secrets, weak hash); **JS/TS & PHP** (bounded intra-line pattern checks). | No cross-file / inter-procedural taint tracking; JS/TS/PHP checks are pattern-based, not full AST; Go, Java, C/C++, Rust, C#, Ruby require optional external engine (e.g., Semgrep). |
| SCA | **PyPI** (`requirements*.txt`, `pyproject.toml`), **npm** (`package.json`, `package-lock.json`), **Packagist/PHP** (`composer.json`, `composer.lock`). | Unsupported: Go (`go.mod`/`go.sum`), Rust (`Cargo.toml`/`Cargo.lock`), Maven/Gradle, Ruby (`Gemfile.lock`), NuGet. |
| Sandbox | None (`unavailable`). | Requires dedicated isolated runtime, resource quotas, network deny-by-default, and explicit authorization outside `lab/`. |

## 5. API & Authorization Surface

- `GET /api/v1/adapter1/status` — secret-free status of SAST, SCA, optional Semgrep availability, upload limits, and sandbox (`unavailable`).
- `POST /api/v1/adapter1/analyze-archive` — protected by existing `SecurityMiddleware` (loopback Host/Origin + `X-AILook-Client: web-console` CSRF header). Accepts streamed raw `application/zip` only (strict 10 MiB upload cap). **No arbitrary filesystem path parameter is exposed.** Workspace and uploaded archive are removed unconditionally in `finally`.

## 6. Recommended GitHub PR Disposition (Do NOT Close Automatically)

| PR | Head SHA | Relationship | Recommended Disposition |
|---|---|---|---|
| **PR #4** | `c87d2efe33f4d8b55a379d841f4b31c0369ee639` | Superseded by PR #5 (exact ancestry). | Close as **Superseded** after operator review of this integration branch. |
| **PR #5** | `3238e400bbf8ec2162e98a4d93a58e50fc7c5d5d` | Reference source for `upload.py` (all identified defects resolved here). | Close as **Integrated via rework** after operator review; do not merge directly (54+ commits behind `main`, conflicts with canonical `adapters/adapter1/` and `requirements-dev.txt` policy). |
