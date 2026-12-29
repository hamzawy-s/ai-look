# Contributing to AI Look

Thank you for contributing to AI Look. Before opening a Pull Request, please review the architecture boundaries, prohibited commits, and verification steps below.

## Architecture Boundaries

Preserve these separation-of-concerns rules in every change:

1. **Core Engine (`core_engine.py`) is authoritative:** It is the sole owner of `Finding` identity, fingerprinting, deduplication, `status`, `severity`, `cwe_id`, and `cvss_score`.
2. **AI Intelligence is advisory only:** Models, QLoRA adapters, RAG retrieval, and classical ML triage must never independently confirm findings, alter authoritative fields, or expand authorized scope.
3. **Adapter boundaries stay distinct:**
   - **Adapter 1 (`adapters/adapter1/`):** Static ingestion, SAST, SCA, SARIF 2.1.0, `SourceHintBundle` bridge (`DockerSandbox` is deferred).
   - **Adapter 2 (`adapters/adapter2/`):** Authorized DAST and dynamic verification (Phases 0–25).
   - **Adapter 3 (`adapters/adapter3/`):** **Frozen at M1** (scheduling bookkeeping & historical regression records). Do not modify unless explicitly authorized in an Adapter 3 milestone task.
4. **Offline CLI vs live assessment:** Keep `ailook_cli/` strictly offline and fixture-based (`network_operations_enabled=false`). Never wire network scanners or exploit execution into the offline CLI.

## Prohibited Commits

Never commit:

- API keys, tokens, passwords, `.env` files, or secrets (use `.env.example` placeholders only).
- Model weights or adapters (`*.safetensors`, `*.bin`, `*.pt`, `*.pth`, `*.gguf`, `artifacts/`).
- Raw, curated, or private datasets (`data/datasets/`, `heldout_real.jsonl`, `*.jsonl` training splits).
- Local SQLite databases (`*.db`, `*.sqlite*`), scan reports (`report_scan_*.json`), build outputs (`website/dist/`), or `node_modules/`.
- Unverified claims, skipped tests disguised as passing, or claims that offline fixtures prove live assessment accuracy.

## Local Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt -r requirements-api.txt
python -m pip install --no-deps -e .
```

Frontend:

```powershell
Set-Location website
npm ci
```

## Verification Before Opening a PR

AI Look enforces a **zero-skip** non-scanning quality gate matching [`.github/workflows/quality-gate.yml`](.github/workflows/quality-gate.yml):

```powershell
# Non-scanning Python suites (must report 0 failures, 0 errors, 0 skipped)
python -m pytest `
  tests/test_web_platform_api.py `
  tests/test_product_platform_contracts.py `
  tests/test_ai_intelligence_layer.py `
  tests/test_offseccyber_dataset.py `
  tests/test_offseccyber_classifier.py `
  tests/test_qlora_readiness.py `
  tests/test_openrouter_provider.py `
  tests/test_upload.py `
  tests/test_adapter1.py `
  tests/test_adapter3_contracts.py `
  tests/test_adapter3_m1.py `
  tests/test_adapter3_m1_api.py `
  tests/test_scope_governance.py `
  tests/test_cli.py `
  tests/test_offline_acceptance.py `
  -v -ra --tb=short

# Frontend checks (from website/)
npx tsc --noEmit
npx vitest run
npm run build
```

## Pull Request Expectations

- Open PRs against `main` from a feature or release-preparation branch (never push directly to `main`).
- Complete the checklist in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
- Update relevant documentation under [`docs/`](docs/README.md) when contracts, CLI flags, or component statuses change.
- Follow the unified status vocabulary defined in [`docs/README.md`](docs/README.md).
