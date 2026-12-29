# AI Look Offline Administrative CLI (`ai-look`)

The unified offline CLI ([`ailook_cli/cli.py`](../ailook_cli/cli.py)) provides platform administration, workspace-isolated session management, scope documentation, offline config validation, synthetic fixture replay, and report/audit inspection.

> **Zero Network Scanning Guarantee:** Every command in this CLI is strictly **offline and fixture-based**. It does **not** perform network scanning, exploitation, payload generation, or autonomous attacks. Scope metadata never activates network operations (`activates_network_operations: false`). Offline synthetic fixture replay is **not** a live security assessment.

## Invocation Forms

Install editable once (optional) to register the `ai-look` console script declared in [`pyproject.toml`](../pyproject.toml):

```powershell
python -m pip install --no-deps -e .
```

All three entry points invoke the same offline CLI:

| Entry Point | Example |
|---|---|
| Console script | `ai-look status` |
| Python module | `python -m ailook_cli status` |
| Root router | `python main.py status` |

## Global Flags

| Flag | Default | Description |
|---|---|---|
| `--version` | — | Print `ai-look 1.0.0 (offline administrative CLI)` and exit |
| `--db-path <path>` | `data/lifecycle.db` | Shared SQLite DB path |
| `--workspace <id>` | `default` | Workspace boundary for strict isolation across scopes, sessions, findings, and audit |
| `--role <viewer\|analyst\|admin>` | `admin` | Administrative RBAC role (`viewer` denied writes/replays; `analyst` denied scope creation) |
| `--actor <name>` | `cli-operator` | Operator name recorded in the audit trail |
| `--json` | `false` | Emit machine-readable JSON output |

## Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Unexpected runtime error |
| `2` | Validation or usage error (invalid config, missing `--session-id`, invalid ISO timestamp, unknown fixture ID, bad CLI arguments) |
| `3` | RBAC permission denied (`PERMISSION_DENIED`) |
| `4` | Scope authorization expired (`SCOPE_EXPIRED`) |
| `5` | Requested scope, session, or finding not found (`NOT_FOUND`) |

## Command Reference

### Administrative Commands (Metadata, Governance & Reporting)

| Command | RBAC Permission | Purpose |
|---|---|---|
| `ai-look status` | `read_status` | Platform health, component readiness matrix, and QLoRA adapter SHA-256 verification |
| `ai-look validate-config <file>` | `read_status` | Offline check for `config.yaml` or JSON scope files (secrets, schema, expiry) |
| `ai-look scope create --scope-id ... --name ... --owner ... --auth-ref ...` | `manage_scopes` (`admin`) | Document target inventory, owner, auth ref, validity window, and explicit exclusions |
| `ai-look scope list` | `read_sessions` | List scopes inside the selected `--workspace` |
| `ai-look scope show <scope-or-session-id>` | `read_sessions` | Inspect scope metadata and `authorization_status` |
| `ai-look scope history <scope-id>` | `read_audit` | Inspect immutable scope revision history |
| `ai-look session create --project-id ... --name ... --scope-id ...` | `write_sessions` (`analyst`/`admin`) | Create offline session bound to a non-expired scope (use `--allow-expired-inspection` for read-only historical review) |
| `ai-look session list` / `show <session-id>` | `read_sessions` | Inspect persisted sessions inside the selected `--workspace` |
| `ai-look findings list <session-id> [--severity --status --source --cwe]` | `read_sessions` | Filter recorded findings |
| `ai-look findings show <session-id> <finding-id>` | `read_sessions` | View evidence provenance, AI advisory flag, and lifecycle history |
| `ai-look report export <session-id> [--format json\|text\|markdown\|html\|sarif] [--language en\|ar] [--output <path>]` | `export_reports` | Export escaped bilingual/structured offline report |
| `ai-look audit <session-id> [--limit N]` | `read_audit` | Inspect session & workspace audit trail |
| `ai-look ai status` / `providers` / `evaluations` | `read_status` | Secret-free AI provider metadata, adapter checksums, and local evaluation artifact inventory |

### Offline Synthetic Fixture Replay (NOT Live Assessment)

| Command | RBAC Permission | Purpose |
|---|---|---|
| `ai-look replay list` | `read_sessions` | List built-in deterministic synthetic fixtures |
| `ai-look replay <fixture-id> --session-id <id>` | `run_offline_replay` (`analyst`/`admin`) | Replay synthetic fixture offline (`fixture-adapter1-static`, `fixture-core-lifecycle`, `fixture-ai-advisory`) |

## End-to-End Offline Examples

```powershell
# 1. Inspect platform status and local QLoRA adapter hashes (no network)
ai-look --json status

# 2. Validate repository configuration offline
ai-look validate-config config.yaml

# 3. Document an administrative scope inside an isolated workspace
ai-look --workspace lab-ws --role admin scope create `
  --scope-id scope-demo `
  --name "Demo Offline Scope" `
  --owner "AppSec Team" `
  --auth-ref "AUTH-DEMO-001" `
  --target app.local `
  --exclude /logout

# 4. Inspect scope and immutable change history
ai-look --workspace lab-ws scope show scope-demo
ai-look --workspace lab-ws scope history scope-demo

# 5. Create an offline session bound to that scope
ai-look --workspace lab-ws session create `
  --session-id sess-demo `
  --project-id demo-proj `
  --name "Offline Walkthrough" `
  --scope-id scope-demo

# 6. List and replay deterministic synthetic fixtures offline
ai-look --workspace lab-ws replay list
ai-look --workspace lab-ws replay fixture-adapter1-static --session-id sess-demo
ai-look --workspace lab-ws replay fixture-core-lifecycle --session-id sess-demo

# 7. Filter recorded findings and inspect provenance
ai-look --workspace lab-ws findings list sess-demo --severity HIGH
ai-look --workspace lab-ws findings show sess-demo <finding-id>

# 8. Export escaped Arabic HTML and SARIF 2.1.0 offline reports
ai-look --workspace lab-ws report export sess-demo --format html --language ar --output .tmp/report-ar.html
ai-look --workspace lab-ws report export sess-demo --format sarif --output .tmp/report.sarif.json

# 9. Review audit trail and secret-free AI status
ai-look --workspace lab-ws audit sess-demo --limit 50
ai-look ai providers
ai-look ai evaluations
```

## Backward Compatibility (Adapter 2)

Authorized Adapter 2 CLI subcommands (`assess`, `retest`, `mission`) remain routed directly to `adapters.adapter2.cli:cli_main` via `python main.py`. They are intentionally **not** exposed through the `ai-look` offline administrative entry point.
