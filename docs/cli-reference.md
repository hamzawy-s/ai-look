# AI Look Offline Administrative CLI (`ai-look`)

The unified offline CLI (`ailook_cli/cli.py`, also available via `python -m ailook_cli` and `python main.py <cmd>`) provides platform administration, session management, scope documentation, offline config validation, synthetic fixture replay, and report/audit inspection.

> [!IMPORTANT]
> **Zero Network Scanning Guarantee:** Every command documented here is strictly offline and fixture-based. It does **not** perform network scanning, exploitation, payload generation, or autonomous attacks. Scope metadata never activates network operations (`activates_network_operations: false`).

## Global Flags

| Flag | Default | Description |
|---|---|---|
| `--db-path <path>` | `data/lifecycle.db` | Shared SQLite DB path |
| `--workspace <id>` | `default` | Workspace boundary for isolation |
| `--role <viewer\|analyst\|admin>` | `admin` | Administrative RBAC role (`viewer` denied writes/replays) |
| `--actor <name>` | `cli-operator` | Operator name recorded in audit trail |
| `--json` | `false` | Emit machine-readable JSON output |

## Commands

| Command | RBAC Permission | Purpose |
|---|---|---|
| `ai-look status` | `read_status` | Platform health, component readiness matrix, and QLoRA adapter hashes |
| `ai-look validate-config <file>` | `read_status` | Offline check for `config.yaml` or JSON scope files (secrets, schema, expiry) |
| `ai-look scope create --scope-id ... --name ... --owner ... --auth-ref ...` | `manage_scopes` (`admin`) | Document target inventory, owner, auth ref, validity window, exclusions |
| `ai-look scope list` | `read_sessions` | List scopes in workspace |
| `ai-look scope show <scope-or-session-id>` | `read_sessions` | Inspect scope metadata and `authorization_status` |
| `ai-look scope history <scope-id>` | `read_audit` | Inspect immutable scope revision history |
| `ai-look session create --project-id ... --name ... --scope-id ...` | `write_sessions` (`analyst`/`admin`) | Create offline session bound to a non-expired scope |
| `ai-look session list` / `show <session-id>` | `read_sessions` | Inspect persisted sessions |
| `ai-look replay list` | `read_sessions` | List built-in deterministic synthetic fixtures |
| `ai-look replay <fixture-id> --session-id <id>` | `run_offline_replay` (`analyst`/`admin`) | Replay synthetic fixture offline (`fixture-adapter1-static`, `fixture-core-lifecycle`, `fixture-ai-advisory`) |
| `ai-look findings list <session-id> [--severity --status --source --cwe]` | `read_sessions` | Filter recorded findings |
| `ai-look findings show <session-id> <finding-id>` | `read_sessions` | View evidence provenance and lifecycle history |
| `ai-look report export <session-id> [--format json\|text\|markdown\|html\|sarif] [--language en\|ar] [--output <path>]` | `export_reports` | Export escaped bilingual/structured offline report |
| `ai-look audit <session-id> [--limit N]` | `read_audit` | Inspect session & workspace audit trail |
| `ai-look ai status` / `providers` / `evaluations` | `read_status` | Secret-free AI provider metadata, adapter checksums, and evaluation records |

## Backward Compatibility

Authorized Adapter 2 CLI subcommands (`assess`, `retest`, `mission`) remain routed directly to `adapters.adapter2.cli:cli_main` via `python main.py`.
