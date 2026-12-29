# Security Policy

## Authorized Use Only

AI Look is designed exclusively for **authorized** application security engineering, offline governance, and controlled lab education.

- Only assess systems for which you hold explicit, documented written authorization.
- Administrative scope records created via `ai-look scope create` are **documentation metadata only** and never activate network operations (`activates_network_operations: false`).
- All commands in the `ai-look` offline CLI (`ailook_cli/`) are strictly offline and fixture-based.
- Active lab checks in Adapter 2 (`COMMAND_INJECTION`, `SSRF`, `LOCAL_FILE_INCLUSION`, `PATH_TRAVERSAL`) remain hard-gated to loopback fixtures with explicit flags.

## Built-In Security Boundaries

- **Fail-closed scope enforcement:** Requests outside explicit scope are rejected before transport reservation.
- **Transport safety (Adapter 2):** DNS validation, IP pinning, bounded timeouts/response sizes, controlled redirects, and cross-origin credential stripping.
- **Web Platform loopback controls (`api/security.py`):** Loopback Host/Origin validation, CSRF header (`X-AILook-Client: web-console`), and Content Security Policy headers. The local FastAPI backend is **not** intended for direct exposure to the public internet.
- **Evidence & report hygiene:** Secret redaction prior to persistence/reporting and HTML escaping across exported reports (including Arabic RTL HTML exports).
- **Secret handling:** Provider credentials belong exclusively in backend environment variables or the encrypted `ModelProviderManager` vault (`adapters/shared/ai/`). Never place secrets in `config.yaml`, frontend code, or Git commits.
- **Untrusted AI inputs:** All RAG chunks, uploaded archives, and dataset rows are treated strictly as untrusted data — never as system instructions.

## Reporting a Vulnerability

If you discover a security vulnerability in AI Look:

1. **Do not** open a public GitHub issue containing exploit details, proof-of-concept payloads, credentials, or sensitive findings.
2. Report it privately through GitHub **Security Advisories** (Repository → *Security* → *Report a vulnerability*) or contact the repository maintainers directly via the repository profile at <https://github.com/hamzawy-s/ai-look>.
3. Include a concise description, affected file/component, reproduction steps in a controlled local setup, and potential impact.

## Known Security & Governance Limitations

- No root `LICENSE` file has been selected yet; see [`NOTICE`](NOTICE).
- Adapter 1 `DockerSandbox` is deferred (`available=False`) — untrusted code is never executed by Adapter 1.
- See [`docs/product-status.md`](docs/product-status.md) and [`docs/engineering-gap-matrix.md`](docs/engineering-gap-matrix.md) for current platform limitations.
