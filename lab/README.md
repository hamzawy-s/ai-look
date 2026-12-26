# AI Look Isolated Security Assessment Lab

Reproducible, pinned, `127.0.0.1`-only Docker Compose manifests for running Adapter 2 against intentionally vulnerable web applications and comparing **Configuration A** (direct Juice Shop) against **Configuration B** (ModSecurity + OWASP CRS WAF reverse proxy).

> **Host Execution Status (updated 2026-12-26):** Docker Desktop 4.103.0 / WSL2 is installed and verified on this host (data root `D:\Docker\wsl`). The full lab (Juice Shop, ModSecurity CRS WAF, WebGoat, DVWA, and crAPI via `--profile crapi`) was deployed with `setup.ps1` and every service reported `healthy`; `run-docker-e2e.ps1 -IncludeCrapi` assessments completed against all five targets (`artifacts\docker-e2e\`). See [`docs/phase14-e2e-results.md`](../docs/phase14-e2e-results.md) Section A for actual results, Compose fixes applied (pinned image tags that exist on Docker Hub: `owasp/modsecurity-crs:4.8.0-nginx-202411071011`, `vulnerables/web-dvwa:latest`, crAPI `1.1.6-rc8` set), and honest assessment limitations.

## Two-Network Isolation Architecture

- `ailook_lab_loopback` (`bridge`): attached only to services publishing strictly loopback-bound ports (`127.0.0.1:<port>` — never `0.0.0.0`).
- `ailook_lab_internal` (`bridge`, `internal: true`): isolated backend network connecting `waf-proxy -> juice-shop` and connecting `crapi-web` to `crapi-identity`, `crapi-community`, `crapi-workshop`, `crapi-postgres`, `crapi-mongodb`, and `crapi-mailhog` with **zero** published database ports.
- Every service sets `security_opt: ["no-new-privileges:true"]` and defines a `healthcheck`. No `network_mode: host`, no `privileged: true`, no `/var/run/docker.sock` mount, and no sensitive host mounts.

| Service | Host Port | Profile | Purpose |
|---|---:|---|---|
| `juice-shop` (`bkimminich/juice-shop:v17.1.1`) | `127.0.0.1:13000` | default | Config A (no WAF): auth, authz, SQLi, XSS, business logic |
| `waf-proxy` (`owasp/modsecurity-crs:4.8.0-nginx-202411071011`) | `127.0.0.1:19000` | default | Config B (ModSecurity CRS WAF + Nginx rate limit & `/internal/` deny) |
| `webgoat` (`webgoat/webgoat:v2023.8`) | `127.0.0.1:18080` | default | Guided web security training scenarios |
| `dvwa` (`vulnerables/web-dvwa:latest`) | `127.0.0.1:18081` | default | SQLi, XSS, LFI, CMDi, auth & configuration scenarios |
| `crapi-web` + backend services/DBs (`--profile crapi`) | `127.0.0.1:18888` | `crapi` | Optional REST/BOLA/BFLA API security stack |

## Usage (on a Docker-enabled host after WSL2 reboot)

```powershell
.\lab\setup.ps1                  # Start core lab (add -IncludeCrapi for crAPI stack)
.\lab\run-docker-e2e.ps1         # Run scoped CLI assessments using lab/lab-scope.json
.\lab\teardown.ps1               # Stop lab cleanly (preserves unrelated Docker resources)
```
