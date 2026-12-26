# AI Look Isolated Security Assessment Lab

Reproducible, pinned, `127.0.0.1`-only Docker Compose manifests for running Adapter 2 against intentionally vulnerable web applications and comparing **Configuration A** (direct Juice Shop) against **Configuration B** (ModSecurity + OWASP CRS WAF reverse proxy).

> **Host Execution Status (Phase 14 Audit):** Docker Desktop and WSL2 are **not installed** on the development host (`IS_ADMIN=False`, `HypervisorPresent=False`, `C:` only `7.95 GB` free, `D:` `84.44 GB` free). See [`docs/phase14-docker-deployment.md`](../docs/phase14-docker-deployment.md) for the exact official Windows UAC + WSL2 reboot + `D:\Docker` installation steps. Do **not** claim containers ran until `docker compose ps` reports them `healthy` on a Docker-enabled host.

## Two-Network Isolation Architecture

- `ailook_lab_loopback` (`bridge`): attached only to services publishing strictly loopback-bound ports (`127.0.0.1:<port>` — never `0.0.0.0`).
- `ailook_lab_internal` (`bridge`, `internal: true`): isolated backend network connecting `waf-proxy -> juice-shop` and connecting `crapi-web` to `crapi-identity`, `crapi-community`, `crapi-workshop`, `crapi-postgres`, `crapi-mongodb`, and `crapi-mailhog` with **zero** published database ports.
- Every service sets `security_opt: ["no-new-privileges:true"]` and defines a `healthcheck`. No `network_mode: host`, no `privileged: true`, no `/var/run/docker.sock` mount, and no sensitive host mounts.

| Service | Host Port | Profile | Purpose |
|---|---:|---|---|
| `juice-shop` (`bkimminich/juice-shop:v17.1.1`) | `127.0.0.1:13000` | default | Config A (no WAF): auth, authz, SQLi, XSS, business logic |
| `waf-proxy` (`owasp/modsecurity-crs:4.8.0-nginx-202411180111`) | `127.0.0.1:19000` | default | Config B (ModSecurity CRS WAF + Nginx rate limit & `/internal/` deny) |
| `webgoat` (`webgoat/webgoat:v2023.8`) | `127.0.0.1:18080` | default | Guided web security training scenarios |
| `dvwa` (`vulnerables/web-dvwa:1.10.1`) | `127.0.0.1:18081` | default | SQLi, XSS, LFI, CMDi, auth & configuration scenarios |
| `crapi-web` + backend services/DBs (`--profile crapi`) | `127.0.0.1:18888` | `crapi` | Optional REST/BOLA/BFLA API security stack |

## Usage (on a Docker-enabled host after WSL2 reboot)

```powershell
.\lab\setup.ps1                  # Start core lab (add -IncludeCrapi for crAPI stack)
.\lab\run-docker-e2e.ps1         # Run scoped CLI assessments using lab/lab-scope.json
.\lab\teardown.ps1               # Stop lab cleanly (preserves unrelated Docker resources)
```
