# AI Look Isolated Security Assessment Lab

This directory provides reproducible, pinned, `127.0.0.1`-only Docker Compose manifests for running Adapter 2 against intentionally vulnerable web applications and comparing **Configuration A** (direct app) against **Configuration B** (ModSecurity + OWASP CRS WAF reverse proxy).

> **Host Execution Note:** Docker CLI is **not installed** on the development host where Phases 7–13 were executed. These manifests are provided as ready-to-run lab definitions for Docker-enabled hosts. In this repository, automated Level 3 end-to-end benchmarks run against the in-repo loopback multi-service + real Chromium testbed in `tests/realistic_lab_apps.py` and `tests/test_phase13_cli_sarif_e2e_benchmark.py`.

## Services & Isolation

All backend containers join the `ailook_lab_internal` network (`internal: true`) and bind strictly to `127.0.0.1` (never `0.0.0.0`):

| Service | Host Port | Purpose |
|---|---|---|
| `juice-shop` (`bkimminich/juice-shop:v17.1.1`) | `127.0.0.1:13000` | Config A (no WAF): auth, authz, SQLi, XSS, business logic |
| `waf-proxy` (`owasp/modsecurity-crs:4.8.0-nginx-202411180111`) | `127.0.0.1:19000` | Config B (ModSecurity CRS WAF + Nginx rate limit & `/internal/` deny) |
| `webgoat` (`webgoat/webgoat:v2023.8`) | `127.0.0.1:18080` | Training scenarios & verification fixtures |
| `dvwa` (`vulnerables/web-dvwa:1.10.1`) | `127.0.0.1:18081` | SQLi, XSS, LFI, auth & config regression cases |
| `crapi-web` (`--profile crapi`) | `127.0.0.1:18888` | Optional REST/BOLA/API profile |

## Evaluation: OWASP Security Shepherd

**OWASP Security Shepherd** overlaps heavily with WebGoat and Juice Shop on lesson-based web challenges while requiring heavier Java/Tomcat/MySQL/MongoDB orchestration. It is **deferred** from the default Compose stack to keep CI and local lab footprint lean.

## Usage (on a Docker-enabled host)

```powershell
.\lab\setup.ps1              # Start core lab (add -IncludeCrapi for crAPI profile)
.\lab\teardown.ps1           # Stop and remove containers + volumes
```

Never expose these containers to public networks or scan arbitrary third-party targets.
