# Phase 14 — Docker Lab Deployment & Host Blocker Record

**Status: MANIFESTS REPAIRED & VALIDATED — CONTAINER RUNTIME BLOCKED ON HOST UAC + WSL2 REBOOT**

---

## 1. Honest Host Deployment Status

Actual Docker containers were **NOT** started on this Windows host because the following verified OS prerequisites require interactive Administrator elevation (UAC) and a mandatory OS reboot:

| Check | Measured Value | Requirement |
|---|---|---|
| Process elevation (`IsInRole(Administrator)`) | `False` | `True` (required for `wsl --install` and Docker Desktop setup) |
| `HypervisorPresent` | `False` | `True` (requires reboot after enabling `VirtualMachinePlatform`) |
| `wsl --status` | WSL not installed (`wsl.exe --install` required) | WSL2 installed with Linux kernel |
| `docker` / `Docker Desktop.exe` | Absent (`winget` also absent) | Official Docker Desktop for Windows |
| Free disk space on `C:` | **`7.95 GB`** | Insufficient for default WSL2 + Docker image layers (`>= 25 GB` recommended) |
| Free disk space on `D:` | **`84.44 GB`** | Sufficient — place Docker Desktop data & WSL2 vhdx on `D:\Docker` |

Per project rules, **no** attempt was made to bypass Windows UAC, disable Windows Defender/Firewall, or fabricate container health outputs.

---

## 2. Official Post-Approval Installation Commands (Run in Elevated PowerShell)

1. Enable WSL2 & Virtual Machine Platform (Administrator PowerShell):
   ```powershell
   wsl.exe --install --no-distribution
   ```
   **Reboot Windows** so `HypervisorPresent` becomes `True`.

2. Download the official Docker Desktop for Windows installer from https://www.docker.com/products/docker-desktop/ (never third-party mirrors) and verify its Authenticode publisher signature before running:
   ```powershell
   Get-AuthenticodeSignature "$env:USERPROFILE\Downloads\Docker Desktop Installer.exe" | Format-List Status, SignerCertificate
   ```
   Confirm `Status : Valid` and publisher `Docker Inc.`.

3. Install Docker Desktop with data root redirected to `D:\Docker` (protecting the `7.95 GB` free space on `C:`):
   ```powershell
   Start-Process -FilePath "$env:USERPROFILE\Downloads\Docker Desktop Installer.exe" -ArgumentList "install","--accept-license","--backend=wsl-2","--wsl-default-data-root=D:\Docker\wsl" -Wait
   ```

4. Verify Docker Engine & Compose:
   ```powershell
   docker --version
   docker compose version
   docker info
   ```

5. Start the isolated lab and execute real Docker E2E assessments:
   ```powershell
   .\lab\setup.ps1
   .\lab\run-docker-e2e.ps1
   ```
   Add `-IncludeCrapi` to include the optional crAPI microservice + Postgres/Mongo/MailHog stack.

---

## 3. Phase 14 Repairs Made to `lab/docker-compose.yml`

During the Phase 14 audit, four structural defects were found and repaired in the Phase 13 Compose manifest:

1. **Host port forwarding vs. `internal: true`:** Phase 13 put all published services on one `internal: true` network, which blocks host port publishing in Docker Engine. Repaired to a **two-network design**: `ailook_lab_loopback` (`bridge`, published services only, strictly `127.0.0.1:` bindings) + `ailook_lab_internal` (`internal: true`, backend traffic & databases only).
2. **Incomplete crAPI profile:** Phase 13 only defined `crapi-web` without its identity/community/workshop/Postgres/MongoDB/MailHog dependencies and mapped port `8888` instead of `80`. Repaired with complete pinned backend services on `ailook_lab_internal` and `127.0.0.1:18888:80`.
3. **Missing container hardening & healthchecks:** Added `security_opt: ["no-new-privileges:true"]` and explicit `healthcheck:` blocks on every service, with `depends_on: { condition: service_healthy }`.
4. **Missing turnkey lab scope & runner:** Added `lab/lab-scope.json` (authorizing strictly `127.0.0.1` ports `13000, 18080, 18081, 18888, 19000`, excluding `/logout`) and `lab/run-docker-e2e.ps1`. Updated `lab/teardown.ps1` so volumes are preserved unless `-RemoveVolumes` is explicitly passed.
