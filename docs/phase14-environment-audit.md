# Phase 14 — Repository & Windows Environment Audit

**Date:** 2026-12-26  
**Branch audited:** `main` (`origin/main`) at `cdd51d38d8b62144e678e44d52bdea056bb11054`  
**Work branch:** `phase14/docker-lab-deployment`

---

## 1. Repository & Baseline Test State

- **Git HEAD:** `cdd51d38d8b62144e678e44d52bdea056bb11054` (Phases 0–13 merged; PRs #6–#12)
- **Working tree:** Clean except protected untracked local file `report_candidate-identity.json`
- **Preserved branches:** `backup/local-phase4-snapshot` (`be15c00`), `phase7/asset-exploration-ledger` .. `phase13/cli-sarif-lab-benchmarks`
- **Protected files diff vs `f938c9d`:** `0` bytes (`core_engine.py`, `adapters/adapter2/scope.py`, `adapters/adapter2/request.py`)
- **GitHub Actions workflows:** `0` configured on `hamzawy-s/ai-look` (PR checks unavailable — noted honestly)
- **Pre-Phase-14 `compileall`:** Exit `0` across `core_engine.py`, `adapters`, `reporting`, `tests`, `main.py`
- **Pre-Phase-14 full test suite (`pytest tests/ -q`):** **`350 passed in 108.96s`** (`0` failed, `0` skipped, `0` warnings)

---

## 2. Windows Host Environment Inspection

| Component | Measured Result | Impact |
|---|---|---|
| OS Edition / Build | Microsoft Windows 11 Pro `10.0.26300` (Build `26300`) | Supports WSL2 & Docker Desktop |
| CPU | AMD Ryzen 7 5800H (8 Cores / 16 Threads) | Sufficient |
| Physical RAM | `14,877,257,728` bytes (~`13.86 GiB`) | Sufficient for core lab; tight if all optional crAPI DBs run concurrently |
| Firmware Virtualization | `VirtualizationFirmwareEnabled = True`, `SLAT = True` | Ready in BIOS |
| Process Elevation | `IS_ADMIN = False` | Cannot elevate UAC to enable WSL2 / install Docker Desktop |
| Kernel Hypervisor | `HypervisorPresent = False` | Mandatory reboot required after enabling `VirtualMachinePlatform` |
| WSL2 (`wsl --status` / `wsl -l -v`) | Not installed (`wsl.exe --install` required) | Blocker for Docker Desktop WSL2 backend |
| Docker CLI / Desktop / Services | Absent (`DOCKER_CMD = False`, `Docker Desktop.exe = False`, zero `*docker*` services) | Blocker for live container execution |
| `winget` | Absent (`WINGET_CMD = False`) | Must use official Docker Desktop installer from docker.com |
| Disk Free Space (`C:`) | **`7.95 GB` free** / `280.46 GB` total | Hazard — Docker/WSL data MUST be placed on `D:\Docker` |
| Disk Free Space (`D:`) | **`84.44 GB` free** / `931.50 GB` total | Target drive for Docker/WSL data |
| Existing Docker containers/images/volumes/networks | None (Docker not installed) | Nothing to remove or disrupt |

---

## 3. Pre-Phase-14 Adapter 2 Pipeline Gaps Identified

1. **`lab/docker-compose.yml`:** Single `internal: true` network prevented host port forwarding; `crapi` profile lacked backend services/DBs and mapped wrong container port; missing `no-new-privileges:true` and healthchecks. *(Fixed in Phase 14 PR #13.)*
2. **Canonical Vulnerability Taxonomy:** Aliases (`SQLI`, `CMDI`, `IDOR`, `BOLA`, `BFLA`, `LFI`) lacked a single shared normalizer (`adapters/adapter2/taxonomy.py`). *(Scheduled for Phase 15 PR #14.)*
3. **Missing / Partial Safe Verifiers:** `OPEN_REDIRECT`, `GRAPHQL_AUTHORIZATION_WEAKNESS`, and `PATH_TRAVERSAL` lab fixture lacked full detector/verifier integration. *(Scheduled for Phase 15 PR #14.)*
4. **Command Injection (`cmd.py`):** Stubbed to return `SKIPPED`; not wired into Planner, ToolRegistry, Workers, Orchestrator, RetestEngine, or CLI. *(Scheduled for Phase 16 PR #15.)*
5. **CLI & Retest Orchestration (`cli.py`, `retest.py`):** `cli.py` ran only `discover_surface`, optional `ExposureAssessor`, `SQLiDetector`, and `XSSDetector`, bypassing `AutonomousPlanner` / `ToolRegistry` / `WorkerCoordinator`, and `retest` passed `runners={}`. *(Scheduled for Phase 17 PR #16.)*
