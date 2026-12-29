# AI Look — Documentation Index

Central index for architecture specs, status records, CLI guides, AI model governance, and historical phase audits.

## Unified Status Vocabulary

All top-level status docs and [`README.md`](../README.md) use these six labels consistently:

| Label | Meaning |
|---|---|
| **Implemented & Verified** | Code exists and passed current non-operational unit/contract/acceptance tests (or preserved baseline verification for protected modules). |
| **Implemented (Opt-In / Local GPU)** | Implemented and verified locally with optional hardware/credentials; disabled by default. |
| **Partially Implemented** | Core runtime or contract exists, with documented gaps, mock-only coverage, or missing optional artifacts. |
| **Experimental (Disabled by Default)** | Research/pilot code or checkpoints retained for evaluation; never enabled by presets. |
| **Frozen (M1 Only)** | Intentionally locked against modifications during the current release cycle (`Adapter 3`). |
| **Deferred / Unavailable** | Not shipped or intentionally blocked pending separate authorization, hardware, or legal review. |

---

## Core & Platform Documentation

- [`product-status.md`](product-status.md) — Component status matrix, exact verification commands, and remaining blockers.
- [`platform-completion-audit.md`](platform-completion-audit.md) — Adapter 1, Adapter 2, Core integration, and AI Intelligence acceptance matrices.
- [`engineering-gap-matrix.md`](engineering-gap-matrix.md) — Prioritized non-operational engineering gap matrix.
- [`cli-reference.md`](cli-reference.md) — Unified offline administrative CLI (`ai-look`) reference, exit codes, and runnable examples.
- [`web-platform-architecture.md`](web-platform-architecture.md) — FastAPI loopback backend and React 19 Obsidian Telemetry console architecture.

## Adapter Architecture

- [`adapter1-architecture.md`](adapter1-architecture.md) — Adapter 1 ADR (upload, offline AST SAST, SCA, SARIF 2.1.0, `SourceHintBundle`, deferred `DockerSandbox`).
- [`adapter1-completion-audit.md`](adapter1-completion-audit.md) — Adapter 1 completion audit, acceptance matrix (`ACCEPTED WITH LIMITATIONS`), dependency governance, and test traceability.
- [`adapter2-unified-architecture.md`](adapter2-unified-architecture.md) — Adapter 2 unified assessment architecture.
- [`adapter2-final-handover-report.md`](adapter2-final-handover-report.md) — Adapter 2 Phases 0–25 handover report.
- [`adapter2-roadmap.md`](adapter2-roadmap.md) — Adapter 2 roadmap.
- [`adapter2-current-state-audit.md`](adapter2-current-state-audit.md) & [`adapter2-reference-repositories.md`](adapter2-reference-repositories.md) — Historical Adapter 2 analysis.
- [`adapter3-architecture.md`](adapter3-architecture.md) — Adapter 3 Continuous Security Partner architecture & roadmap (**Frozen at M1**; M2–M4 not implemented).

## AI Intelligence & Model Governance

- [`model-governance.md`](model-governance.md) — Publishable metadata-only Model Inventory, SHA-256 checksums, training history, metric taxonomy, and legal restrictions.
- [`qlora-serving.md`](qlora-serving.md) — Local/Linux vLLM serving chain and configuration.
- [`qlora-dataset-audit.md`](qlora-dataset-audit.md) (`qlora-dataset-manifest.json`) — Reconciled `300+40=340` bilingual synthetic contract dataset audit.
- [`ai-explainer-benchmark.md`](ai-explainer-benchmark.md) (`ai-explainer-benchmark.json`) — 11-metric contract-explainer & Hybrid RAG benchmark (`n=40`).
- [`offseccyber-dataset-audit.md`](offseccyber-dataset-audit.md) — Defensive curation and `60,517` vs `60,496` reconciliation of `PentesterFlow/OffsecCyber`.
- [`offseccyber-classifier-dataset-audit.md`](offseccyber-classifier-dataset-audit.md) (`offseccyber-classifier-dataset-audit.json`) — Leakage-free classifier partition audit.
- [`qlora-classifier-evaluation.md`](qlora-classifier-evaluation.md) (`qlora-classifier-benchmark.json`) — Stage-1 weak-label ablation and `n=150` template-held-out evaluation.
- [`qlora-full-dataset-readiness.md`](qlora-full-dataset-readiness.md) (`qlora-full-dataset-readiness.json`) — Read-only compute/storage go/no-go report.
- [`openrouter-provider.md`](openrouter-provider.md) — OpenRouter `z-ai/glm-5.3:free` zero-cost opt-in provider contract.
- [`ai-external-provider-benchmark.md`](ai-external-provider-benchmark.md) (`ai-external-provider-benchmark.json`) — QLoRA v1 vs v2 vs OpenRouter comparison (`n=30` & `n=40`).
- [`ai-look-strategic-architecture.md`](ai-look-strategic-architecture.md) & [`ai-look-competitive-positioning.md`](ai-look-competitive-positioning.md) — Strategic architecture and positioning notes.

## Historical Phase Audits (Preserved Intact)

- **Phases 4–13:** [`phase4-audit.md`](phase4-audit.md), [`phase5-audit.md`](phase5-audit.md), [`phase6-audit.md`](phase6-audit.md), [`phase7-audit.md`](phase7-audit.md), [`phase8-audit.md`](phase8-audit.md), [`phase9-audit.md`](phase9-audit.md), [`phase10-audit.md`](phase10-audit.md), [`phase11-audit.md`](phase11-audit.md), [`phase12-audit.md`](phase12-audit.md), [`phase13-audit.md`](phase13-audit.md)
- **Phases 14–17 (Docker Lab & Coverage):** [`phase14-audit.md`](phase14-audit.md), [`phase14-environment-audit.md`](phase14-environment-audit.md), [`phase14-docker-deployment.md`](phase14-docker-deployment.md), [`phase14-command-injection.md`](phase14-command-injection.md), [`phase14-vulnerability-coverage-matrix.md`](phase14-vulnerability-coverage-matrix.md), [`phase14-e2e-results.md`](phase14-e2e-results.md)
- **Phases 18–20 (Auth, Linux Tools & E2E):** [`phase18-baseline-audit.md`](phase18-baseline-audit.md), [`phase18-architecture-changes.md`](phase18-architecture-changes.md), [`phase18-authenticated-testing.md`](phase18-authenticated-testing.md), [`phase18-linux-security-tool-inventory.md`](phase18-linux-security-tool-inventory.md), [`phase18-tool-comparison.md`](phase18-tool-comparison.md), [`phase18-vulnerability-coverage.md`](phase18-vulnerability-coverage.md), [`phase18-e2e-results.md`](phase18-e2e-results.md), [`phase18-resume-checkpoint.md`](phase18-resume-checkpoint.md), [`phase18-audit.md`](phase18-audit.md)
- **Phases 21–25:** [`phase21-mission-controller.md`](phase21-mission-controller.md), [`phase22-browser-intelligence.md`](phase22-browser-intelligence.md), [`phase23-authorization-intelligence.md`](phase23-authorization-intelligence.md), [`phase24-model-orchestration.md`](phase24-model-orchestration.md), [`phase25-competitive-benchmark.md`](phase25-competitive-benchmark.md)

## Repository Governance

- [`../README.md`](../README.md) — Project overview, architecture diagram, setup, and roadmap.
- [`../CONTRIBUTING.md`](../CONTRIBUTING.md) — Contribution guidelines and zero-skip verification workflow.
- [`../SECURITY.md`](../SECURITY.md) — Security policy, authorized-use boundaries, and vulnerability reporting.
- [`../NOTICE`](../NOTICE) — Third-party software, model, knowledge-source, and dataset attributions.
- [`../CITATION.cff`](../CITATION.cff) — Machine-readable academic citation metadata.
