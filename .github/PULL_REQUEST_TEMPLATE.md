## Summary

<!-- Briefly describe what this PR changes and why. -->

## Components Touched

- [ ] Core Engine (`core_engine.py`) — *requires explicit architectural approval*
- [ ] Adapter 1 (`adapters/adapter1/`)
- [ ] Adapter 2 (`adapters/adapter2/`)
- [ ] Adapter 3 (`adapters/adapter3/`) — *currently FROZEN at M1*
- [ ] AI Intelligence (`ai_intelligence/`)
- [ ] Platform Governance / Offline CLI (`platform_governance/`, `ailook_cli/`)
- [ ] FastAPI Backend / React Web Platform (`api/`, `website/`)
- [ ] Documentation / CI / Repository Hygiene

## Verification Evidence

Paste exact command outputs/counts (no skipped tests reported as passed):

- Python zero-skip quality gate: `X passed, 0 failed, 0 errors, 0 skipped`
- Frontend `npx tsc --noEmit`: `pass/fail`
- Frontend `npx vitest run`: `X passed, 0 failed, 0 skipped`
- Frontend `npm run build`: `pass/fail`
- Documentation link check: `CHECKED=X BROKEN=0`
- Secret scan: `0 hits`

## Safety & Hygiene Checklist

- [ ] No secrets, tokens, `.env` values, or credentials committed.
- [ ] No model weight binaries (`*.safetensors`, `*.bin`, `*.pt`), checkpoints, or raw/private datasets committed.
- [ ] No temporary files, local databases (`*.db`), or build artifacts committed.
- [ ] Protected files (`core_engine.py`, `lab/`, `api/security.py`) unchanged unless explicitly approved.
- [ ] Adapter 3 remains untouched (frozen at M1).
- [ ] Documentation matches actual implementation status (unified vocabulary in `docs/README.md`).
- [ ] Offline fixture results are not presented as live vulnerability-detection accuracy.
