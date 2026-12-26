# Phase 12 Audit — Deterministic Retest Engine & Adapter 1 Source-Hint Bridge

**Status: IMPLEMENTED AND VERIFIED (Branch `phase12/retest-and-source-hints`).**  
Validation: `2 passed in 0.94s` focused; **`347 passed in 94.01s`** full regression (`0` failed, `0` skipped, `0` warnings). Protected files unchanged vs `f938c9d`.

---

## 1. Modules Added

- `adapters/adapter2/retest.py`: `RetestEngine` re-executing stored verification contracts by Core finding fingerprint, comparing prior vs. new evidence SHA-256 digests, and delegating lifecycle transitions to `FindingsPipeline.process()` (`VERIFIED -> PRESENT`/`REOPENED`, deterministic negative-control `REJECTED -> ABSENT`/`FIXED`, `INCONCLUSIVE`/`BLOCKED`/`ERROR -> NOT_TESTED` preserving prior status).
- `adapters/adapter2/source_hints.py`: Optional read-only `SourceHintBundle` (native JSON & SARIF 2.1.0 loader) sanitizing strings with `sanitize_utf8_text()`, enforcing `ScopeEngine` fail-closed route filtering, and seeding untrusted `OPEN` hypotheses in `ExplorationLedger` with `source_file`/`source_line`/`rule_id` provenance (never creating confirmed Findings).
- `tests/test_phase12_retest_source_hints.py`: 4-scan live mutable HTTP lifecycle (`OPEN -> FIXED -> REOPENED -> WAF-blocked NOT_TESTED`) and Adapter 1 SARIF ingestion security tests.

## 2. Boundary Preservation

- Adapter 3 continuous scheduling, alerting, and client monitoring SDK remain strictly outside Adapter 2.
- Adapter 2 remains fully functional in black-box mode without any Adapter 1 source hints.

## 3. Git Delivery

- Base `main` (Phase 11 merged): `d3963be615e9d1f399b2b6cbdc9ce80b11553016` (PR #10).
- Branch: `phase12/retest-and-source-hints`.
- Implementation Commit: `5ab9540`
- Pull Request: https://github.com/hamzawy-s/ai-look/pull/11
