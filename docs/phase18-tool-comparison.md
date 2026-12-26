# Phase 18 — External Tool Comparison (actual runs)

Date: 2026-12-26. All runs against authorized loopback Docker lab targets only. Tool output below is **observations**, not confirmed AI Look Findings; revalidation status is stated per row.

## Runs executed

### Nuclei (governed adapter, integrated)
- Image: `projectdiscovery/nuclei:v3.11.1` (pinned; templates v10.5.4 populated into Docker volume `lab_nuclei_templates` from a depth-1 clone on D: because scanner-network template download is unavailable in this environment).
- Invocation: `NucleiRunner` (`adapters/adapter2/nuclei_adapter.py`) via fixed argv `docker run --rm --network lab_ailook_lab_loopback --read-only -v lab_nuclei_templates:/tmp/nuclei-templates --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true --memory 512m --cpus 1 --pids-limit 128 -e HOME=/tmp <image> -u http://<service>:<port>/ -jsonl -silent -nc -duc -no-interactsh -rate-limit 20 -concurrency 5 -timeout 5 -retries 0 -tags exposure,misconfiguration -exclude-tags dos,bruteforce,fuzz,intrusive,code,headless,dns,network,ssl,file,websocket,javascript`
- Targets: `http://127.0.0.1:13000/` (mapped juice-shop:3000) and `http://127.0.0.1:19000/` (mapped waf-proxy:8080). Timeout budget 900 s/run (template compile dominates); upper-bound request estimate recorded by the adapter (rate×timeout) is a ceiling, not a measured count — nuclei stats were not captured on the JSONL path, stated honestly.
- Artifacts: `artifacts/phase18/nuclei-juice-direct.json`, `artifacts/phase18/nuclei-juice-waf.json` (both runs: status OK, 2 observations, 0 invalid lines, not truncated).

### Trivy (external, not integrated into Adapter 2)
- Image: `aquasec/trivy:0.77.0`; command: `image --scanners vuln --severity HIGH,CRITICAL --timeout 20m --format json bkimminich/juice-shop:v17.1.1` with cache volume `trivy-cache` (no docker.sock mount; Trivy pulled layers itself). Exit 0 after DB download (first attempt hit Trivy's internal scan timeout — rerun with `--timeout 20m` succeeded).
- Artifact: `artifacts/phase18/trivy-juice-shop.json`. Result: Debian 11.10 OS — 20 HIGH; Node.js deps — 229 HIGH + 54 CRITICAL (303 total). Most frequent: brace-expansion (65 HIGH), minimatch (42 HIGH), tar (42 HIGH), vm2 (35 CRITICAL + 12 HIGH), multer (10 HIGH), libssl/openssl (18 HIGH). Interpretation: shipped `node_modules`/dev artifacts and an EOL Debian 11 base — image-hygiene signal for Adapter 1/ops, **not** web findings. AI Look Adapter 2 correctly reports none of these as web vulnerabilities.

## Comparison table

| Tool | Target | Capability | Tool Result | AI Look Result (same target, Phase 14 baseline) | Difference | Integration Value |
|---|---|---|---|---|---|---|
| Nuclei v3.11.1 | Juice Shop direct | Exposure templates | `swagger-api` [info] at `/api-docs/swagger.json`; `prometheus-metrics` [medium] at `/metrics` | Missed both paths: probed `/swagger.json` + `/openapi.json` (SPA shell, false-positive "exposures"); no `/metrics` probe | **Complementary real endpoints found**; manual revalidation confirmed both genuine (`/metrics` = 23,775-byte Prometheus text; `/api-docs/swagger.json` = Swagger UI bundle HTML) | **High** — paths + signatures adopted into `ExposureAssessor` defaults with content-signature validation (Phase 20 branch) |
| Nuclei v3.11.1 | Juice Shop via WAF | Exposure templates | Identical 2 observations | 22 findings; `.env.example`/`app.bak` ABSENT behind WAF | CRS did **not** block `/metrics` or Swagger UI paths (no CRS rule for them) vs blocked env/backup path patterns — measured, not assumed | Medium — shows WAF coverage is path-pattern-specific |
| Nuclei v3.11.1 | Juice Shop direct | Misconfiguration templates | 0 misconfig observations (`-tags misconfiguration`) | 22× missing-CSP header findings | Different lenses: nuclei misconfig templates check specific patterns; AI Look's header check is broader for CSP. No nuclei header finding to correlate — **duplicate-capability check: keep AI Look's** | Low for headers; templates complement on endpoint discovery |
| Trivy 0.77.0 | Juice Shop image | OS/package CVEs | 303 HIGH+CRITICAL (54 CRITICAL) in image | Adapter 2: N/A (not a web test); no image findings | Entirely complementary (supply-chain vs runtime web) | Medium for Adapter 1/ops reporting; **not integrated** into Adapter 2 |
| (not run) ZAP baseline, httpx, ffuf/ferox, katana, nmap, nikto, testssl, sqlmap, semgrep | — | — | — | — | Evaluated on paper in `phase18-linux-security-tool-inventory.md`; reasons recorded (duplication, policy conflict, Adapter 1 scope, or heavy missing runners) | Deferred/rejected with rationale |

## Correlation & revalidation outcome
- Nuclei `prometheus-metrics` → manually revalidated (direct HTTP fetch: `text/plain`, `# HELP`/`# TYPE` exposition) → adopted as AI Look probe `/metrics` with Prometheus signature (Phase 20). Not counted as an AI Look Finding until the Phase 20 E2E assess run produces it through the canonical pipeline.
- Nuclei `swagger-api` → manually revalidated (Swagger UI distribution-bundle HTML at `/api-docs/swagger.json`) → adopted as probe with Swagger-UI/OpenAPI signature (Phase 20).
- Reverse correlation: AI Look's six Juice "exposures" from Phase 14 are all the identical 3,748-byte SPA shell (verified byte-length + `<app-root>` marker + `text/html`) — nuclei found none of them because its templates match content, not status codes. This is the evidence base for the Phase 20 signature fix; after the fix those six become REJECTED on Juice/crAPI by construction (unit-tested), while `/metrics` + `/api-docs/swagger.json` become the real exposure surface.
- No duplicate findings were created: nuclei observations stay in `artifacts/phase18/` + adapter results (`kind: EXTERNAL_OBSERVATION_NOT_VERIFIED`); AI Look Findings come only from its own deterministic verifiers in the Phase 20 E2E retest.
