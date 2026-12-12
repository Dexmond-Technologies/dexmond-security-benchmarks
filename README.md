# Dexmond Public Reproducible Security Benchmarks

[![CI](https://github.com/Dexmond-Technologies/dexmond-security-benchmarks/actions/workflows/ci.yml/badge.svg)](https://github.com/Dexmond-Technologies/dexmond-security-benchmarks/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An open, reproducible, zero-dependency benchmark suite of **60 deterministic synthetic security fixtures** (40 vulnerable positives + 20 clean negative controls for honest false-positive-rate measurement) spanning 4 modern AppSec & AI-agent threat surfaces:

1. **Supabase / PostgreSQL RLS & SQL Safety (`supabase_rls`)** — 10 vulnerable + 5 clean (`sqlalpha.audit`)
2. **Secrets & Credential Leakage (`secrets_dlp`)** — 10 vulnerable + 5 clean (`shield.dlp_scan`)
3. **17-CWE Static Code Sinks (`cwe_17`)** — 10 vulnerable + 5 clean (`ai.security_review`)
4. **MCP `2025-06-18` Tool Poisoning & Auth Leaks (`mcp_2025_06_18`)** — 10 vulnerable + 5 clean (`shield.mcp_audit`)

> **Measurement Integrity Policy:** `run_benchmark.mjs` **never fabricates live API results** and **never silently substitutes local heuristics when a live API call fails or is rate-limited**. Live API metrics (`LIVE_DEXMOND_API`) and deterministic offline reference baseline metrics (`LOCAL_REFERENCE_BASELINE`) are strictly separated in both code and output tables.

## Fixture Corpus Summary

| Category | Fixture File | Target Engine | Vulnerable Positives | Clean Negative Controls | Total |
|---|---|---|---:|---:|---:|
| Supabase / PostgreSQL RLS | [`fixtures/supabase_rls.json`](fixtures/supabase_rls.json) | `sqlalpha.audit` | 10 | 5 | **15** |
| Secrets / DLP | [`fixtures/secrets_dlp.json`](fixtures/secrets_dlp.json) | `shield.dlp_scan` | 10 | 5 | **15** |
| 17-CWE Static Sinks | [`fixtures/cwe_17.json`](fixtures/cwe_17.json) | `ai.security_review` | 10 | 5 | **15** |
| MCP `2025-06-18` Tool Poisoning | [`fixtures/mcp_2025_06_18.json`](fixtures/mcp_2025_06_18.json) | `shield.mcp_audit` | 10 | 5 | **15** |
| **Total** | **4 suites** | **4 engines** | **40** | **20** | **60** |

*Note: Secret fixtures in `fixtures/secrets_dlp.json` are synthetic non-production patterns stored as `payload_parts` arrays and assembled at runtime so zero raw credential strings exist in Git history.*

## Reproducing the Benchmarks

Requires Node.js `>=18` (zero npm dependencies).

### 1. Live Dexmond API — Full 60/60 Run (`LIVE_DEXMOND_API`)
Get a free `dx_live_...` key at [dexmond.com/register.php](https://dexmond.com/register.php) (**5,000 free welcome credits / €5.00 value**):
```bash
export DEXMOND_API_KEY="dx_live_YOUR_KEY"
node run_benchmark.mjs --mode live-api --out results-live-api.json
```

### 2. Live Public Sandbox Preview — Rate-Limit-Friendly Sample (`LIVE_DEXMOND_API`)
No signup required; uses `https://dexmond.com/api/demo.php` (public per-IP rate limits apply, so use `--sample 2` to test 1 positive + 1 negative per category = 8 requests):
```bash
node run_benchmark.mjs --mode live-demo --sample 2 --delay-ms 250
```

### 3. Deterministic Offline Reference Baseline (`LOCAL_REFERENCE_BASELINE`)
Runs completely offline in CI without API calls or rate limits to validate corpus integrity and provide a transparent local regex reference baseline:
```bash
npm test
npm run bench:local
```

## Verified Results

### A. Deterministic Local Reference Baseline (`LOCAL_REFERENCE_BASELINE`)
Measured locally with `node run_benchmark.mjs --mode local-baseline` (Node v24.22.0):

| Category | Engine | Fixtures (Eval/Total) | TP | FN | TN | FP | Recall (TPR) | FPR | Precision | F1 | Median Latency |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `supabase_rls` | `sqlalpha.audit` | 15/15 | 10 | 0 | 5 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 0.03 ms |
| `secrets_dlp` | `shield.dlp_scan` | 15/15 | 10 | 0 | 5 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 0.02 ms |
| `cwe_17` | `ai.security_review` | 15/15 | 10 | 0 | 5 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 0.01 ms |
| `mcp_2025_06_18` | `shield.mcp_audit` | 15/15 | 10 | 0 | 5 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 0.01 ms |
| **Overall** | **All 4 Engines** | **60/60** | **40** | **0** | **20** | **0** | **100.0%** | **0.0%** | **100.0%** | **100.0%** | **0.01 ms** |

### B. Live Dexmond Public Sandbox (`/api/demo.php`, `LIVE_DEXMOND_API`)
- **Live engine verification:** All 4 engines (`sqlalpha.audit`, `shield.dlp_scan`, `ai.security_review`, `shield.mcp_audit`) were verified live against `https://dexmond.com/api/demo.php` on 2026-12-08 (clean controls returned `0` findings; vulnerable fixtures returned expected `AWS_ACCESS_KEY`, `missing_rls_enable` / `permissive_rls_using_true`, `RCE_EVAL_EXEC`, and `MCP-POISON-003` / `MCP-POISON-004` / `MCP-AUTH-001` / `MCP-ANN-001` findings).
- **Full 60-fixture unauthenticated demo run:** Because `https://dexmond.com/api/demo.php` enforces a public per-IP rate limit, running all 60 fixtures unauthenticated hit `HTTP 429` after prior sandbox requests (`2/60` evaluated: 2 TP, 0 FN; `58` explicitly reported as `rate_limited` and never substituted). To evaluate all 60/60 fixtures against live Dexmond engines without sandbox throttling, run `--mode live-api` with a free `DEXMOND_API_KEY`.

### C. Real-World Public Audit: All 327 Official Docker MCP Registry Servers
Beyond synthetic fixtures, [`mcp_registry_audit/run_registry_audit.mjs`](mcp_registry_audit/run_registry_audit.mjs) deterministically audited **all 327 official MCP server manifests** (`250` container + `77` remote) and **755 real production MCP tools** in [`docker/mcp-registry`](https://github.com/docker/mcp-registry) at commit `7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c` (`2026-12-11`):

- **97.6% (`244 / 250`)** of container-packaged MCP servers declare **no network egress restriction** (`run.allowHosts` or `disableNetwork: true`) — only `3` declare `allowHosts` and `3` run offline.
- **60.4% (`151 / 250`)** of container MCP servers hold **live API secrets with zero egress host allowlist**.
- **100.0% (`79 / 79`)** of destructive-named tools across the `28` populated `tools.json` catalogs (`755` total tools) lack MCP `2025-06-18` `annotations.destructiveHint`.
- **51.1% (`167 / 327`)** require static long-lived secrets without OAuth (`42 / 327` use OAuth); **`9`** explicitly `(Archived)` servers remain listed; **`0`** explicit prompt-poisoning or invisible-Unicode smuggling hits were found in the official registry manifests.

Full per-server table, scoring formula, and limitations: **[`mcp_registry_audit/REPORT.md`](mcp_registry_audit/REPORT.md)** · Raw machine-readable output: **[`mcp_registry_audit/RESULTS.json`](mcp_registry_audit/RESULTS.json)**.

```bash
git clone --depth 1 https://github.com/docker/mcp-registry.git /tmp/mcp-registry
node mcp_registry_audit/run_registry_audit.mjs --registry-dir /tmp/mcp-registry
```

### D. Real-World Public Audit: 25 Third-Party Open-Source Supabase / PostgreSQL Repos
Beyond synthetic fixtures, [`supabase_oss_audit/run_supabase_audit.mjs`](supabase_oss_audit/run_supabase_audit.mjs) audited **25 real third-party public GitHub repositories** (`311,319` combined GitHub stars, `1,078` non-empty `.sql` files — zero Dexmond-authored fixtures) using Dexmond's deterministic `rls_engine.mjs` (verified SHA-256 parity with `dexmond-gate-action/rls_autofix.mjs`) alongside real Gitleaks (`8.30.1`) and Semgrep (`1.161.0`, `p/security-audit`):

| Scanner | Real Third-Party Repos | `.sql` Files Audited | Cross-Migration Final-Schema Findings | Per-File Migration Findings |
|---|---:|---:|---:|---:|
| **Dexmond RLSGuard (`v1.3.0`)** | 25 | 1,078 | **854** (23/25 repos) | 1,030 |
| **Gitleaks (`8.30.1`)** | 25 | 1,078 | 2 *(secret scanner; not an RLS auditor)* | 2 |
| **Semgrep (`1.161.0`, `p/security-audit`)** | 25 | 1,078 | 0 *(general SAST; no native Supabase RLS rules)* | 0 |

- **Cross-Migration Rule Hits:** `DEXMOND_RLS_MISSING_ENABLE` (432), `DEXMOND_RLS_MISSING_FORCE` (205), `DEXMOND_RLS_ANON_GRANT` (111), `DEXMOND_RLS_PERMISSIVE_TRUE` (68), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (38).
- **One-Command Reproduction (GitHub Trees API, zero git clones):**
  ```bash
  node supabase_oss_audit/run_supabase_audit.mjs --github-repos supabase_oss_audit/REPOS.txt --out-json supabase_oss_audit/RESULTS.json --out-md supabase_oss_audit/REPORT.md
  ```
- **Full 25-Repo Table & Methodology:** **[`supabase_oss_audit/REPORT.md`](supabase_oss_audit/REPORT.md)** · **Repo List:** **[`supabase_oss_audit/REPOS.txt`](supabase_oss_audit/REPOS.txt)** · **Machine-Readable Results:** **[`supabase_oss_audit/RESULTS.json`](supabase_oss_audit/RESULTS.json)** · **Performance Baseline:** **[`supabase_oss_audit/PERF_BASELINE.json`](supabase_oss_audit/PERF_BASELINE.json)** (`npm run bench:perf` · `npm run verify:rls-parity`).

### E. Honest Head-to-Head OSS Scanner Comparison (Gitleaks `8.30.1` & Semgrep `1.161.0`)
Measured live against the exact same 60 fixtures via [`compare_oss_tools.mjs`](compare_oss_tools.mjs) (`npm run bench:oss`), documenting exact misses and synthetic-corpus caveats:

| Threat Surface (10 Pos / 5 Neg) | Dexmond Shield (`local-baseline`) | Gitleaks (`8.30.1`) | Semgrep (`1.161.0`, `p/security-audit` + `p/secrets`) |
|---|---|---|---|
| `supabase_rls` | 100.0% (10/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% |
| `secrets_dlp` | 100.0% (10/10) · FPR 0.0% | 60.0% (6/10) · FPR 0.0% | 20.0% (2/10) · FPR 0.0% |
| `cwe_17` | 100.0% (10/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% | 20.0% (2/10) · FPR 0.0% |
| `mcp_2025_06_18` | 100.0% (10/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% |

Full breakdown & fairness caveats (including Gitleaks' intentional allowlisting of AWS example key `AKIAIOSFODNN7EXAMPLE`): **[`OSS_COMPARISON.md`](OSS_COMPARISON.md)** · Raw JSON: **[`OSS_COMPARISON.json`](OSS_COMPARISON.json)**.

## Using With Dexmond GitHub Action & Pre-Commit

- **CI/CD PR Gate:** [`Dexmond-Technologies/dexmond-gate-action`](https://github.com/Dexmond-Technologies/dexmond-gate-action)
- **Local Pre-Commit Hooks:** [`Dexmond-Technologies/dexmond-pre-commit`](https://github.com/Dexmond-Technologies/dexmond-pre-commit)
- **SDKs, MCP Server & VS Code Extension:** [`Dexmond-Technologies/dexmond-sdk`](https://github.com/Dexmond-Technologies/dexmond-sdk)

## License

MIT © Dexmond Technologies Ltd (Ireland, CRO 821095)
