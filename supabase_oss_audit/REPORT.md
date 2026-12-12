# Third-Party Open-Source Supabase / PostgreSQL SQL Migration Audit

> **Reproducibility & Independence Notice:** Measured on `2026-12-12` against **25 real third-party public GitHub repositories** (311,319 combined GitHub stars) (1078 non-empty real `.sql` files — zero Dexmond-authored fixtures) using Dexmond's deterministic `rls_engine.mjs` (matching `dexmond-gate-action v1.3.0`) alongside real **Gitleaks** (`8.30.1`) and **Semgrep** (`1.161.0`, `p/security-audit`).

## Executive Summary (Third-Party Public SQL Migrations)

| Scanner | Real Third-Party Repos Scanned | `.sql` Files Scanned | Cross-Migration Final-Schema Findings | Per-File Migration Findings |
|---|---:|---:|---:|---:|
| **Dexmond RLSGuard (`v1.3.0`)** | 25 | 1078 | **854** (23/25 repos) | 1030 |
| **Gitleaks (`8.30.1`)** | 25 | 1078 | 2 *(secret scanner; not an RLS auditor)* | 2 |
| **Semgrep (`1.161.0`, `p/security-audit`)** | 25 | 1078 | 0 *(general SAST; no native Supabase RLS rules)* | 0 |

## Rule Hit Breakdown (Cross-Migration Final Schema)

| Rule ID | Cross-Migration Final-Schema Hits | Per-File Hits |
|---|---:|---:|
| `DEXMOND_RLS_MISSING_ENABLE` | 432 | 525 |
| `DEXMOND_RLS_MISSING_FORCE` | 205 | 288 |
| `DEXMOND_RLS_ANON_GRANT` | 111 | 111 |
| `DEXMOND_RLS_PERMISSIVE_TRUE` | 68 | 68 |
| `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` | 38 | 38 |

## Per-Repository Breakdown (Exact Commit SHAs)

| Repository | Stars | Commit | `.sql` Files | Final-Schema Findings | Per-File Findings | Final-Schema Rules Triggered |
|---|---:|---|---:|---:|---:|---|
| `gridaco/grida` | 2,742 | `1bc64e08480d` | 117 | 244 | 293 | `DEXMOND_RLS_ANON_GRANT` (96), `DEXMOND_RLS_MISSING_FORCE` (89), `DEXMOND_RLS_PERMISSIVE_TRUE` (35), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (17), `DEXMOND_RLS_MISSING_ENABLE` (7) |
| `classroomio/classroomio` | 1,757 | `ce0e0767c7ac` | 69 | 146 | 147 | `DEXMOND_RLS_MISSING_ENABLE` (146) |
| `logto-io/logto` | 15,064 | `dab09dc636a2` | 83 | 79 | 79 | `DEXMOND_RLS_MISSING_ENABLE` (79) |
| `documenso/documenso` | 16,071 | `d95266f575cc` | 173 | 68 | 69 | `DEXMOND_RLS_MISSING_ENABLE` (68) |
| `gronxb/hot-updater` | 1,875 | `ae77014a0cae` | 6 | 58 | 98 | `DEXMOND_RLS_MISSING_ENABLE` (29), `DEXMOND_RLS_MISSING_FORCE` (29) |
| `umami-software/umami` | 40,738 | `71b7be542490` | 48 | 45 | 53 | `DEXMOND_RLS_MISSING_ENABLE` (45) |
| `supabase/storage` | 1,360 | `0e5275677923` | 120 | 37 | 37 | `DEXMOND_RLS_MISSING_ENABLE` (16), `DEXMOND_RLS_MISSING_FORCE` (13), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (8) |
| `mckaywrigley/chatbot-ui` | 33,291 | `81328b61d2a4` | 26 | 36 | 36 | `DEXMOND_RLS_MISSING_FORCE` (26), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (10) |
| `akdeb/ElatoAI` | 2,139 | `f363ba2e7f04` | 14 | 26 | 26 | `DEXMOND_RLS_PERMISSIVE_TRUE` (11), `DEXMOND_RLS_ANON_GRANT` (9), `DEXMOND_RLS_MISSING_FORCE` (6) |
| `hoppscotch/hoppscotch` | 81,094 | `f690151d3f26` | 22 | 23 | 23 | `DEXMOND_RLS_MISSING_ENABLE` (23) |
| `supabase/realtime` | 7,707 | `dc27044f0866` | 81 | 13 | 58 | `DEXMOND_RLS_MISSING_ENABLE` (7), `DEXMOND_RLS_MISSING_FORCE` (3), `DEXMOND_RLS_PERMISSIVE_TRUE` (3) |
| `devtodollars/mvp-boilerplate` | 997 | `7b450887df87` | 7 | 13 | 26 | `DEXMOND_RLS_MISSING_FORCE` (7), `DEXMOND_RLS_PERMISSIVE_TRUE` (6) |
| `twentyhq/twenty` | 62,162 | `412fc17be792` | 16 | 10 | 10 | `DEXMOND_RLS_MISSING_ENABLE` (10) |
| `vercel/nextjs-subscription-payments` | 7,698 | `bdd0813206e4` | 3 | 9 | 14 | `DEXMOND_RLS_MISSING_FORCE` (5), `DEXMOND_RLS_PERMISSIVE_TRUE` (4) |
| `midday-ai/midday` | 15,156 | `51587319f26a` | 40 | 8 | 8 | `DEXMOND_RLS_MISSING_FORCE` (6), `DEXMOND_RLS_PERMISSIVE_TRUE` (2) |
| `supabase-community/database-build` | 2,951 | `de2c18d36f7f` | 8 | 8 | 8 | `DEXMOND_RLS_MISSING_FORCE` (5), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (2), `DEXMOND_RLS_PERMISSIVE_TRUE` (1) |
| `supabase-community/supabase-kubernetes` | 847 | `14cbe96a17b2` | 12 | 8 | 10 | `DEXMOND_RLS_ANON_GRANT` (6), `DEXMOND_RLS_MISSING_ENABLE` (2) |
| `usebasejump/basejump` | 938 | `7a1f95ccef74` | 18 | 7 | 7 | `DEXMOND_RLS_MISSING_FORCE` (6), `DEXMOND_RLS_PERMISSIVE_TRUE` (1) |
| `supabase-community/supabase-by-example` | 59 | `a40be7fe6e18` | 45 | 7 | 15 | `DEXMOND_RLS_PERMISSIVE_TRUE` (5), `DEXMOND_RLS_MISSING_FORCE` (2) |
| `scosman/CMSaasStarter` | 2,375 | `2e61406c0764` | 3 | 3 | 6 | `DEXMOND_RLS_MISSING_FORCE` (3) |
| `supabase-community/chatgpt-your-files` | 518 | `005fd90817fa` | 6 | 3 | 3 | `DEXMOND_RLS_MISSING_FORCE` (2), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (1) |
| `supabase-community/nextjs-openai-doc-search` | 1,726 | `50d6bb71706b` | 2 | 2 | 2 | `DEXMOND_RLS_MISSING_FORCE` (2) |
| `supabase-community/expo-stripe-payments-with-supabase-functions` | 126 | `5462873f714a` | 2 | 1 | 2 | `DEXMOND_RLS_MISSING_FORCE` (1) |
| `openstatusHQ/openstatus` | 9,306 | `383ac8fa06cb` | 101 | 0 | 0 | Clean |
| `supabase/auth` | 2,622 | `3272cc4d3e9a` | 79 | 0 | 0 | Clean |

## Methodology & Honest Limitations

- **Reproducible one-command execution:** `node supabase_oss_audit/run_supabase_audit.mjs --github-repos supabase_oss_audit/REPOS.txt --out-json supabase_oss_audit/RESULTS.json --out-md supabase_oss_audit/REPORT.md` fetches `.sql` blobs directly via the GitHub Git Trees API and `raw.githubusercontent.com` at HEAD commit SHAs, runs Dexmond RLSGuard + Gitleaks + Semgrep on the exact same files, and cleans up temporary files automatically.
- **Why two numbers (Cross-Migration vs. Per-File)?** In multi-file Supabase migration histories, a table created in `001_init.sql` may have `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` added in `002_rls.sql`. Concatenating each repository's SQL files in sorted path order eliminates false positives from later-migration RLS enablement while still surfacing tables that remain unprotected in the final schema, permissive `USING (true)` / `WITH CHECK (true)` policies, broad `GRANT ALL TO anon/PUBLIC`, and `SECURITY DEFINER` functions missing `SET search_path`.
- **Intentional public tables & non-Supabase PostgreSQL schemas:** Some OSS repos intentionally leave public catalog, reference, or demo tables readable by `anon`, and non-Supabase PostgreSQL apps may enforce authorization in the application tier rather than via PostgreSQL RLS. Every finding above is a deterministic static signal meant for security review, not an automatic claim of an exploitable vulnerability in a specific upstream project.
- **Why Gitleaks & Semgrep report 0 (or near-0) here:** Gitleaks scans for leaked credentials and Semgrep `p/security-audit` focuses on application-layer SAST (Python/JS/Go/Java/etc.) rather than PostgreSQL/Supabase RLS semantics. Teams running Gitleaks + Semgrep in CI still have a blind spot on Supabase SQL migrations — which is the exact gap Dexmond RLSGuard fills.

## Try It On Your Own Migrations

- Zero-signup browser RLS auditor: https://dexmond.com/free-tools/supabase-rls-auditor.html
- GitHub Actions PR gate with automatic SQL auto-fix diffs: https://github.com/marketplace/actions/dexmond-security-gate
