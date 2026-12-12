# Third-Party Open-Source Supabase / PostgreSQL SQL Migration Audit

> **Reproducibility & Independence Notice:** Measured on `2026-12-12` against **7 real third-party public GitHub repositories** (54 real `.sql` files — zero Dexmond-authored fixtures) using Dexmond's deterministic `rls_engine.mjs` (matching `dexmond-gate-action v1.3.0`) alongside real **Gitleaks** (`8.30.1`) and **Semgrep** (`1.161.0`, `p/security-audit`).

## Executive Summary (Third-Party Public SQL Migrations)

| Scanner | Real Third-Party Repos Scanned | `.sql` Files Scanned | Cross-Migration Final-Schema Findings | Per-File Migration Findings |
|---|---:|---:|---:|---:|
| **Dexmond RLSGuard (`v1.3.0`)** | 7 | 54 | **113** (7/7 repos) | 168 |
| **Gitleaks (`8.30.1`)** | 7 | 54 | 0 *(secret scanner; not an RLS auditor)* | 0 |
| **Semgrep (`1.161.0`, `p/security-audit`)** | 7 | 54 | 0 *(general SAST; no native Supabase RLS rules)* | 0 |

## Rule Hit Breakdown (Cross-Migration Final Schema)

| Rule ID | Cross-Migration Final-Schema Hits | Per-File Hits |
|---|---:|---:|
| `DEXMOND_RLS_MISSING_FORCE` | 48 | 65 |
| `DEXMOND_RLS_MISSING_ENABLE` | 29 | 69 |
| `DEXMOND_RLS_PERMISSIVE_TRUE` | 20 | 20 |
| `DEXMOND_RLS_ANON_GRANT` | 9 | 9 |
| `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` | 7 | 5 |

## Per-Repository Breakdown (Exact Commit SHAs)

| Repository | Commit | `.sql` Files | Final-Schema Findings | Per-File Findings | Final-Schema Rules Triggered |
|---|---|---:|---:|---:|---|
| `gronxb/hot-updater` | `ae77014a0cae` | 6 | 58 | 98 | `DEXMOND_RLS_MISSING_ENABLE` (29), `DEXMOND_RLS_MISSING_FORCE` (29) |
| `akdeb/ElatoAI` | `f363ba2e7f04` | 14 | 26 | 26 | `DEXMOND_RLS_PERMISSIVE_TRUE` (11), `DEXMOND_RLS_ANON_GRANT` (9), `DEXMOND_RLS_MISSING_FORCE` (6) |
| `supabase-community/supabase-by-example` | `a40be7fe6e18` | 45 | 12 | 20 | `DEXMOND_RLS_PERMISSIVE_TRUE` (5), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (5), `DEXMOND_RLS_MISSING_FORCE` (2) |
| `vercel/nextjs-subscription-payments` | `bdd0813206e4` | 3 | 10 | 14 | `DEXMOND_RLS_MISSING_FORCE` (5), `DEXMOND_RLS_PERMISSIVE_TRUE` (4), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (1) |
| `scosman/CMSaasStarter` | `2e61406c0764` | 3 | 4 | 6 | `DEXMOND_RLS_MISSING_FORCE` (3), `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` (1) |
| `supabase-community/nextjs-openai-doc-search` | `50d6bb71706b` | 2 | 2 | 2 | `DEXMOND_RLS_MISSING_FORCE` (2) |
| `supabase-community/expo-stripe-payments-with-supabase-functions` | `5462873f714a` | 2 | 1 | 2 | `DEXMOND_RLS_MISSING_FORCE` (1) |

## Methodology & Honest Limitations

- **Why two numbers (Cross-Migration vs. Per-File)?** In multi-file Supabase migration histories, a table created in `001_init.sql` may have `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` added in `002_rls.sql`. Concatenating each repository's SQL files in sorted path order eliminates false positives from later-migration RLS enablement while still surfacing tables that remain unprotected in the final schema, permissive `USING (true)` / `WITH CHECK (true)` policies, broad `GRANT ALL TO anon/PUBLIC`, and `SECURITY DEFINER` functions missing `SET search_path`.
- **Intentional public tables:** Some OSS repos intentionally leave public catalog, reference, or demo tables readable by `anon`. Every finding above is a deterministic static signal meant for security review, not an automatic claim of an exploitable vulnerability in a specific upstream project.
- **Why Gitleaks & Semgrep report 0 (or near-0) here:** Gitleaks scans for leaked credentials and Semgrep `p/security-audit` focuses on application-layer SAST (Python/JS/Go/Java/etc.) rather than PostgreSQL/Supabase RLS semantics. Teams running Gitleaks + Semgrep in CI still have a blind spot on Supabase SQL migrations — which is the exact gap Dexmond RLSGuard fills.

## Try It On Your Own Migrations

- Zero-signup browser RLS auditor: https://dexmond.com/free-tools/supabase-rls-auditor.html
- GitHub Actions PR gate with automatic SQL auto-fix diffs: https://github.com/marketplace/actions/dexmond-security-gate
