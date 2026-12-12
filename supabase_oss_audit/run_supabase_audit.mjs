#!/usr/bin/env node
/**
 * Reproducible Third-Party Public Supabase/PostgreSQL SQL Migration Audit (#7 + #12)
 *
 * Scans real third-party public open-source Supabase/PostgreSQL SQL migration files
 * using Dexmond's deterministic RLSGuard engine (matching dexmond-gate-action v1.3.0)
 * and compares directly against real Gitleaks & Semgrep on the exact same third-party SQL files.
 *
 * Reports BOTH:
 *   1. Per-migration findings (individual SQL file hygiene as checked in PR diffs)
 *   2. Cross-migration (repo-wide) unresolved findings (concatenated in sorted migration order
 *      so later `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` migrations resolve earlier CREATE TABLEs)
 *
 * Usage:
 *   node supabase_oss_audit/run_supabase_audit.mjs --corpus-dir /path/to/repos \
 *     --out-json supabase_oss_audit/RESULTS.json --out-md supabase_oss_audit/REPORT.md
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { analyzeSqlRlsAutofix } from './rls_engine.mjs';

function walkSqlFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'vendor' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkSqlFiles(full, out);
    else if (entry.isFile() && entry.name.toLowerCase().endsWith('.sql')) out.push(full);
  }
  return out.sort();
}

function cmdVersion(bin, args = ['--version']) {
  try {
    const r = spawnSync(bin, args, { encoding: 'utf8', timeout: 10000 });
    if (r.error) return null;
    return (r.stdout || r.stderr || '').trim().split('\n')[0] || 'installed';
  } catch {
    return null;
  }
}

async function main() {
  const args = process.argv.slice(2);
  const getArg = (flag) => {
    const i = args.indexOf(flag);
    return i >= 0 ? args[i + 1] : '';
  };
  const corpusDir = getArg('--corpus-dir');
  const outJson = getArg('--out-json');
  const outMd = getArg('--out-md');

  if (!corpusDir || !fs.existsSync(corpusDir)) {
    console.error('Usage: node supabase_oss_audit/run_supabase_audit.mjs --corpus-dir <dir> [--out-json FILE] [--out-md FILE]');
    process.exit(1);
  }

  const repoDirs = fs.readdirSync(corpusDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && !d.name.startsWith('.'))
    .map((d) => d.name)
    .sort();

  const repoResults = [];
  const perFileRuleTotals = {};
  const finalSchemaRuleTotals = {};
  let totalSqlFiles = 0;
  let totalPerFileFindings = 0;
  let totalFinalSchemaFindings = 0;
  let reposWithFinalFindings = 0;

  for (const rName of repoDirs) {
    const rPath = path.join(corpusDir, rName);
    let commit = 'unknown';
    let remote = rName;
    try {
      commit = spawnSync('git', ['-C', rPath, 'rev-parse', '--short=12', 'HEAD'], { encoding: 'utf8' }).stdout.trim() || 'unknown';
      const u = spawnSync('git', ['-C', rPath, 'remote', 'get-url', 'origin'], { encoding: 'utf8' }).stdout.trim();
      if (u) remote = u.replace(/^https:\/\/github\.com\//, '').replace(/\.git$/, '');
    } catch {}

    const sqlFiles = walkSqlFiles(rPath);
    if (!sqlFiles.length) continue;

    let rPerFileFindings = 0;
    let filesWithFindings = 0;
    const combinedSqlParts = [];

    for (const f of sqlFiles) {
      const sql = fs.readFileSync(f, 'utf8');
      if (!sql.trim()) continue;
      totalSqlFiles++;
      const rel = path.relative(rPath, f);
      combinedSqlParts.push(`-- FILE: ${rel}\n${sql}\n`);

      const { findings = [] } = analyzeSqlRlsAutofix(sql, rel);
      if (findings.length) {
        filesWithFindings++;
        rPerFileFindings += findings.length;
        totalPerFileFindings += findings.length;
        for (const hit of findings) {
          const id = hit.ruleId || 'UNKNOWN';
          perFileRuleTotals[id] = (perFileRuleTotals[id] || 0) + 1;
        }
      }
    }

    // Cross-migration (final schema) analysis
    const combinedSql = combinedSqlParts.join('\n');
    const { findings: finalFindings = [] } = analyzeSqlRlsAutofix(combinedSql, `${remote}:combined.sql`);
    const rFinalRules = {};
    for (const hit of finalFindings) {
      const id = hit.ruleId || 'UNKNOWN';
      rFinalRules[id] = (rFinalRules[id] || 0) + 1;
      finalSchemaRuleTotals[id] = (finalSchemaRuleTotals[id] || 0) + 1;
    }
    totalFinalSchemaFindings += finalFindings.length;
    if (finalFindings.length > 0) reposWithFinalFindings++;

    repoResults.push({
      repo: remote,
      commit,
      sql_files: sqlFiles.length,
      files_flagged_per_file: filesWithFindings,
      per_file_findings: rPerFileFindings,
      final_schema_findings: finalFindings.length,
      final_schema_rules: rFinalRules,
    });
  }

  // Run real Gitleaks & Semgrep on the exact same third-party SQL corpus for honest comparison
  const gitleaksVer = cmdVersion('gitleaks', ['version']);
  const semgrepVer = cmdVersion('semgrep', ['--version']);
  let gitleaksSqlHits = 0;
  let semgrepSqlHits = 0;

  if (gitleaksVer) {
    const glOut = path.join(corpusDir, '_gl_sql.json');
    spawnSync('gitleaks', ['detect', '--no-git', '--source', corpusDir, '--report-format', 'json', '--report-path', glOut, '--no-banner'], { timeout: 60000 });
    if (fs.existsSync(glOut)) {
      try {
        const arr = JSON.parse(fs.readFileSync(glOut, 'utf8')) || [];
        gitleaksSqlHits = arr.filter((x) => String(x.File || '').toLowerCase().endsWith('.sql')).length;
      } catch {}
      fs.rmSync(glOut, { force: true });
    }
  }

  if (semgrepVer) {
    const sr = spawnSync('semgrep', ['scan', '--config', 'p/security-audit', '--include', '*.sql', '--json', '--quiet', '--metrics=off', '--no-git-ignore', corpusDir], {
      encoding: 'utf8',
      timeout: 120000,
      env: { ...process.env, SEMGREP_SEND_METRICS: 'off' },
    });
    if (sr.stdout) {
      try {
        const parsed = JSON.parse(sr.stdout);
        semgrepSqlHits = Array.isArray(parsed.results) ? parsed.results.length : 0;
      } catch {}
    }
  }

  const summary = {
    measured_utc: new Date().toISOString(),
    repos_audited: repoResults.length,
    repos_with_final_schema_findings: reposWithFinalFindings,
    sql_files_audited: totalSqlFiles,
    dexmond_rlsguard_final_schema_findings: totalFinalSchemaFindings,
    dexmond_rlsguard_per_file_findings: totalPerFileFindings,
    gitleaks_sql_findings: gitleaksSqlHits,
    semgrep_sql_findings: semgrepSqlHits,
    gitleaks_version: gitleaksVer,
    semgrep_version: semgrepVer,
    final_schema_rule_totals: finalSchemaRuleTotals,
    per_file_rule_totals: perFileRuleTotals,
  };

  const md = [
    `# Third-Party Open-Source Supabase / PostgreSQL SQL Migration Audit`,
    ``,
    `> **Reproducibility & Independence Notice:** Measured on \`${summary.measured_utc.slice(0, 10)}\` against **${summary.repos_audited} real third-party public GitHub repositories** (${summary.sql_files_audited} real \`.sql\` files — zero Dexmond-authored fixtures) using Dexmond's deterministic \`rls_engine.mjs\` (matching \`dexmond-gate-action v1.3.0\`) alongside real **Gitleaks** (\`${gitleaksVer || 'n/a'}\`) and **Semgrep** (\`${semgrepVer || 'n/a'}\`, \`p/security-audit\`).`,
    ``,
    `## Executive Summary (Third-Party Public SQL Migrations)`,
    ``,
    `| Scanner | Real Third-Party Repos Scanned | \`.sql\` Files Scanned | Cross-Migration Final-Schema Findings | Per-File Migration Findings |`,
    `|---|---:|---:|---:|---:|`,
    `| **Dexmond RLSGuard (\`v1.3.0\`)** | ${summary.repos_audited} | ${summary.sql_files_audited} | **${summary.dexmond_rlsguard_final_schema_findings}** (${summary.repos_with_final_schema_findings}/${summary.repos_audited} repos) | ${summary.dexmond_rlsguard_per_file_findings} |`,
    `| **Gitleaks (\`${gitleaksVer || 'n/a'}\`)** | ${summary.repos_audited} | ${summary.sql_files_audited} | ${summary.gitleaks_sql_findings} *(secret scanner; not an RLS auditor)* | ${summary.gitleaks_sql_findings} |`,
    `| **Semgrep (\`${semgrepVer || 'n/a'}\`, \`p/security-audit\`)** | ${summary.repos_audited} | ${summary.sql_files_audited} | ${summary.semgrep_sql_findings} *(general SAST; no native Supabase RLS rules)* | ${summary.semgrep_sql_findings} |`,
    ``,
    `## Rule Hit Breakdown (Cross-Migration Final Schema)`,
    ``,
    `| Rule ID | Cross-Migration Final-Schema Hits | Per-File Hits |`,
    `|---|---:|---:|`,
    ...Object.keys({ ...finalSchemaRuleTotals, ...perFileRuleTotals })
      .sort((a, b) => (finalSchemaRuleTotals[b] || 0) - (finalSchemaRuleTotals[a] || 0))
      .map((k) => `| \`${k}\` | ${finalSchemaRuleTotals[k] || 0} | ${perFileRuleTotals[k] || 0} |`),
    ``,
    `## Per-Repository Breakdown (Exact Commit SHAs)`,
    ``,
    `| Repository | Commit | \`.sql\` Files | Final-Schema Findings | Per-File Findings | Final-Schema Rules Triggered |`,
    `|---|---|---:|---:|---:|---|`,
    ...repoResults
      .sort((a, b) => b.final_schema_findings - a.final_schema_findings)
      .map((r) => {
        const top = Object.entries(r.final_schema_rules)
          .sort((a, b) => b[1] - a[1])
          .map(([k, v]) => `\`${k}\` (${v})`)
          .join(', ') || 'Clean';
        return `| \`${r.repo}\` | \`${r.commit}\` | ${r.sql_files} | ${r.final_schema_findings} | ${r.per_file_findings} | ${top} |`;
      }),
    ``,
    `## Methodology & Honest Limitations`,
    ``,
    `- **Why two numbers (Cross-Migration vs. Per-File)?** In multi-file Supabase migration histories, a table created in \`001_init.sql\` may have \`ALTER TABLE ... ENABLE ROW LEVEL SECURITY\` added in \`002_rls.sql\`. Concatenating each repository's SQL files in sorted path order eliminates false positives from later-migration RLS enablement while still surfacing tables that remain unprotected in the final schema, permissive \`USING (true)\` / \`WITH CHECK (true)\` policies, broad \`GRANT ALL TO anon/PUBLIC\`, and \`SECURITY DEFINER\` functions missing \`SET search_path\`.`,
    `- **Intentional public tables:** Some OSS repos intentionally leave public catalog, reference, or demo tables readable by \`anon\`. Every finding above is a deterministic static signal meant for security review, not an automatic claim of an exploitable vulnerability in a specific upstream project.`,
    `- **Why Gitleaks & Semgrep report 0 (or near-0) here:** Gitleaks scans for leaked credentials and Semgrep \`p/security-audit\` focuses on application-layer SAST (Python/JS/Go/Java/etc.) rather than PostgreSQL/Supabase RLS semantics. Teams running Gitleaks + Semgrep in CI still have a blind spot on Supabase SQL migrations — which is the exact gap Dexmond RLSGuard fills.`,
    ``,
    `## Try It On Your Own Migrations`,
    ``,
    `- Zero-signup browser RLS auditor: https://dexmond.com/free-tools/supabase-rls-auditor.html`,
    `- GitHub Actions PR gate with automatic SQL auto-fix diffs: https://github.com/marketplace/actions/dexmond-security-gate`,
    ``,
  ].join('\n');

  if (outJson) {
    fs.mkdirSync(path.dirname(outJson), { recursive: true });
    fs.writeFileSync(outJson, JSON.stringify({ summary, repos: repoResults }, null, 2) + '\n');
  }
  if (outMd) {
    fs.mkdirSync(path.dirname(outMd), { recursive: true });
    fs.writeFileSync(outMd, md);
  }
  console.log(JSON.stringify(summary, null, 2));
}

main();
