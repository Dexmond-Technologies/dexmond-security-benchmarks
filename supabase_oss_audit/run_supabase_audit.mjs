#!/usr/bin/env node
/**
 * Reproducible Third-Party Public Supabase/PostgreSQL SQL Migration Audit (#7 + #12)
 *
 * Scans real third-party public open-source Supabase/PostgreSQL SQL migration files
 * using Dexmond's deterministic RLSGuard engine (matching dexmond-gate-action v1.3.0)
 * and compares directly against real Gitleaks & Semgrep on the exact same third-party SQL files.
 *
 * Supports two reproducible input modes:
 *   1. --github-repos <file-or-csv>  Fetches .sql files directly via GitHub Git Trees API +
 *      raw.githubusercontent.com into a temporary directory (zero slow git clones, automatic cleanup).
 *   2. --corpus-dir <dir>            Scans a local directory of checked-out repositories.
 *
 * Reports BOTH:
 *   1. Per-migration findings (individual SQL file hygiene as checked in PR diffs)
 *   2. Cross-migration (repo-wide) unresolved findings (concatenated in sorted migration order
 *      so later `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` migrations resolve earlier CREATE TABLEs)
 *
 * Usage:
 *   node supabase_oss_audit/run_supabase_audit.mjs --github-repos supabase_oss_audit/REPOS.txt \
 *     --out-json supabase_oss_audit/RESULTS.json --out-md supabase_oss_audit/REPORT.md
 *   node supabase_oss_audit/run_supabase_audit.mjs --corpus-dir /path/to/repos \
 *     --out-json supabase_oss_audit/RESULTS.json --out-md supabase_oss_audit/REPORT.md
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeSqlRlsAutofix } from './rls_engine.mjs';

function walkSqlFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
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

function resolveGithubToken() {
  if (process.env.GITHUB_TOKEN) return process.env.GITHUB_TOKEN.trim();
  if (process.env.GH_TOKEN) return process.env.GH_TOKEN.trim();
  try {
    const r = spawnSync('gh', ['auth', 'token'], { encoding: 'utf8', timeout: 5000 });
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  } catch {}
  return '';
}

function parseRepoList(spec) {
  if (fs.existsSync(spec) && fs.statSync(spec).isFile()) {
    return fs
      .readFileSync(spec, 'utf8')
      .split(/\r?\n/)
      .map((line) => line.replace(/#.*$/, '').trim())
      .filter(Boolean);
  }
  return spec
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function isIncludedSqlPath(relPath) {
  if (!relPath.toLowerCase().endsWith('.sql')) return false;
  const parts = relPath.split('/');
  return !parts.some((p) => p.startsWith('.') || p === 'node_modules' || p === 'vendor' || p === 'dist');
}

const SAFE_REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

export function validateRepoSlug(slug) {
  const s = String(slug || '').trim();
  if (!SAFE_REPO_SLUG_RE.test(s) || s.includes('..')) {
    throw new Error(`Invalid GitHub repository slug: "${s}"`);
  }
  return s;
}

export function resolveConfinedRepoFile(repoDir, relPath) {
  const normalized = String(relPath || '').replace(/\\/g, '/');
  if (!normalized || normalized.startsWith('/') || normalized.includes('\0') || normalized.split('/').includes('..')) {
    throw new Error(`Disallowed relative path in repo archive: "${relPath}"`);
  }
  const base = path.resolve(repoDir);
  const dest = path.resolve(base, normalized);
  const rel = path.relative(base, dest);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path escapes repository directory: "${relPath}"`);
  }
  return dest;
}

async function fetchJson(url, headers, timeoutMs = 15000) {
  const res = await fetch(url, { headers, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) {
    throw new Error(`GitHub API ${res.status} for ${url}`);
  }
  return res.json();
}

async function fetchText(url, headers, timeoutMs = 15000) {
  const res = await fetch(url, { headers, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} for ${url}`);
  }
  return res.text();
}

async function fetchGithubReposToDir(repoSlugs, tmpDir, maxSqlPerRepo = 250) {
  const token = resolveGithubToken();
  const apiHeaders = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'dexmond-security-benchmarks/supabase-oss-audit',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
  // Do NOT forward personal GitHub tokens to raw.githubusercontent.com for public repos unless explicitly opted in
  const rawHeaders = {
    'User-Agent': 'dexmond-security-benchmarks/supabase-oss-audit',
    ...(token && process.env.GITHUB_RAW_AUTH === '1' ? { Authorization: `Bearer ${token}` } : {}),
  };

  const repoMeta = new Map();

  for (const rawSlug of repoSlugs) {
    const slug = validateRepoSlug(rawSlug);
    const info = await fetchJson(`https://api.github.com/repos/${slug}`, apiHeaders);
    const fullName = validateRepoSlug(info.full_name);
    const defaultBranch = info.default_branch;
    const stars = Number.isInteger(info.stargazers_count) ? info.stargazers_count : 0;

    const commitInfo = await fetchJson(
      `https://api.github.com/repos/${fullName}/commits/${encodeURIComponent(defaultBranch)}`,
      apiHeaders
    );
    const fullSha = commitInfo.sha;
    const shortSha = fullSha.slice(0, 12);

    const tree = await fetchJson(
      `https://api.github.com/repos/${fullName}/git/trees/${fullSha}?recursive=1`,
      apiHeaders,
      25000
    );

    const sqlPaths = (tree.tree || [])
      .filter((item) => item.type === 'blob' && isIncludedSqlPath(item.path))
      .map((item) => item.path)
      .sort()
      .slice(0, maxSqlPerRepo);

    if (!sqlPaths.length) {
      console.error(`[skip] ${fullName}: 0 .sql files found`);
      continue;
    }

    const dirName = fullName.replace(/\//g, '__');
    const repoDir = path.join(tmpDir, dirName);
    fs.mkdirSync(repoDir, { recursive: true });

    const CONCURRENCY = 12;
    for (let i = 0; i < sqlPaths.length; i += CONCURRENCY) {
      const batch = sqlPaths.slice(i, i + CONCURRENCY);
      await Promise.all(
        batch.map(async (relPath) => {
          const dest = resolveConfinedRepoFile(repoDir, relPath);
          const encodedPath = relPath
            .split('/')
            .map((seg) => encodeURIComponent(seg))
            .join('/');
          const rawUrl = `https://raw.githubusercontent.com/${fullName}/${fullSha}/${encodedPath}`;
          const content = await fetchText(rawUrl, rawHeaders);
          fs.mkdirSync(path.dirname(dest), { recursive: true });
          fs.writeFileSync(dest, content, 'utf8');
        })
      );
    }

    repoMeta.set(dirName, { repo: fullName, commit: shortSha, stars });
    console.error(`[fetched] ${fullName} (${shortSha}, ★${stars}): ${sqlPaths.length} .sql files`);
  }

  return repoMeta;
}

async function main() {
  const args = process.argv.slice(2);
  const getArg = (flag) => {
    const i = args.indexOf(flag);
    return i >= 0 ? args[i + 1] : '';
  };
  const corpusDirArg = getArg('--corpus-dir');
  const githubReposArg = getArg('--github-repos');
  const maxSqlPerRepo = Number(getArg('--max-sql-per-repo') || 250);
  const outJson = getArg('--out-json');
  const outMd = getArg('--out-md');

  if (!corpusDirArg && !githubReposArg) {
    console.error(
      'Usage: node supabase_oss_audit/run_supabase_audit.mjs (--github-repos <file-or-csv> | --corpus-dir <dir>) [--out-json FILE] [--out-md FILE]'
    );
    process.exit(1);
  }
  if (corpusDirArg && !fs.existsSync(corpusDirArg)) {
    console.error(`Corpus directory does not exist: ${corpusDirArg}`);
    process.exit(1);
  }

  let corpusDir = corpusDirArg;
  let tempDir = '';
  let githubMeta = new Map();

  try {
    if (githubReposArg) {
      const slugs = parseRepoList(githubReposArg);
      if (!slugs.length) {
        console.error('No repositories specified in --github-repos');
        process.exit(1);
      }
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'supabase-oss-audit-'));
      corpusDir = tempDir;
      githubMeta = await fetchGithubReposToDir(slugs, tempDir, maxSqlPerRepo);
    }

    const repoDirs = fs
      .readdirSync(corpusDir, { withFileTypes: true })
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
    let totalStars = 0;

    for (const rName of repoDirs) {
      const rPath = path.join(corpusDir, rName);
      let commit = 'unknown';
      let remote = rName;
      let stars = null;

      if (githubMeta.has(rName)) {
        const m = githubMeta.get(rName);
        remote = m.repo;
        commit = m.commit;
        stars = m.stars;
      } else {
        try {
          commit = spawnSync('git', ['-C', rPath, 'rev-parse', '--short=12', 'HEAD'], { encoding: 'utf8' }).stdout.trim() || 'unknown';
          const u = spawnSync('git', ['-C', rPath, 'remote', 'get-url', 'origin'], { encoding: 'utf8' }).stdout.trim();
          if (u) remote = u.replace(/^https:\/\/github\.com\//, '').replace(/\.git$/, '');
        } catch {}
      }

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
      if (typeof stars === 'number') totalStars += stars;

      const entry = {
        repo: remote,
        commit,
        ...(typeof stars === 'number' ? { stars } : {}),
        sql_files: sqlFiles.length,
        files_flagged_per_file: filesWithFindings,
        per_file_findings: rPerFileFindings,
        final_schema_findings: finalFindings.length,
        final_schema_rules: rFinalRules,
      };
      repoResults.push(entry);
    }

    // Run real Gitleaks & Semgrep on the exact same third-party SQL corpus for honest comparison
    const gitleaksVer = cmdVersion('gitleaks', ['version']);
    const semgrepVer = cmdVersion('semgrep', ['--version']);
    let gitleaksSqlHits = 0;
    let semgrepSqlHits = 0;

    if (gitleaksVer) {
      const glOut = path.join(corpusDir, '_gl_sql.json');
      spawnSync('gitleaks', ['detect', '--no-git', '--source', corpusDir, '--report-format', 'json', '--report-path', glOut, '--no-banner'], {
        timeout: 120000,
      });
      if (fs.existsSync(glOut)) {
        try {
          const arr = JSON.parse(fs.readFileSync(glOut, 'utf8')) || [];
          gitleaksSqlHits = arr.filter((x) => String(x.File || '').toLowerCase().endsWith('.sql')).length;
        } catch {}
        fs.rmSync(glOut, { force: true });
      }
    }

    if (semgrepVer) {
      const sr = spawnSync(
        'semgrep',
        ['scan', '--config', 'p/security-audit', '--include', '*.sql', '--json', '--quiet', '--metrics=off', '--no-git-ignore', corpusDir],
        {
          encoding: 'utf8',
          timeout: 180000,
          maxBuffer: 20 * 1024 * 1024,
          env: { ...process.env, SEMGREP_SEND_METRICS: 'off' },
        }
      );
      if (sr.stdout) {
        try {
          const parsed = JSON.parse(sr.stdout);
          semgrepSqlHits = Array.isArray(parsed.results) ? parsed.results.length : 0;
        } catch {}
      }
    }

    const sortedRepos = [...repoResults].sort(
      (a, b) => b.final_schema_findings - a.final_schema_findings || (b.stars || 0) - (a.stars || 0) || a.repo.localeCompare(b.repo)
    );

    const summary = {
      measured_utc: new Date().toISOString(),
      repos_audited: sortedRepos.length,
      repos_with_final_schema_findings: reposWithFinalFindings,
      ...(totalStars > 0 ? { total_github_stars: totalStars } : {}),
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

    const hasStars = sortedRepos.some((r) => typeof r.stars === 'number');
    const starsNote = totalStars > 0 ? ` (${totalStars.toLocaleString('en-US')} combined GitHub stars)` : '';

    const md = [
      `# Third-Party Open-Source Supabase / PostgreSQL SQL Migration Audit`,
      ``,
      `> **Reproducibility & Independence Notice:** Measured on \`${summary.measured_utc.slice(0, 10)}\` against **${summary.repos_audited} real third-party public GitHub repositories**${starsNote} (${summary.sql_files_audited} non-empty real \`.sql\` files — zero Dexmond-authored fixtures) using Dexmond's deterministic \`rls_engine.mjs\` (matching \`dexmond-gate-action v1.3.0\`) alongside real **Gitleaks** (\`${gitleaksVer || 'n/a'}\`) and **Semgrep** (\`${semgrepVer || 'n/a'}\`, \`p/security-audit\`).`,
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
      hasStars
        ? `| Repository | Stars | Commit | \`.sql\` Files | Final-Schema Findings | Per-File Findings | Final-Schema Rules Triggered |`
        : `| Repository | Commit | \`.sql\` Files | Final-Schema Findings | Per-File Findings | Final-Schema Rules Triggered |`,
      hasStars ? `|---|---:|---|---:|---:|---:|---|` : `|---|---|---:|---:|---:|---|`,
      ...sortedRepos.map((r) => {
        const top =
          Object.entries(r.final_schema_rules)
            .sort((a, b) => b[1] - a[1])
            .map(([k, v]) => `\`${k}\` (${v})`)
            .join(', ') || 'Clean';
        return hasStars
          ? `| \`${r.repo}\` | ${(r.stars || 0).toLocaleString('en-US')} | \`${r.commit}\` | ${r.sql_files} | ${r.final_schema_findings} | ${r.per_file_findings} | ${top} |`
          : `| \`${r.repo}\` | \`${r.commit}\` | ${r.sql_files} | ${r.final_schema_findings} | ${r.per_file_findings} | ${top} |`;
      }),
      ``,
      `## Methodology & Honest Limitations`,
      ``,
      `- **Reproducible one-command execution:** \`node supabase_oss_audit/run_supabase_audit.mjs --github-repos supabase_oss_audit/REPOS.txt --out-json supabase_oss_audit/RESULTS.json --out-md supabase_oss_audit/REPORT.md\` fetches \`.sql\` blobs directly via the GitHub Git Trees API and \`raw.githubusercontent.com\` at HEAD commit SHAs, runs Dexmond RLSGuard + Gitleaks + Semgrep on the exact same files, and cleans up temporary files automatically.`,
      `- **Why two numbers (Cross-Migration vs. Per-File)?** In multi-file Supabase migration histories, a table created in \`001_init.sql\` may have \`ALTER TABLE ... ENABLE ROW LEVEL SECURITY\` added in \`002_rls.sql\`. Concatenating each repository's SQL files in sorted path order eliminates false positives from later-migration RLS enablement while still surfacing tables that remain unprotected in the final schema, permissive \`USING (true)\` / \`WITH CHECK (true)\` policies, broad \`GRANT ALL TO anon/PUBLIC\`, and \`SECURITY DEFINER\` functions missing \`SET search_path\`.`,
      `- **Intentional public tables & non-Supabase PostgreSQL schemas:** Some OSS repos intentionally leave public catalog, reference, or demo tables readable by \`anon\`, and non-Supabase PostgreSQL apps may enforce authorization in the application tier rather than via PostgreSQL RLS. Every finding above is a deterministic static signal meant for security review, not an automatic claim of an exploitable vulnerability in a specific upstream project.`,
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
      fs.writeFileSync(outJson, JSON.stringify({ summary, repos: sortedRepos }, null, 2) + '\n');
    }
    if (outMd) {
      fs.mkdirSync(path.dirname(outMd), { recursive: true });
      fs.writeFileSync(outMd, md);
    }
    console.log(JSON.stringify(summary, null, 2));
  } finally {
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
