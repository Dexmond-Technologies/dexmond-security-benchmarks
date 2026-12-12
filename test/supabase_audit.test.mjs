#!/usr/bin/env node
/**
 * Regression & Schema Integrity Tests for the 25-Repo Third-Party Supabase OSS Audit
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  analyzeSqlRlsAutofix,
  buildRlsPatchMarkdown,
  buildConsolidatedSqlPatch,
} from '../supabase_oss_audit/rls_engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const auditDir = path.join(repoRoot, 'supabase_oss_audit');

// 1. Verify rls_engine.mjs catches all 6 vulnerability classes with line-accurate patches
const vulnerableMigration = [
  '-- Synthetic regression check',
  'CREATE TABLE public.orders (id uuid primary key, user_id uuid);',
  'CREATE TABLE public.events (id uuid primary key, user_id uuid);',
  'ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;',
  'CREATE POLICY "open_orders" ON public.orders FOR SELECT USING (true);',
  'GRANT ALL PRIVILEGES ON TABLE public.orders TO anon;',
  'CREATE OR REPLACE FUNCTION public.sum_orders(uid uuid) RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;',
  "COPY public.orders TO PROGRAM 'id';",
].join('\n');

const vulnRes = analyzeSqlRlsAutofix(vulnerableMigration, 'migrations/001_init.sql');
const vulnRules = new Set(vulnRes.findings.map((f) => f.ruleId));

assert.ok(vulnRules.has('DEXMOND_RLS_MISSING_ENABLE'), 'Expected DEXMOND_RLS_MISSING_ENABLE');
assert.ok(vulnRules.has('DEXMOND_RLS_MISSING_FORCE'), 'Expected DEXMOND_RLS_MISSING_FORCE');
assert.ok(vulnRules.has('DEXMOND_RLS_PERMISSIVE_TRUE'), 'Expected DEXMOND_RLS_PERMISSIVE_TRUE');
assert.ok(vulnRules.has('DEXMOND_RLS_ANON_GRANT'), 'Expected DEXMOND_RLS_ANON_GRANT');
assert.ok(vulnRules.has('DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH'), 'Expected DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH');
assert.ok(vulnRules.has('DEXMOND_SQL_COPY_PROGRAM_RCE'), 'Expected DEXMOND_SQL_COPY_PROGRAM_RCE');
assert.equal(vulnRes.findings.length, 6);
assert.equal(vulnRes.patches.length, 6);
assert.equal(vulnRes.findings.find((f) => f.ruleId === 'DEXMOND_RLS_MISSING_ENABLE').line, 2);

const patchMd = buildRlsPatchMarkdown(vulnRes.patches);
assert.ok(patchMd.includes('RLSGuard Auto-Fix SQL Patches (6 ready-to-apply migration fixes)'));
const consolidatedSql = buildConsolidatedSqlPatch(vulnRes.patches);
assert.ok(consolidatedSql.includes('BEGIN;') && consolidatedSql.includes('COMMIT;'));

// 2. Verify zero false positives on properly hardened SQL & comments / TEMP tables
const hardenedMigration = [
  '-- CREATE TABLE public.commented_out (id int);',
  '/* CREATE TABLE public.block_commented (id int); */',
  'CREATE TEMP TABLE scratch_stage (id int);',
  'CREATE TABLE public.accounts (id uuid primary key, user_id uuid not null);',
  'ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;',
  'ALTER TABLE public.accounts FORCE ROW LEVEL SECURITY;',
  'CREATE POLICY "accounts_owner" ON public.accounts FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);',
  "CREATE OR REPLACE FUNCTION public.safe_sum(uid uuid) RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT 1; $$;",
].join('\n');

const cleanRes = analyzeSqlRlsAutofix(hardenedMigration, 'migrations/002_hardened.sql');
assert.equal(cleanRes.findings.length, 0, `Expected 0 findings on hardened SQL, got ${JSON.stringify(cleanRes.findings)}`);
assert.equal(cleanRes.patches.length, 0);
assert.equal(buildRlsPatchMarkdown(cleanRes.patches), '');
assert.equal(buildConsolidatedSqlPatch(cleanRes.patches), '');

// 3. Verify cross-migration RLS resolution (table created in 001, hardened in 002)
const migration1 = 'CREATE TABLE public.profiles (id uuid primary key, user_id uuid not null);\n';
const migration2 = [
  'ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;',
  'ALTER TABLE public.profiles FORCE ROW LEVEL SECURITY;',
  'CREATE POLICY "profiles_owner" ON public.profiles FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);',
].join('\n');

assert.equal(analyzeSqlRlsAutofix(migration1, '001.sql').findings.length, 1);
assert.equal(analyzeSqlRlsAutofix(`${migration1}\n${migration2}`, 'combined.sql').findings.length, 0);

// 4. Validate supabase_oss_audit/RESULTS.json schema & mathematical integrity
const resultsPath = path.join(auditDir, 'RESULTS.json');
const reportPath = path.join(auditDir, 'REPORT.md');
const reposListPath = path.join(auditDir, 'REPOS.txt');
assert.ok(fs.existsSync(resultsPath), 'Missing supabase_oss_audit/RESULTS.json');
assert.ok(fs.existsSync(reportPath), 'Missing supabase_oss_audit/REPORT.md');
assert.ok(fs.existsSync(reposListPath), 'Missing supabase_oss_audit/REPOS.txt');

const listedRepos = fs
  .readFileSync(reposListPath, 'utf8')
  .split(/\r?\n/)
  .map((l) => l.replace(/#.*$/, '').trim())
  .filter(Boolean);
assert.equal(listedRepos.length, 25, 'Expected 25 repos in supabase_oss_audit/REPOS.txt');

const data = JSON.parse(fs.readFileSync(resultsPath, 'utf8'));
assert.ok(data && typeof data === 'object', 'RESULTS.json must be a JSON object');
assert.ok(data.summary && typeof data.summary === 'object', 'Missing summary object');
assert.ok(Array.isArray(data.repos), 'Missing repos array');

const { summary, repos } = data;
assert.ok(!Number.isNaN(Date.parse(summary.measured_utc)), 'Invalid summary.measured_utc ISO timestamp');
assert.equal(summary.repos_audited, 25, 'Expected 25 audited third-party repos');
assert.equal(repos.length, summary.repos_audited, 'repos.length must equal summary.repos_audited');
assert.equal(summary.repos_with_final_schema_findings, 23);
assert.equal(summary.total_github_stars, 311319);
assert.equal(summary.sql_files_audited, 1078);
assert.equal(summary.dexmond_rlsguard_final_schema_findings, 854);
assert.equal(summary.dexmond_rlsguard_per_file_findings, 1030);
assert.equal(summary.gitleaks_sql_findings, 2);
assert.equal(summary.semgrep_sql_findings, 0);
assert.equal(typeof summary.gitleaks_version, 'string');
assert.equal(typeof summary.semgrep_version, 'string');

const sumValues = (obj) => Object.values(obj || {}).reduce((acc, n) => acc + Number(n), 0);

assert.equal(
  sumValues(summary.final_schema_rule_totals),
  summary.dexmond_rlsguard_final_schema_findings,
  'final_schema_rule_totals sum must match dexmond_rlsguard_final_schema_findings'
);
assert.equal(
  sumValues(summary.per_file_rule_totals),
  summary.dexmond_rlsguard_per_file_findings,
  'per_file_rule_totals sum must match dexmond_rlsguard_per_file_findings'
);

let repoFinalSum = 0;
let repoPerFileSum = 0;
let repoWithFindingsCount = 0;
let repoSqlFilesSum = 0;
let repoStarsSum = 0;
const seenRepos = new Set();
const recomputedRuleTotals = {};

for (const r of repos) {
  assert.match(r.repo, /^[^/\s]+\/[^/\s]+$/, `Invalid repo slug: ${r.repo}`);
  assert.ok(!seenRepos.has(r.repo), `Duplicate repo in RESULTS.json: ${r.repo}`);
  seenRepos.add(r.repo);
  assert.match(r.commit, /^[0-9a-f]{12}$/, `Invalid 12-char commit SHA for ${r.repo}: ${r.commit}`);
  assert.ok(Number.isInteger(r.stars) && r.stars >= 0, `Invalid stars for ${r.repo}: ${r.stars}`);
  assert.ok(Number.isInteger(r.sql_files) && r.sql_files > 0);
  assert.ok(Number.isInteger(r.files_flagged_per_file) && r.files_flagged_per_file >= 0 && r.files_flagged_per_file <= r.sql_files);
  assert.ok(Number.isInteger(r.per_file_findings) && r.per_file_findings >= 0);
  assert.ok(Number.isInteger(r.final_schema_findings) && r.final_schema_findings >= 0);
  assert.ok(r.final_schema_rules && typeof r.final_schema_rules === 'object');
  assert.equal(
    sumValues(r.final_schema_rules),
    r.final_schema_findings,
    `Rule sum mismatch for ${r.repo}`
  );

  for (const [rule, count] of Object.entries(r.final_schema_rules)) {
    assert.ok(rule.startsWith('DEXMOND_'), `Unexpected rule ID: ${rule}`);
    assert.ok(Number.isInteger(count) && count > 0);
    recomputedRuleTotals[rule] = (recomputedRuleTotals[rule] || 0) + count;
  }

  repoSqlFilesSum += r.sql_files;
  repoFinalSum += r.final_schema_findings;
  repoPerFileSum += r.per_file_findings;
  repoStarsSum += r.stars;
  if (r.final_schema_findings > 0) repoWithFindingsCount++;
}

assert.equal(repoFinalSum, summary.dexmond_rlsguard_final_schema_findings);
assert.equal(repoPerFileSum, summary.dexmond_rlsguard_per_file_findings);
assert.equal(repoWithFindingsCount, summary.repos_with_final_schema_findings);
assert.equal(repoStarsSum, summary.total_github_stars);
assert.ok(repoSqlFilesSum >= summary.sql_files_audited, 'Total repo SQL files must be >= non-empty sql_files_audited');
assert.deepEqual(recomputedRuleTotals, summary.final_schema_rule_totals, 'Recomputed per-rule totals must match summary.final_schema_rule_totals');

// 5. Verify REPORT.md contains every audited repo and key headline metrics
const reportMd = fs.readFileSync(reportPath, 'utf8');
assert.ok(reportMd.includes('854'), 'REPORT.md missing 854 cross-migration findings total');
assert.ok(reportMd.includes('1078'), 'REPORT.md missing 1078 SQL files count');
assert.ok(reportMd.includes('311,319'), 'REPORT.md missing combined GitHub stars');
for (const r of repos) {
  assert.ok(reportMd.includes(r.repo), `REPORT.md missing repo ${r.repo}`);
  assert.ok(reportMd.includes(r.commit), `REPORT.md missing commit ${r.commit}`);
}

console.log(
  `SUPABASE OSS AUDIT TESTS PASS: rls_engine.mjs (6/6 rules + 0 FP + cross-migration) & RESULTS.json (${repos.length} repos, ${summary.sql_files_audited} SQL files, ${summary.dexmond_rlsguard_final_schema_findings} final-schema findings) verified.`
);
