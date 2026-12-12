#!/usr/bin/env node
/**
 * OP-05: RLSGuard Engine Parity Verifier
 *
 * Verifies that `supabase_oss_audit/rls_engine.mjs` stays 100% synchronized with the canonical
 * `dexmond-gate-action/rls_autofix.mjs` when present locally (exact SHA-256 + identical outputs
 * across all `fixtures/supabase_rls.json` test vectors), and validates internal fixture parity
 * in standalone CI environments where sibling repositories are not checked out.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { analyzeSqlRlsAutofix as localAnalyze } from '../supabase_oss_audit/rls_engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const localEnginePath = path.join(repoRoot, 'supabase_oss_audit', 'rls_engine.mjs');
const fixturesPath = path.join(repoRoot, 'fixtures', 'supabase_rls.json');

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function resolveCanonicalPath(argv) {
  const idx = argv.indexOf('--canonical');
  if (idx >= 0 && argv[idx + 1]) return path.resolve(argv[idx + 1]);
  if (process.env.DEXMOND_CANONICAL_RLS_ENGINE) {
    return path.resolve(process.env.DEXMOND_CANONICAL_RLS_ENGINE);
  }
  return path.resolve(repoRoot, '..', 'dexmond-gate-action', 'rls_autofix.mjs');
}

const canonicalPath = resolveCanonicalPath(process.argv.slice(2));
const suite = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
assert.ok(Array.isArray(suite.fixtures) && suite.fixtures.length >= 15, 'Expected >=15 supabase_rls fixtures');

// Expected deterministic RLSGuard rule coverage on the RLS-specific fixtures in fixtures/supabase_rls.json
// (Note: rls-pos-06..10 are DML/DDL/SQLi fixtures tested by sqlalpha.audit rather than RLSGuard schema rules.)
const EXPECTED_RLS_RULES = {
  'rls-pos-01': ['DEXMOND_RLS_MISSING_ENABLE'],
  'rls-pos-02': ['DEXMOND_RLS_MISSING_FORCE'],
  'rls-pos-03': ['DEXMOND_RLS_PERMISSIVE_TRUE'],
  'rls-pos-04': ['DEXMOND_RLS_PERMISSIVE_TRUE'],
  'rls-pos-05': ['DEXMOND_RLS_MISSING_ENABLE', 'DEXMOND_RLS_ANON_GRANT'],
};

const localSha = sha256File(localEnginePath);

// 1. Always validate internal fixture parity & determinism (works in standalone CI)
let cleanVerified = 0;
let rlsPositiveVerified = 0;
for (const fixture of suite.fixtures) {
  const first = localAnalyze(fixture.sql, `${fixture.id}.sql`);
  const second = localAnalyze(fixture.sql, `${fixture.id}.sql`);
  assert.deepEqual(first, second, `Non-deterministic output on fixture ${fixture.id}`);
  assert.equal(first.findings.length, first.patches.length, `findings/patches mismatch on ${fixture.id}`);

  if (fixture.expected === 'clean') {
    assert.equal(
      first.findings.length,
      0,
      `Clean fixture ${fixture.id} produced unexpected findings: ${JSON.stringify(first.findings)}`
    );
    cleanVerified++;
  } else if (EXPECTED_RLS_RULES[fixture.id]) {
    const gotRules = first.findings.map((f) => f.ruleId).sort();
    const wantRules = [...EXPECTED_RLS_RULES[fixture.id]].sort();
    assert.deepEqual(gotRules, wantRules, `Rule mismatch on ${fixture.id}: got ${gotRules}, want ${wantRules}`);
    rlsPositiveVerified++;
  }
}

assert.equal(cleanVerified, 5, 'Expected 5 clean RLS negative controls verified');
assert.equal(rlsPositiveVerified, 5, 'Expected 5 RLS positive schema fixtures verified');

// 2. When canonical dexmond-gate-action/rls_autofix.mjs is present locally, enforce strict SHA-256 + output parity
if (fs.existsSync(canonicalPath)) {
  const canonicalSha = sha256File(canonicalPath);
  assert.equal(
    localSha,
    canonicalSha,
    `RLSGuard engine drift detected!\n  local:     ${localEnginePath} (${localSha})\n  canonical: ${canonicalPath} (${canonicalSha})\nCopy canonical rls_autofix.mjs -> supabase_oss_audit/rls_engine.mjs.`
  );

  const canonicalMod = await import(pathToFileURL(canonicalPath).href);
  assert.equal(typeof canonicalMod.analyzeSqlRlsAutofix, 'function', 'Canonical module missing analyzeSqlRlsAutofix');

  for (const fixture of suite.fixtures) {
    const a = localAnalyze(fixture.sql, `${fixture.id}.sql`);
    const b = canonicalMod.analyzeSqlRlsAutofix(fixture.sql, `${fixture.id}.sql`);
    assert.deepEqual(a, b, `Output parity mismatch between local and canonical engine on ${fixture.id}`);
  }

  console.log(
    `RLS_PARITY_PASS [local+canonical]: SHA-256=${localSha.slice(0, 12)} matches dexmond-gate-action/rls_autofix.mjs; ${suite.fixtures.length}/${suite.fixtures.length} fixture outputs identical (${rlsPositiveVerified} RLS pos, ${cleanVerified} clean neg).`
  );
} else {
  console.log(
    `RLS_PARITY_PASS [standalone-ci]: SHA-256=${localSha.slice(0, 12)}; ${suite.fixtures.length}/${suite.fixtures.length} internal fixture parity checks verified (${rlsPositiveVerified} RLS pos, ${cleanVerified} clean neg; canonical sibling not present).`
  );
}
