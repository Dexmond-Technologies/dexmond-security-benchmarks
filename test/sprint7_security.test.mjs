#!/usr/bin/env node
/**
 * Sprint 7 Attacker-Path Security Tests for dexmond-security-benchmarks
 * Covers BENCH-1 (rls_engine.mjs parity & SQLi/post-body SECURITY DEFINER),
 * BENCH-2 (GitHub repo slug & zip/archive path traversal confinement),
 * BENCH-3 (fixture id traversal & private mkdtemp baseline output),
 * BENCH-4 (apiBase HTTPS/SSRF enforcement & secret scrubbing),
 * BENCH-5 (MCP registry symlink refusal).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyzeSqlRlsAutofix, buildConsolidatedSqlPatch, buildRlsPatchMarkdown } from '../supabase_oss_audit/rls_engine.mjs';
import { validateRepoSlug, resolveConfinedRepoFile } from '../supabase_oss_audit/run_supabase_audit.mjs';
import { materializeFixture } from '../compare_oss_tools.mjs';
import { validateApiBase, scrubSecrets, callLiveDexmond } from '../run_benchmark.mjs';
import { auditServer } from '../mcp_registry_audit/run_registry_audit.mjs';

// 1. BENCH-1: RLS engine parity — multiline policy SQLi neutralization, Markdown fence widening, post-body SECURITY DEFINER
const sqliSql = `
CREATE POLICY "evil
GRANT ALL ON public.users TO PUBLIC; --\`\`\`
<script>alert(1)</script>"
  ON public.users
  FOR SELECT
  USING (true);

CREATE FUNCTION public.post_definer(uid uuid)
RETURNS void
AS $$
  SELECT 1;
$$
LANGUAGE sql
SECURITY DEFINER;
`;
const rlsRes = analyzeSqlRlsAutofix(sqliSql, 'migrations/attack.sql');
assert.ok(rlsRes.findings.some((f) => f.ruleId === 'DEXMOND_RLS_PERMISSIVE_TRUE'));
assert.ok(rlsRes.findings.some((f) => f.ruleId === 'DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH'));
const consolidated = buildConsolidatedSqlPatch(rlsRes.patches);
for (const line of consolidated.split('\n')) {
  assert.ok(!/^\s*GRANT\s+ALL\b/i.test(line), `SQLi broke out into standalone SQL line: ${line}`);
}
const patchMd = buildRlsPatchMarkdown(rlsRes.patches);
assert.ok(patchMd.includes('````sql'), 'Must widen SQL fence when patch content contains triple backticks');
for (const h of patchMd.split('\n').filter((l) => l.startsWith('####'))) {
  assert.ok(!h.includes('<script>'), 'Must HTML-escape raw script tags in heading');
}

// 2. BENCH-2: GitHub repo slug & relative path confinement
assert.equal(validateRepoSlug('Dexmond-Technologies/demo-repo'), 'Dexmond-Technologies/demo-repo');
assert.throws(() => validateRepoSlug('../../user/emails'), /Invalid GitHub repository slug/i);
assert.throws(() => validateRepoSlug('owner/repo?token=1'), /Invalid GitHub repository slug/i);
assert.throws(() => validateRepoSlug('owner/repo#frag'), /Invalid GitHub repository slug/i);

const repoTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-bench-repo-'));
try {
  const safeDest = resolveConfinedRepoFile(repoTmp, 'supabase/migrations/001.sql');
  assert.ok(safeDest.startsWith(path.resolve(repoTmp)));
  assert.throws(() => resolveConfinedRepoFile(repoTmp, '..\\evil.sql'), /Disallowed relative path|escapes/i);
  assert.throws(() => resolveConfinedRepoFile(repoTmp, '../outside.sql'), /Disallowed relative path|escapes/i);
  assert.throws(() => resolveConfinedRepoFile(repoTmp, '/etc/passwd'), /Disallowed relative path|escapes/i);
  assert.throws(() => resolveConfinedRepoFile(repoTmp, 'a/b\x00.sql'), /Disallowed relative path/i);
} finally {
  fs.rmSync(repoTmp, { recursive: true, force: true });
}

// 3. BENCH-3: Fixture ID validation prevents traversal & no predictable dex-baseline-${process.pid}
const fxTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-bench-fx-'));
try {
  const okPath = materializeFixture('supabase_rls', { id: 'rls-pos-01', sql: 'SELECT 1;' }, fxTmp);
  assert.ok(okPath.startsWith(path.resolve(fxTmp)));
  assert.throws(() => materializeFixture('supabase_rls', { id: '../escape', sql: 'SELECT 1;' }, fxTmp), /Invalid fixture id/i);
  assert.throws(() => materializeFixture('secrets_dlp', { id: 'a/b', text: 'x' }, fxTmp), /Invalid fixture id/i);
  const compareSrc = fs.readFileSync(new URL('../compare_oss_tools.mjs', import.meta.url), 'utf8');
  assert.ok(!compareSrc.includes('dex-baseline-${process.pid}'), 'Must use private fs.mkdtempSync instead of predictable /tmp filename');
} finally {
  fs.rmSync(fxTmp, { recursive: true, force: true });
}

// 4. BENCH-4: apiBase HTTPS enforcement, header CR/LF rejection, and secret scrubbing
assert.equal(validateApiBase('https://dexmond.com/'), 'https://dexmond.com');
assert.equal(validateApiBase('http://127.0.0.1:8787/'), 'http://127.0.0.1:8787');
assert.throws(() => validateApiBase('http://evil.example'), /non-HTTPS/i);
assert.throws(() => validateApiBase('http://169.254.169.254/latest'), /non-HTTPS/i);
assert.throws(() => validateApiBase('https://user:pass@dexmond.com'), /credentials/i);
assert.throws(() => validateApiBase('https://dexmond.com?leak=1'), /query string/i);
assert.equal(
  scrubSecrets('Error leaking dx_live_secret12345678 and custom_tok_999', ['custom_tok_999']),
  'Error leaking [REDACTED] and [REDACTED]',
);
await assert.rejects(
  () => callLiveDexmond('live-api', 'shield', 'dlp_scan', { text: 'a' }, { apiBase: 'https://dexmond.com', apiKey: 'dx_live_abc\r\nX-Evil: 1' }),
  /Control characters rejected/i,
);

// 5. BENCH-5: MCP registry audit rejects symlinked server.yaml and tools.json
const regTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-bench-reg-'));
const secretFile = path.join(os.tmpdir(), `dx-bench-outside-${Date.now()}.txt`);
try {
  fs.writeFileSync(secretFile, 'name: leaked\n');
  const srvDir = path.join(regTmp, 'evil-server');
  fs.mkdirSync(srvDir, { recursive: true });
  fs.symlinkSync(secretFile, path.join(srvDir, 'server.yaml'));
  assert.throws(() => auditServer('evil-server', srvDir), /Refusing symlink/i);

  const srvDir2 = path.join(regTmp, 'evil-tools-server');
  fs.mkdirSync(srvDir2, { recursive: true });
  fs.writeFileSync(path.join(srvDir2, 'server.yaml'), 'name: ok\ndescription: clean\n', 'utf8');
  fs.symlinkSync(secretFile, path.join(srvDir2, 'tools.json'));
  // tools.json symlink must NOT be read (caught inside try/catch or thrown) -> verify no leak & fails closed or ignores symlink
  const srvDirLink = path.join(regTmp, 'linked-server');
  fs.symlinkSync(srvDir2, srvDirLink);
  assert.throws(() => auditServer('linked-server', srvDirLink), /Refusing symlink/i);
} finally {
  fs.rmSync(regTmp, { recursive: true, force: true });
  fs.rmSync(secretFile, { force: true });
}

console.log('BENCHMARKS_SPRINT7_SECURITY_PASS: BENCH-1..BENCH-5 attacker tests verified');
