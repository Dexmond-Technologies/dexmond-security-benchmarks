#!/usr/bin/env node
import assert from 'node:assert/strict';
import { loadSuites, runBenchmark, formatMarkdownTable } from '../run_benchmark.mjs';

// 1. Validate fixture corpus size and balance
const suites = loadSuites();
assert.equal(suites.length, 4, 'Expected 4 benchmark categories');

let totalFixtures = 0;
let totalPos = 0;
let totalNeg = 0;
const seenIds = new Set();

for (const s of suites) {
  assert.ok(s.fixtures.length >= 12, `Category ${s.category} should have >=12 fixtures`);
  let pos = 0;
  let neg = 0;
  for (const f of s.fixtures) {
    assert.ok(!seenIds.has(f.id), `Duplicate fixture ID: ${f.id}`);
    seenIds.add(f.id);
    assert.ok(['vulnerable', 'clean'].includes(f.expected), `Invalid expected label in ${f.id}`);
    if (f.expected === 'vulnerable') pos++;
    else neg++;
  }
  assert.ok(pos >= 10, `Category ${s.category} should have >=10 positive cases`);
  assert.ok(neg >= 5, `Category ${s.category} should have >=5 clean negative controls`);
  totalFixtures += s.fixtures.length;
  totalPos += pos;
  totalNeg += neg;
}

assert.ok(totalFixtures >= 50, `Expected >=50 total fixtures, got ${totalFixtures}`);

// 2. Run deterministic local reference baseline
const localReport = await runBenchmark({ mode: 'local-baseline' });
assert.equal(localReport.measurement_type, 'LOCAL_REFERENCE_BASELINE');
assert.equal(localReport.overall.total, totalFixtures);
assert.equal(localReport.overall.evaluated, totalFixtures);
assert.equal(localReport.overall.errors, 0);
assert.equal(localReport.overall.tp, totalPos);
assert.equal(localReport.overall.tn, totalNeg);
assert.equal(localReport.overall.fp, 0);
assert.equal(localReport.overall.fn, 0);

const md = formatMarkdownTable(localReport);
assert.ok(md.includes('LOCAL_REFERENCE_BASELINE'));
assert.ok(md.includes('supabase_rls'));
assert.ok(md.includes('secrets_dlp'));
assert.ok(md.includes('cwe_17'));
assert.ok(md.includes('mcp_2025_06_18'));

console.log(
  `BENCHMARK SUITE TESTS PASS: ${totalFixtures} fixtures (${totalPos} positive, ${totalNeg} negative controls) across 4 categories verified.`
);
