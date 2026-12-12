#!/usr/bin/env node
/**
 * OP-28: RLSGuard & DLP Performance Benchmark Runner (Zero Dependencies)
 *
 * Measures p50/p95/p99 latency (ms) and throughput (ops/sec) for:
 *   1. `supabase_oss_audit/rls_engine.mjs` (RLSGuard) across small/medium/large SQL migrations
 *   2. `run_benchmark.mjs` local reference baseline across all 60 fixtures (overall + secrets_dlp,
 *      supabase_rls, cwe_17, mcp_2025_06_18)
 *
 * Writes measured baseline results to `supabase_oss_audit/PERF_BASELINE.json`.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { analyzeSqlRlsAutofix } from '../supabase_oss_audit/rls_engine.mjs';
import { loadSuites, materializeFixtureInput, evaluateLocalBaseline } from '../run_benchmark.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const defaultOutPath = path.join(repoRoot, 'supabase_oss_audit', 'PERF_BASELINE.json');

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function measure(name, fn, { warmup = 25, iterations = 300, opsPerIter = 1 } = {}) {
  for (let i = 0; i < warmup; i++) fn();

  const samplesMs = new Array(iterations);
  const totalStart = performance.now();
  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    fn();
    samplesMs[i] = performance.now() - t0;
  }
  const totalMs = performance.now() - totalStart;
  samplesMs.sort((a, b) => a - b);

  const meanMs = samplesMs.reduce((a, b) => a + b, 0) / samplesMs.length;
  const totalOps = iterations * opsPerIter;
  const opsPerSec = totalMs > 0 ? (totalOps / totalMs) * 1000 : 0;

  return {
    benchmark: name,
    iterations,
    ops_per_iteration: opsPerIter,
    p50_ms: Number(percentile(samplesMs, 50).toFixed(4)),
    p95_ms: Number(percentile(samplesMs, 95).toFixed(4)),
    p99_ms: Number(percentile(samplesMs, 99).toFixed(4)),
    mean_ms: Number(meanMs.toFixed(4)),
    ops_per_sec: Number(opsPerSec.toFixed(1)),
  };
}

function buildSyntheticMigration(tableCount) {
  const parts = [];
  for (let i = 0; i < tableCount; i++) {
    const tbl = `public.entity_${i}`;
    parts.push(
      `-- Migration block ${i}\n` +
      `CREATE TABLE IF NOT EXISTS ${tbl} (\n` +
      `  id uuid PRIMARY KEY,\n` +
      `  user_id uuid NOT NULL,\n` +
      `  status text DEFAULT 'active',\n` +
      `  created_at timestamptz DEFAULT now()\n` +
      `);\n` +
      (i % 4 === 0 ? '' : `ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;\n`) +
      (i % 2 === 0 ? `ALTER TABLE ${tbl} FORCE ROW LEVEL SECURITY;\n` : '') +
      `CREATE POLICY "p_${i}" ON ${tbl} FOR SELECT USING (${i % 5 === 0 ? 'true' : 'auth.uid() = user_id'});\n`
    );
  }
  return parts.join('\n');
}

function main() {
  const args = process.argv.slice(2);
  const outIdx = args.indexOf('--out');
  const noWrite = args.includes('--no-write');
  const outPath = outIdx >= 0 && args[outIdx + 1] ? path.resolve(args[outIdx + 1]) : defaultOutPath;

  const suites = loadSuites();
  const rlsSuite = suites.find((s) => s.category === 'supabase_rls');
  const materializedAll = [];
  const materializedByCat = {};

  for (const suite of suites) {
    const items = suite.fixtures.map((f) => ({
      id: f.id,
      ...materializeFixtureInput(suite, f),
    }));
    materializedByCat[suite.category] = items;
    materializedAll.push(...items);
  }

  const mediumSql = buildSyntheticMigration(15); // ~5 KB
  const largeSql = buildSyntheticMigration(100); // ~35 KB

  const rlsEngineBenchmarks = {
    supabase_rls_15_fixtures_batch: measure(
      'rls_engine: 15-fixture corpus batch',
      () => {
        for (const f of rlsSuite.fixtures) analyzeSqlRlsAutofix(f.sql, `${f.id}.sql`);
      },
      { warmup: 30, iterations: 400, opsPerIter: rlsSuite.fixtures.length }
    ),
    medium_migration_15_tables: {
      bytes: Buffer.byteLength(mediumSql, 'utf8'),
      ...measure(
        'rls_engine: medium migration (15 tables)',
        () => analyzeSqlRlsAutofix(mediumSql, 'medium_migration.sql'),
        { warmup: 25, iterations: 300, opsPerIter: 1 }
      ),
    },
    large_migration_100_tables: {
      bytes: Buffer.byteLength(largeSql, 'utf8'),
      ...measure(
        'rls_engine: large migration (100 tables)',
        () => analyzeSqlRlsAutofix(largeSql, 'large_migration.sql'),
        { warmup: 15, iterations: 120, opsPerIter: 1 }
      ),
    },
  };

  const runnerBenchmarks = {
    full_60_fixture_suite: measure(
      'benchmark_runner: full 60-fixture local baseline',
      () => {
        for (const item of materializedAll) {
          evaluateLocalBaseline(item.service, item.operation, item.input);
        }
      },
      { warmup: 30, iterations: 400, opsPerIter: materializedAll.length }
    ),
    by_category: {},
  };

  for (const [cat, items] of Object.entries(materializedByCat)) {
    runnerBenchmarks.by_category[cat] = measure(
      `benchmark_runner: ${cat} (${items.length} fixtures)`,
      () => {
        for (const item of items) {
          evaluateLocalBaseline(item.service, item.operation, item.input);
        }
      },
      { warmup: 30, iterations: 400, opsPerIter: items.length }
    );
  }

  const report = {
    schema_version: '1.0.0',
    measured_utc: new Date().toISOString(),
    environment: {
      node_version: process.version,
      platform: process.platform,
      arch: process.arch,
      cpu_count: os.cpus().length,
    },
    rls_engine: rlsEngineBenchmarks,
    benchmark_runner: runnerBenchmarks,
  };

  if (!noWrite) {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }

  console.log(JSON.stringify(report, null, 2));
}

main();
