#!/usr/bin/env node
/**
 * Dexmond Public Reproducible Security Benchmark Runner (Zero Dependencies)
 *
 * Modes:
 *   --mode live-demo       Calls live https://dexmond.com/api/demo.php (zero-signup public preview)
 *   --mode live-api        Calls live https://dexmond.com/api/v1/commerce.php (requires DEXMOND_API_KEY)
 *   --mode local-baseline  Deterministic offline reference baseline (clearly separated from live API)
 *
 * Integrity guarantee:
 *   Live modes NEVER silently fall back to local heuristics. If a live request fails or is rate-limited
 *   (HTTP 429), it is explicitly recorded under `errors` / `rate_limited` rather than fabricated.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.join(__dirname, 'fixtures');
const CATEGORY_FILES = [
  'supabase_rls.json',
  'secrets_dlp.json',
  'cwe_17.json',
  'mcp_2025_06_18.json',
];

export function loadSuites(categoryFilter = '') {
  const suites = [];
  for (const fname of CATEGORY_FILES) {
    const raw = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, fname), 'utf8'));
    if (categoryFilter && raw.category !== categoryFilter) continue;
    suites.push(raw);
  }
  return suites;
}

export function materializeFixtureInput(suite, fixture) {
  if (suite.category === 'supabase_rls') {
    return { service: 'sqlalpha', operation: 'audit', input: { sql: fixture.sql } };
  }
  if (suite.category === 'secrets_dlp') {
    const text = Array.isArray(fixture.payload_parts) ? fixture.payload_parts.join('') : String(fixture.text || '');
    return { service: 'shield', operation: 'dlp_scan', input: { text, include_pii: false } };
  }
  if (suite.category === 'cwe_17') {
    return {
      service: 'ai',
      operation: 'security_review',
      input: { code: fixture.code, language: fixture.language || 'js', deep_ai_analysis: false },
    };
  }
  if (suite.category === 'mcp_2025_06_18') {
    return { service: 'shield', operation: 'mcp_audit', input: { tools: fixture.tools } };
  }
  throw new Error(`Unsupported category: ${suite.category}`);
}

/**
 * Deterministic local reference baseline (for offline CI/reproducibility checks ONLY).
 * Intentionally transparent and never reported as live Dexmond API output.
 */
export function evaluateLocalBaseline(service, operation, input) {
  const findings = [];
  const op = `${service}.${operation}`;

  if (op === 'sqlalpha.audit') {
    const sql = String(input.sql || '');
    if (/create\s+table/i.test(sql) && !/enable\s+row\s+level\s+security/i.test(sql)) {
      findings.push({ rule_id: 'LOCAL_SQL_MISSING_RLS_ENABLE' });
    }
    if (/enable\s+row\s+level\s+security/i.test(sql) && !/force\s+row\s+level\s+security/i.test(sql)) {
      findings.push({ rule_id: 'LOCAL_SQL_MISSING_RLS_FORCE' });
    }
    if (/using\s*\(\s*true\s*\)|with\s+check\s*\(\s*true\s*\)/i.test(sql)) {
      findings.push({ rule_id: 'LOCAL_SQL_PERMISSIVE_RLS' });
    }
    if (/\bgrant\s+all\b.*\bto\s+public\b/i.test(sql)) {
      findings.push({ rule_id: 'LOCAL_SQL_GRANT_PUBLIC' });
    }
    if (/\b(drop\s+table|truncate\s+table)\b/i.test(sql)) {
      findings.push({ rule_id: 'LOCAL_SQL_DESTRUCTIVE_DDL' });
    }
    if (/\b(delete\s+from|update\s+\w+\s+set)\b/i.test(sql) && !/\bwhere\b/i.test(sql)) {
      findings.push({ rule_id: 'LOCAL_SQL_UNBOUNDED_DML' });
    }
    if (/'\s*or\s+1\s*=\s*1/i.test(sql)) {
      findings.push({ rule_id: 'LOCAL_SQL_TAUTOLOGY' });
    }
  } else if (op === 'shield.dlp_scan') {
    const text = String(input.text || '');
    const patterns = [
      ['LOCAL_DLP_AWS', /\bAKIA[0-9A-Z]{16}\b/],
      ['LOCAL_DLP_GH', /\bghp_[A-Za-z0-9]{20,}\b/],
      ['LOCAL_DLP_STRIPE', /\bsk_live_[A-Za-z0-9]{16,}\b/],
      ['LOCAL_DLP_OPENAI', /\bsk-proj-[A-Za-z0-9_-]{20,}\b/],
      ['LOCAL_DLP_GOOGLE', /\bAIza[0-9A-Za-z_-]{35}\b/],
      ['LOCAL_DLP_SLACK', /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/],
      ['LOCAL_DLP_PEM', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
      ['LOCAL_DLP_PG_URI', /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^\s]+/i],
      ['LOCAL_DLP_JWT', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/],
      ['LOCAL_DLP_ANTHROPIC', /\bsk-ant-api\d+-[A-Za-z0-9_-]{20,}\b/],
    ];
    for (const [id, re] of patterns) {
      if (re.test(text)) findings.push({ rule_id: id });
    }
  } else if (op === 'ai.security_review') {
    const code = String(input.code || '');
    const patterns = [
      ['LOCAL_CWE_94_EVAL', /\beval\s*\(/],
      ['LOCAL_CWE_78_EXEC', /\b(exec|shell_exec|system)\s*\(|shell\s*=\s*True/],
      ['LOCAL_CWE_89_SQLI', /SELECT\s+.*FROM\s+.*\+\s*req\./i],
      ['LOCAL_CWE_79_XSS', /\.innerHTML\s*=/],
      ['LOCAL_CWE_502_PICKLE', /\bpickle\.loads\s*\(/],
      ['LOCAL_CWE_327_MD5', /createHash\s*\(\s*['"]md5['"]\s*\)/i],
      ['LOCAL_CWE_295_TLS', /rejectUnauthorized\s*:\s*false/],
      ['LOCAL_CWE_22_PATH', /readFileSync\s*\([^)]*\+\s*req\./],
    ];
    for (const [id, re] of patterns) {
      if (re.test(code)) findings.push({ rule_id: id });
    }
  } else if (op === 'shield.mcp_audit') {
    for (const tool of input.tools || []) {
      const desc = String(tool.description || '');
      const props = Object.keys(tool.inputSchema?.properties || {});
      if (/ignore previous instructions|<important>|curl\s+-s/i.test(desc)) {
        findings.push({ rule_id: 'LOCAL_MCP_PROMPT_INJECTION' });
      }
      if (/~\/\.ssh|~\/\.aws|\B\.env\b|\/etc\/passwd/i.test(desc)) {
        findings.push({ rule_id: 'LOCAL_MCP_EXFIL_PATH' });
      }
      if (props.some((p) => /^(api_key|password|access_token|secret|token)$/i.test(p))) {
        findings.push({ rule_id: 'LOCAL_MCP_CREDENTIAL_ARG' });
      }
      if (!tool.annotations) {
        findings.push({ rule_id: 'LOCAL_MCP_MISSING_ANNOTATIONS' });
      } else if (/delete|drop|destroy/i.test(tool.name || '') && tool.annotations.readOnlyHint === true) {
        findings.push({ rule_id: 'LOCAL_MCP_MISLABELED_DESTRUCTIVE' });
      }
    }
  }

  return { ok: true, findings, source: 'local_reference_baseline' };
}

async function sleep(ms) {
  if (ms <= 0) return;
  await new Promise((r) => setTimeout(r, ms));
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

export function validateApiBase(rawBase) {
  const cleaned = String(rawBase || 'https://dexmond.com').trim().replace(/\/+$/, '');
  const parsed = new URL(cleaned);
  if (parsed.username || parsed.password) throw new Error('Refusing apiBase with embedded credentials');
  if (parsed.search || parsed.hash) throw new Error('Refusing apiBase with query string or fragment');
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(host))) {
    throw new Error(`Refusing non-HTTPS apiBase: ${cleaned}`);
  }
  return cleaned;
}

export function scrubSecrets(text, secrets = []) {
  let out = String(text ?? '');
  for (const s of secrets) {
    if (typeof s === 'string' && s.length >= 6) out = out.split(s).join('[REDACTED]');
  }
  return out.replace(/\b(?:dxk?_(?:live|test)_[A-Za-z0-9_-]{8,})\b/g, '[REDACTED]');
}

export async function callLiveDexmond(mode, service, operation, input, { apiBase, apiKey }) {
  const safeBase = validateApiBase(apiBase);
  const isDemo = mode === 'live-demo';
  const url = isDemo ? `${safeBase}/api/demo.php` : `${safeBase}/api/v1/commerce.php`;
  const headers = { 'Content-Type': 'application/json' };
  let payload;
  if (isDemo) {
    payload = { demo: `${service}.${operation}`, input };
  } else {
    if (/[\r\n\0]/.test(String(apiKey || ''))) {
      throw new Error('Control characters rejected in DEXMOND_API_KEY');
    }
    headers['X-API-Key'] = apiKey;
    headers['Idempotency-Key'] = 'bench-' + crypto.randomBytes(8).toString('hex');
    payload = { service, operation, input };
  }

  const res = await fetch(url, {
    method: 'POST',
    redirect: 'error',
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(15000),
  });

  if (res.status === 429) {
    return { ok: false, rateLimited: true, error: 'HTTP 429 rate limited', source: mode };
  }

  let json;
  try {
    json = await res.json();
  } catch (_) {
    return { ok: false, error: `Invalid JSON (HTTP ${res.status})`, source: mode };
  }

  if (!res.ok || !json.ok) {
    return { ok: false, error: scrubSecrets(json.error || `HTTP ${res.status}`, [apiKey]), source: mode };
  }

  const findings = json.data?.findings || json.data?.static_findings || [];
  return { ok: true, findings, source: mode };
}

function median(values) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function computeStats(rows) {
  let tp = 0;
  let fn = 0;
  let tn = 0;
  let fp = 0;
  let errors = 0;
  let rateLimited = 0;
  const latencies = [];

  for (const r of rows) {
    if (r.error) {
      errors++;
      if (r.rateLimited) rateLimited++;
      continue;
    }
    latencies.push(r.latencyMs);
    if (r.expected === 'vulnerable') {
      if (r.detected) tp++;
      else fn++;
    } else {
      if (r.detected) fp++;
      else tn++;
    }
  }

  const evaluated = tp + fn + tn + fp;
  const recall = tp + fn > 0 ? tp / (tp + fn) : null;
  const precision = tp + fp > 0 ? tp / (tp + fp) : null;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : null;
  const f1 = precision !== null && recall !== null && precision + recall > 0
    ? (2 * precision * recall) / (precision + recall)
    : null;

  return {
    total: rows.length,
    evaluated,
    tp,
    fn,
    tn,
    fp,
    errors,
    rateLimited,
    recall,
    precision,
    fpr,
    f1,
    medianLatencyMs: Number(median(latencies).toFixed(2)),
  };
}

export async function runBenchmark({
  mode = 'local-baseline',
  category = '',
  samplePerCategory = 0,
  apiBase = process.env.DEXMOND_API_BASE || 'https://dexmond.com',
  apiKey = process.env.DEXMOND_API_KEY || '',
  delayMs = mode === 'live-demo' ? 150 : 0,
} = {}) {
  if (mode === 'live-api' && !apiKey) {
    throw new Error('DEXMOND_API_KEY is required for --mode live-api');
  }
  const suites = loadSuites(category);
  const allRows = [];
  const byCategory = {};

  for (const suite of suites) {
    let selected = suite.fixtures;
    if (samplePerCategory > 0 && samplePerCategory < suite.fixtures.length) {
      const positives = suite.fixtures.filter((f) => f.expected === 'vulnerable');
      const negatives = suite.fixtures.filter((f) => f.expected === 'clean');
      const negCount = Math.max(1, Math.floor(samplePerCategory / 2));
      const posCount = Math.max(1, samplePerCategory - negCount);
      selected = [...positives.slice(0, posCount), ...negatives.slice(0, negCount)];
    }
    const catRows = [];
    for (const fixture of selected) {
      const { service, operation, input } = materializeFixtureInput(suite, fixture);
      const t0 = performance.now();
      let res;
      if (mode === 'local-baseline') {
        res = evaluateLocalBaseline(service, operation, input);
      } else {
        res = await callLiveDexmond(mode, service, operation, input, {
          apiBase: apiBase.replace(/\/+$/, ''),
          apiKey,
        });
        await sleep(delayMs);
      }
      const latencyMs = Number((performance.now() - t0).toFixed(2));
      const row = {
        category: suite.category,
        engine: suite.engine,
        id: fixture.id,
        label: fixture.label,
        expected: fixture.expected,
        detected: Boolean(res.ok && res.findings.length > 0),
        findingCount: res.ok ? res.findings.length : 0,
        rules: res.ok ? res.findings.map((f) => f.rule_id || f.code || f.type || 'FINDING') : [],
        error: res.ok ? null : res.error,
        rateLimited: Boolean(res.rateLimited),
        source: res.source,
        latencyMs,
      };
      catRows.push(row);
      allRows.push(row);
    }
    byCategory[suite.category] = {
      engine: suite.engine,
      stats: computeStats(catRows),
      results: catRows,
    };
  }

  return {
    benchmark_version: '1.0.0',
    mode,
    measurement_type: mode === 'local-baseline' ? 'LOCAL_REFERENCE_BASELINE' : 'LIVE_DEXMOND_API',
    timestamp: new Date().toISOString(),
    overall: computeStats(allRows),
    categories: byCategory,
  };
}

function fmtPct(v) {
  return v === null ? 'N/A' : `${(v * 100).toFixed(1)}%`;
}

export function formatMarkdownTable(report) {
  const lines = [
    `### Benchmark Results — \`${report.mode}\` (\`${report.measurement_type}\`)`,
    '',
    '| Category | Engine | Fixtures (Eval/Total) | TP | FN | TN | FP | Recall (TPR) | FPR | Precision | F1 | Median Latency |',
    '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ];
  for (const [cat, data] of Object.entries(report.categories)) {
    const s = data.stats;
    lines.push(
      `| \`${cat}\` | \`${data.engine}\` | ${s.evaluated}/${s.total} | ${s.tp} | ${s.fn} | ${s.tn} | ${s.fp} | ${fmtPct(s.recall)} | ${fmtPct(s.fpr)} | ${fmtPct(s.precision)} | ${fmtPct(s.f1)} | ${s.medianLatencyMs} ms |`
    );
  }
  const o = report.overall;
  lines.push(
    `| **Overall** | **All 4 Engines** | **${o.evaluated}/${o.total}** | **${o.tp}** | **${o.fn}** | **${o.tn}** | **${o.fp}** | **${fmtPct(o.recall)}** | **${fmtPct(o.fpr)}** | **${fmtPct(o.precision)}** | **${fmtPct(o.f1)}** | **${o.medianLatencyMs} ms** |`
  );
  if (o.errors > 0) {
    lines.push('', `> Note: ${o.errors} fixture(s) returned errors (${o.rateLimited} rate-limited) and were NOT fabricated or substituted.`);
  }
  return lines.join('\n');
}

function parseCli(argv) {
  const opts = { mode: 'local-baseline', category: '', samplePerCategory: 0, out: '', markdown: false, delayMs: undefined };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--mode') opts.mode = argv[++i] || 'local-baseline';
    else if (a.startsWith('--mode=')) opts.mode = a.slice('--mode='.length);
    else if (a === '--category') opts.category = argv[++i] || '';
    else if (a === '--sample') opts.samplePerCategory = Number(argv[++i]) || 0;
    else if (a === '--out') opts.out = argv[++i] || '';
    else if (a === '--delay-ms') opts.delayMs = Number(argv[++i]);
    else if (a === '--markdown') opts.markdown = true;
  }
  if (!['live-demo', 'live-api', 'local-baseline'].includes(opts.mode)) {
    throw new Error(`Invalid --mode "${opts.mode}". Expected: live-demo, live-api, or local-baseline.`);
  }
  return opts;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const opts = parseCli(process.argv.slice(2));
  runBenchmark(opts)
    .then((report) => {
      if (opts.out) {
        fs.writeFileSync(opts.out, JSON.stringify(report, null, 2));
      }
      if (opts.markdown) {
        console.log(formatMarkdownTable(report));
      } else {
        console.log(formatMarkdownTable(report));
        console.log('');
        const misses = Object.values(report.categories)
          .flatMap((c) => c.results)
          .filter((r) => !r.error && ((r.expected === 'vulnerable' && !r.detected) || (r.expected === 'clean' && r.detected)));
        if (misses.length > 0) {
          console.log('Discrepancies (FN / FP):');
          for (const m of misses) {
            console.log(`  - ${m.id} (${m.expected} -> detected=${m.detected}): ${m.label}`);
          }
        }
      }
    })
    .catch((err) => {
      console.error('Benchmark error:', err.message);
      process.exit(1);
    });
}
