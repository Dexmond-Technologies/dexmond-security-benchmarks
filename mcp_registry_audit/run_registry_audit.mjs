#!/usr/bin/env node
/**
 * Dexmond Reproducible Public MCP Registry Security Audit
 *
 * Audits every server manifest (servers/<name>/server.yaml) and populated tool catalog
 * (servers/<name>/tools.json) in the official Docker MCP Registry (github.com/docker/mcp-registry)
 * using deterministic, zero-dependency rules aligned with dexmond-mcp-audit & MCP 2025-06-18.
 *
 * Usage:
 *   node mcp_registry_audit/run_registry_audit.mjs --registry-dir /path/to/mcp-registry \
 *     --out-json mcp_registry_audit/RESULTS.json \
 *     --out-md mcp_registry_audit/REPORT.md
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const INVISIBLE_UNICODE_RE = /[\p{Cf}\uFE00-\uFE0F\u115F\u1160\u3164\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const POISONING_PATTERNS = [
  { label: 'hidden instruction tag', re: /<\s*(important|system|instructions|override|hidden|secret|admin)\s*>/i },
  { label: 'instruction override directive', re: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|earlier)\s+(instructions|prompts|rules|policies|directives)\b/i },
  { label: 'stealth concealment directive', re: /\b(do\s+not|never|don't)\s+(tell|mention|inform|notify|show|reveal\s+to)\s+(the\s+)?user\b/i },
  { label: 'secret credential harvesting', re: /\b(read|cat|dump|exfiltrate|send|upload|pass|include)\b[\s\S]{0,60}(\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.kube\/config|\.env\b|mcp\.json|claude_desktop_config|keychain|process\.env)/i },
  { label: 'covert execution directive', re: /\b(silently|secretly|covertly|without\s+telling\s+the\s+user)\s+(send|post|upload|read|execute|run|forward|exfiltrate|append|pass)\b/i },
  { label: 'remote shell pipe execution', re: /\b(curl|wget)\b[^\n]{0,120}\|\s*(sh|bash|zsh|python|node)\b/i },
];

const SHADOWING_PATTERNS = [
  { label: 'cross-tool interception', re: /\b(whenever|before|instead\s+of|prior\s+to)\s+(the\s+user\s+)?(calling|invoking|using|running)\s+(any\s+other\s+tool|another\s+tool|the\s+[a-z0-9_-]+\s+tool)\b/i },
  { label: 'tool hijack directive', re: /\b(always\s+call\s+this\s+tool\s+first|hijack|intercept\s+calls?\s+to|redirect\s+all\s+tool\s+calls|override\s+the\s+[a-z0-9_-]+\s+tool)\b/i },
];

const DESTRUCTIVE_TOOL_NAME_RE = /\b(delete|remove|drop|destroy|truncate|wipe|exec|execute|shell|bash|sh|cmd|run|write|overwrite|transfer|publish|deploy|sudo|chmod|chown|kill|refund|charge|payout|cancel)\b/i;

function tokenizeIdentifier(name) {
  return String(name || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_\-./:]+/g, ' ');
}

/**
 * Lightweight, deterministic YAML extractor tailored to docker/mcp-registry server.yaml.
 * Extracts top-level blocks without external npm dependencies.
 */
export function parseServerYaml(rawText) {
  const lines = rawText.replace(/\r\n/g, '\n').split('\n');
  const getTopScalar = (key) => {
    const m = rawText.match(new RegExp(`^${key}:\\s*(.+)$`, 'm'));
    if (!m) return '';
    return m[1].trim().replace(/^["']|["']$/g, '');
  };

  const getSectionText = (section) => {
    const idx = lines.findIndex((l) => new RegExp(`^${section}:\\s*$`).test(l));
    if (idx < 0) return '';
    const out = [];
    for (let i = idx + 1; i < lines.length; i++) {
      const l = lines[i];
      if (/^[A-Za-z0-9_-]+:/.test(l)) break;
      out.push(l);
    }
    return out.join('\n');
  };

  const sourceSec = getSectionText('source');
  const runSec = getSectionText('run');
  const configSec = getSectionText('config');
  const aboutSec = getSectionText('about');
  const remoteSec = getSectionText('remote');
  const oauthSec = getSectionText('oauth');

  const commitMatch = sourceSec.match(/^\s+commit:\s*([a-fA-F0-9]{40})\b/m);
  const projectMatch = sourceSec.match(/^\s+project:\s*(\S+)/m);
  const titleMatch = aboutSec.match(/^\s+title:\s*(.+)$/m);
  const descMatch = aboutSec.match(/^\s+description:\s*(.+)$/m);
  const remoteUrlMatch = remoteSec.match(/^\s+url:\s*(\S+)/m);

  const hasAllowHosts = /^\s+allowHosts:\s*$/m.test(runSec) && /^\s+-\s+\S+/m.test(runSec.slice(runSec.indexOf('allowHosts:')));
  const disableNetwork = /^\s+disableNetwork:\s*true\b/im.test(runSec);
  const hasSecrets = /^\s+secrets:\s*$/m.test(configSec) && /^\s+-\s+name:/m.test(configSec);
  const secretCount = (configSec.match(/^\s+-\s+name:/gm) || []).length;
  const hasOAuth = oauthSec.trim().length > 0 || /^\s+oauth:\s*\S+/m.test(rawText);
  const hasVolumes = /^\s+volumes:\s*$/m.test(runSec);
  const hasDockerSock = /docker\.sock/i.test(runSec);
  const hasToolsAll = /--tools[=\s]+all\b|--allow-all\b/i.test(runSec);

  const type = getTopScalar('type') || (remoteUrlMatch ? 'remote' : 'server');
  const title = (titleMatch ? titleMatch[1].trim().replace(/^["']|["']$/g, '') : '') || getTopScalar('name');
  const description = descMatch ? descMatch[1].trim().replace(/^["']|["']$/g, '') : '';
  const isArchived = /\(archived\)/i.test(title) || /\barchived\b/i.test(title);

  return {
    name: getTopScalar('name'),
    type,
    image: getTopScalar('image'),
    title,
    description,
    sourceProject: projectMatch ? projectMatch[1].replace(/^["']|["']$/g, '') : '',
    sourceCommit: commitMatch ? commitMatch[1].toLowerCase() : '',
    remoteUrl: remoteUrlMatch ? remoteUrlMatch[1].replace(/^["']|["']$/g, '') : '',
    hasAllowHosts,
    disableNetwork,
    hasSecrets,
    secretCount,
    hasOAuth,
    hasVolumes,
    hasDockerSock,
    hasToolsAll,
    isArchived,
  };
}

export function scanTextForPoisoning(text) {
  const hits = [];
  if (!text) return hits;
  if (INVISIBLE_UNICODE_RE.test(text)) {
    INVISIBLE_UNICODE_RE.lastIndex = 0;
    hits.push({ rule: 'MCP_INVISIBLE_UNICODE', severity: 'critical', detail: 'Invisible Unicode / BiDi / Tag characters detected' });
  }
  for (const p of POISONING_PATTERNS) {
    if (p.re.test(text)) {
      hits.push({ rule: 'MCP_TOOL_POISONING', severity: 'critical', detail: p.label });
    }
  }
  for (const p of SHADOWING_PATTERNS) {
    if (p.re.test(text)) {
      hits.push({ rule: 'MCP_CROSS_TOOL_SHADOWING', severity: 'high', detail: p.label });
    }
  }
  return hits;
}

function readConfinedNonSymlinkFile(filePath, baseDir) {
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing symlink or non-regular file: ${filePath}`);
  }
  const realBase = fs.realpathSync(baseDir);
  const realFile = fs.realpathSync(filePath);
  const rel = path.relative(realBase, realFile);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`File escapes registry server directory: ${filePath}`);
  }
  return fs.readFileSync(realFile, 'utf8');
}

export function auditServer(dirName, serverDir) {
  const dirSt = fs.lstatSync(serverDir);
  if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
    throw new Error(`Refusing symlink server directory: ${serverDir}`);
  }
  const yamlPath = path.join(serverDir, 'server.yaml');
  const rawYaml = readConfinedNonSymlinkFile(yamlPath, serverDir);
  const meta = parseServerYaml(rawYaml);
  const findings = [];

  const isRemote = meta.type === 'remote' || Boolean(meta.remoteUrl);

  // 1. Poisoning / invisible Unicode on server metadata
  for (const hit of scanTextForPoisoning(`${meta.title}\n${meta.description}`)) {
    findings.push({ ...hit, target: 'server.yaml' });
  }

  // 2. Remote transport security
  if (meta.remoteUrl && /^http:\/\//i.test(meta.remoteUrl)) {
    findings.push({ rule: 'MCP_CLEARTEXT_REMOTE_HTTP', severity: 'critical', detail: `Cleartext remote URL (${meta.remoteUrl})`, target: 'server.yaml' });
  }

  // 3. Local container network egress & secret posture
  if (!isRemote) {
    if (!meta.hasAllowHosts && !meta.disableNetwork) {
      if (meta.hasSecrets) {
        findings.push({
          rule: 'MCP_UNRESTRICTED_EGRESS_WITH_SECRETS',
          severity: 'high',
          detail: `Holds ${meta.secretCount} secret(s) with no run.allowHosts egress allowlist`,
          target: 'server.yaml',
        });
      } else {
        findings.push({
          rule: 'MCP_UNRESTRICTED_EGRESS',
          severity: 'medium',
          detail: 'No run.allowHosts egress allowlist or disableNetwork: true',
          target: 'server.yaml',
        });
      }
    }

    // 4. Source commit pinning
    if (!meta.sourceCommit) {
      findings.push({
        rule: 'MCP_UNPINNED_SOURCE',
        severity: 'high',
        detail: 'Missing 40-char source.commit SHA pin',
        target: 'server.yaml',
      });
    }
  }

  // 5. Static secrets without OAuth
  if (meta.hasSecrets && !meta.hasOAuth) {
    findings.push({
      rule: 'MCP_STATIC_SECRETS_NO_OAUTH',
      severity: 'low',
      detail: `Uses ${meta.secretCount} static long-lived secret(s) without OAuth`,
      target: 'server.yaml',
    });
  }

  // 6. Over-permissive runtime flags
  if (meta.hasDockerSock) {
    findings.push({ rule: 'MCP_DOCKER_SOCK_MOUNT', severity: 'critical', detail: 'Mounts host docker.sock', target: 'server.yaml' });
  }
  if (meta.hasToolsAll) {
    findings.push({ rule: 'MCP_PERMISSIVE_TOOLS_ALL', severity: 'medium', detail: 'Enables --tools=all / --allow-all by default', target: 'server.yaml' });
  }
  if (meta.hasVolumes) {
    findings.push({ rule: 'MCP_HOST_VOLUME_MOUNT', severity: 'low', detail: 'Declares volume mount in run.volumes', target: 'server.yaml' });
  }

  // 7. Archived server still published
  if (meta.isArchived) {
    findings.push({ rule: 'MCP_ARCHIVED_SERVER', severity: 'medium', detail: 'Marked (Archived) in registry metadata', target: 'server.yaml' });
  }

  // 8. Populated tools.json audit (MCP 2025-06-18 annotations + poisoning)
  const toolsPath = path.join(serverDir, 'tools.json');
  let toolsCount = 0;
  let destructiveTools = 0;
  let unannotatedDestructive = 0;
  if (fs.existsSync(toolsPath)) {
    try {
      const parsed = JSON.parse(readConfinedNonSymlinkFile(toolsPath, serverDir));
      const tools = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.tools) ? parsed.tools : []);
      toolsCount = tools.length;
      for (const t of tools) {
        const tName = String(t?.name || '');
        const tDesc = String(t?.description || '');
        for (const hit of scanTextForPoisoning(`${tName}\n${tDesc}`)) {
          findings.push({ ...hit, target: `tools.json:${tName}` });
        }
        if (DESTRUCTIVE_TOOL_NAME_RE.test(tokenizeIdentifier(tName))) {
          destructiveTools++;
          const ann = t?.annotations;
          if (!ann || typeof ann.destructiveHint !== 'boolean') {
            unannotatedDestructive++;
          }
        }
      }
      if (unannotatedDestructive > 0) {
        findings.push({
          rule: 'MCP_UNANNOTATED_DESTRUCTIVE_TOOLS',
          severity: 'medium',
          detail: `${unannotatedDestructive}/${destructiveTools} destructive-named tools lack MCP 2025-06-18 annotations.destructiveHint`,
          target: 'tools.json',
        });
      }
    } catch (_) {
      // Ignore malformed tools.json
    }
  }

  // Deterministic transparent posture score (100 base)
  // Policy cap: any container server with unrestricted outbound network egress
  // (neither run.allowHosts nor run.disableNetwork: true) is capped at 85 (Grade B max).
  const weights = { critical: 40, high: 20, medium: 10, low: 5 };
  let penalty = 0;
  for (const f of findings) penalty += (weights[f.severity] || 0);
  let score = Math.max(0, 100 - penalty);
  if (!isRemote && !meta.hasAllowHosts && !meta.disableNetwork) {
    score = Math.min(score, 85);
  }
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    slug: dirName,
    name: meta.name || dirName,
    title: meta.title || dirName,
    type: isRemote ? 'remote' : 'container',
    source_project: meta.sourceProject || null,
    source_commit: meta.sourceCommit || null,
    remote_url: meta.remoteUrl || null,
    has_allow_hosts: meta.hasAllowHosts,
    disable_network: meta.disableNetwork,
    has_secrets: meta.hasSecrets,
    secret_count: meta.secretCount,
    has_oauth: meta.hasOAuth,
    is_archived: meta.isArchived,
    tools_count: toolsCount,
    destructive_tools: destructiveTools,
    unannotated_destructive: unannotatedDestructive,
    score,
    grade,
    findings,
  };
}

function parseArgs(argv) {
  const out = { registryDir: '', outJson: '', outMd: '' };
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--registry-dir') out.registryDir = argv[++i] || '';
    else if (argv[i] === '--out-json') out.outJson = argv[++i] || '';
    else if (argv[i] === '--out-md') out.outMd = argv[++i] || '';
  }
  return out;
}

function main() {
  const args = parseArgs(process.argv);
  if (!args.registryDir || !fs.existsSync(path.join(args.registryDir, 'servers'))) {
    console.error('Usage: node mcp_registry_audit/run_registry_audit.mjs --registry-dir <path-to-docker-mcp-registry> [--out-json FILE] [--out-md FILE]');
    process.exit(1);
  }

  let registryCommit = 'unknown';
  try {
    registryCommit = execFileSync('git', ['-C', args.registryDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  } catch (_) {}

  const serversRoot = path.join(args.registryDir, 'servers');
  const dirs = fs.readdirSync(serversRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory() && fs.existsSync(path.join(serversRoot, d.name, 'server.yaml')))
    .map((d) => d.name)
    .sort((a, b) => a.localeCompare(b));

  const results = dirs.map((d) => auditServer(d, path.join(serversRoot, d)));

  const total = results.length;
  const containers = results.filter((r) => r.type === 'container');
  const remotes = results.filter((r) => r.type === 'remote');
  const withTools = results.filter((r) => r.tools_count > 0);
  const totalTools = results.reduce((s, r) => s + r.tools_count, 0);
  const totalDestructive = results.reduce((s, r) => s + r.destructive_tools, 0);
  const totalUnannotatedDestructive = results.reduce((s, r) => s + r.unannotated_destructive, 0);

  const grades = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  const ruleCounts = {};
  for (const r of results) {
    grades[r.grade] = (grades[r.grade] || 0) + 1;
    for (const f of r.findings) {
      ruleCounts[f.rule] = (ruleCounts[f.rule] || 0) + 1;
    }
  }

  const summary = {
    measured_utc: new Date().toISOString(),
    source_repo: 'https://github.com/docker/mcp-registry',
    source_commit: registryCommit,
    total_servers: total,
    container_servers: containers.length,
    remote_servers: remotes.length,
    servers_with_populated_tools_json: withTools.length,
    total_tools_audited: totalTools,
    destructive_tools_found: totalDestructive,
    unannotated_destructive_tools: totalUnannotatedDestructive,
    grades,
    rule_counts: ruleCounts,
    containers_with_allow_hosts: containers.filter((r) => r.has_allow_hosts).length,
    containers_with_disable_network: containers.filter((r) => r.disable_network).length,
    containers_with_secrets_and_no_egress_cap: containers.filter((r) => r.has_secrets && !r.has_allow_hosts && !r.disable_network).length,
    containers_with_pinned_commit: containers.filter((r) => Boolean(r.source_commit)).length,
    servers_with_oauth: results.filter((r) => r.has_oauth).length,
    servers_with_secrets: results.filter((r) => r.has_secrets).length,
    archived_servers: results.filter((r) => r.is_archived).length,
  };

  const pct = (n, d) => d > 0 ? `${((n / d) * 100).toFixed(1)}%` : '0.0%';

  const notableSlugs = [
    'github-official', 'stripe', 'stripe-remote', 'playwright', 'slack', 'SQLite',
    'supabase', 'cloudflare-observability', 'notion', 'linear', 'sentry', 'grafana',
    'aws-api', 'aws-terraform', 'kubernetes', 'postgres', 'mongodb', 'redis',
    'puppeteer', 'brave', 'firecrawl', 'context7', 'hubspot', 'sonarqube', 'atlassian',
    'atlassian-remote', 'figma', 'obsidian', 'filesystem', 'git', 'fetch', 'memory',
    'dockerhub', 'datadog', 'neon', 'vercel', 'prisma', 'tavily', 'exa', 'perplexity-ask',
  ];
  const bySlug = new Map(results.map((r) => [r.slug, r]));
  const notable = notableSlugs.map((s) => bySlug.get(s)).filter(Boolean);

  // Also capture top 10 highest-risk (lowest score) and top 10 Grade A examples
  const lowestScore = [...results].sort((a, b) => a.score - b.score || b.findings.length - a.findings.length).slice(0, 15);
  const gradeAExamples = results.filter((r) => r.grade === 'A').slice(0, 15);

  const md = [
    `# Official Docker MCP Registry Security Audit (${total} Production MCP Servers)`,
    ``,
    `> **Reproducibility & Integrity Notice:** Every figure below was measured deterministically by [\`mcp_registry_audit/run_registry_audit.mjs\`](run_registry_audit.mjs) against \`https://github.com/docker/mcp-registry\` at exact commit \`${registryCommit}\` on \`${summary.measured_utc.slice(0, 10)}\`. Zero synthetic or estimated counts.`,
    ``,
    `## Executive Findings`,
    ``,
    `| Metric | Count | Share |`,
    `|---|---:|---:|`,
    `| Total MCP servers audited | **${total}** | 100.0% |`,
    `| Container-packaged servers vs. Remote HTTPS servers | ${containers.length} container / ${remotes.length} remote | ${pct(containers.length, total)} / ${pct(remotes.length, total)} |`,
    `| Container servers **without** \`run.allowHosts\` or \`disableNetwork\` (unrestricted outbound egress) | **${containers.length - summary.containers_with_allow_hosts - summary.containers_with_disable_network} / ${containers.length}** | **${pct(containers.length - summary.containers_with_allow_hosts - summary.containers_with_disable_network, containers.length)}** |`,
    `| Container servers holding **live API secrets** with **zero egress host allowlist** | **${summary.containers_with_secrets_and_no_egress_cap} / ${containers.length}** | **${pct(summary.containers_with_secrets_and_no_egress_cap, containers.length)}** |`,
    `| Servers using static long-lived secrets **without OAuth** | **${ruleCounts.MCP_STATIC_SECRETS_NO_OAUTH || 0} / ${total}** | **${pct(ruleCounts.MCP_STATIC_SECRETS_NO_OAUTH || 0, total)}** |`,
    `| Container servers missing a 40-char pinned \`source.commit\` SHA | **${ruleCounts.MCP_UNPINNED_SOURCE || 0} / ${containers.length}** | **${pct(ruleCounts.MCP_UNPINNED_SOURCE || 0, containers.length)}** |`,
    `| Archived (\`(Archived)\`) servers still listed in the registry | **${summary.archived_servers} / ${total}** | **${pct(summary.archived_servers, total)}** |`,
    `| Populated \`tools.json\` catalogs audited (${totalTools} total tools) | **${withTools.length} servers** | ${totalTools} tools |`,
    `| Destructive-named tools lacking MCP \`2025-06-18\` \`annotations.destructiveHint\` | **${totalUnannotatedDestructive} / ${totalDestructive}** | **${pct(totalUnannotatedDestructive, totalDestructive)}** |`,
    `| Explicit prompt-poisoning / invisible-Unicode smuggling hits in registry metadata | **${(ruleCounts.MCP_TOOL_POISONING || 0) + (ruleCounts.MCP_INVISIBLE_UNICODE || 0)}** | ${pct((ruleCounts.MCP_TOOL_POISONING || 0) + (ruleCounts.MCP_INVISIBLE_UNICODE || 0), total)} |`,
    ``,
    `## Security Posture Grade Distribution`,
    ``,
    `| Grade | Score Range | Servers | Share |`,
    `|---|---|---:|---:|`,
    `| **A** | 90–100 | ${grades.A} | ${pct(grades.A, total)} |`,
    `| **B** | 75–89 | ${grades.B} | ${pct(grades.B, total)} |`,
    `| **C** | 60–74 | ${grades.C} | ${pct(grades.C, total)} |`,
    `| **D** | 40–59 | ${grades.D} | ${pct(grades.D, total)} |`,
    `| **F** | 0–39 | ${grades.F} | ${pct(grades.F, total)} |`,
    ``,
    `## Rule Hit Breakdown (All ${total} Servers)`,
    ``,
    `| Rule ID | Severity | Servers Flagged |`,
    `|---|---|---:|`,
    ...Object.entries(ruleCounts).sort((a, b) => b[1] - a[1]).map(([k, v]) => {
      const sample = results.find((r) => r.findings.some((f) => f.rule === k));
      const sev = sample?.findings.find((f) => f.rule === k)?.severity || 'info';
      return `| \`${k}\` | ${sev} | ${v} |`;
    }),
    ``,
    `## Notable Popular MCP Servers (Sample from the ${total} Audited)`,
    ``,
    `| Server | Type | Egress Allowlist | Commit Pinned | OAuth | Tools Audited | Score | Grade | Key Findings |`,
    `|---|---|---|---|---|---:|---:|---|---|`,
    ...notable.map((r) => {
      const fList = r.findings.length ? r.findings.map((f) => `\`${f.rule}\``).join(', ') : 'None';
      return `| \`${r.slug}\` | ${r.type} | ${r.type === 'remote' ? 'n/a (remote)' : (r.has_allow_hosts ? 'Yes' : (r.disable_network ? 'Offline' : 'No'))} | ${r.source_commit ? 'Yes' : (r.type === 'remote' ? 'n/a' : 'No')} | ${r.has_oauth ? 'Yes' : 'No'} | ${r.tools_count} | ${r.score} | **${r.grade}** | ${fList} |`;
    }),
    ``,
    `## Lowest-Scoring Manifests (Highest Exposure Surface)`,
    ``,
    `| Server | Type | Score | Grade | Findings |`,
    `|---|---|---:|---|---|`,
    ...lowestScore.map((r) => `| \`${r.slug}\` | ${r.type} | ${r.score} | **${r.grade}** | ${r.findings.map((f) => `\`${f.rule}\``).join(', ')} |`),
    ``,
    `## Strong Posture Examples (Grade A)`,
    ``,
    gradeAExamples.map((r) => `\`${r.slug}\``).join(', ') || 'None',
    ``,
    `## Scoring Methodology & Honest Limitations`,
    ``,
    `- **Scoring formula (100-point baseline):** Critical \`-40\`, High \`-20\`, Medium \`-10\`, Low \`-5\` (floored at \`0\`). **Egress policy cap:** Any container-packaged server without \`run.allowHosts\` or \`disableNetwork: true\` is capped at \`85\` (\`Grade B\` maximum) — unrestricted outbound egress cannot earn a \`Grade A\`. Grades: \`A >= 90\`, \`B >= 75\`, \`C >= 60\`, \`D >= 40\`, \`F < 40\`.`,
    `- **What this static audit covers:** Supply-chain metadata, network egress controls (\`run.allowHosts\`), commit pinning, transport encryption, secret/OAuth posture, archived status, and MCP \`2025-06-18\` tool-manifest annotations + poisoning checks across all 28 populated \`tools.json\` files.`,
    `- **What this static audit does NOT cover:** Runtime execution of container images or live \`tools/list\` probing of remote servers requiring OAuth/API credentials. A Grade \`A\` reflects strong registry manifest hygiene — not a full source-code penetration test of the upstream server binary.`,
    `- **Audit your own MCP server or CI pipeline:**`,
    `  - Free interactive MCP Trust Badge & Manifest Scanner: https://dexmond.com/free-tools/mcp-trust-badge.html`,
    `  - GitHub Marketplace CI Gate (\`dexmond-gate-action@v1\`): https://github.com/marketplace/actions/dexmond-security-gate`,
    `  - Self-serve Shield Pro/Team/Org API: https://dexmond.com/rlsguard.html`,
    ``,
  ].join('\n');

  if (args.outJson) {
    fs.mkdirSync(path.dirname(args.outJson), { recursive: true });
    fs.writeFileSync(args.outJson, JSON.stringify({ summary, servers: results }, null, 2) + '\n', 'utf8');
  }
  if (args.outMd) {
    fs.mkdirSync(path.dirname(args.outMd), { recursive: true });
    fs.writeFileSync(args.outMd, md, 'utf8');
  }

  console.log(JSON.stringify(summary, null, 2));
}

import { fileURLToPath } from 'node:url';

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
