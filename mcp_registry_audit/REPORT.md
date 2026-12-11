# Official Docker MCP Registry Security Audit (327 Production MCP Servers)

> **Reproducibility & Integrity Notice:** Every figure below was measured deterministically by [`mcp_registry_audit/run_registry_audit.mjs`](run_registry_audit.mjs) against `https://github.com/docker/mcp-registry` at exact commit `7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c` on `2026-12-11`. Zero synthetic or estimated counts.

## Executive Findings

| Metric | Count | Share |
|---|---:|---:|
| Total MCP servers audited | **327** | 100.0% |
| Container-packaged servers vs. Remote HTTPS servers | 250 container / 77 remote | 76.5% / 23.5% |
| Container servers **without** `run.allowHosts` or `disableNetwork` (unrestricted outbound egress) | **244 / 250** | **97.6%** |
| Container servers holding **live API secrets** with **zero egress host allowlist** | **151 / 250** | **60.4%** |
| Servers using static long-lived secrets **without OAuth** | **167 / 327** | **51.1%** |
| Container servers missing a 40-char pinned `source.commit` SHA | **6 / 250** | **2.4%** |
| Archived (`(Archived)`) servers still listed in the registry | **9 / 327** | **2.8%** |
| Populated `tools.json` catalogs audited (755 total tools) | **28 servers** | 755 tools |
| Destructive-named tools lacking MCP `2025-06-18` `annotations.destructiveHint` | **79 / 79** | **100.0%** |
| Explicit prompt-poisoning / invisible-Unicode smuggling hits in registry metadata | **0** | 0.0% |

## Security Posture Grade Distribution

| Grade | Score Range | Servers | Share |
|---|---|---:|---:|
| **A** | 90–100 | 83 | 25.4% |
| **B** | 75–89 | 220 | 67.3% |
| **C** | 60–74 | 21 | 6.4% |
| **D** | 40–59 | 3 | 0.9% |
| **F** | 0–39 | 0 | 0.0% |

## Rule Hit Breakdown (All 327 Servers)

| Rule ID | Severity | Servers Flagged |
|---|---|---:|
| `MCP_STATIC_SECRETS_NO_OAUTH` | low | 167 |
| `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS` | high | 151 |
| `MCP_UNRESTRICTED_EGRESS` | medium | 93 |
| `MCP_HOST_VOLUME_MOUNT` | low | 25 |
| `MCP_UNANNOTATED_DESTRUCTIVE_TOOLS` | medium | 16 |
| `MCP_ARCHIVED_SERVER` | medium | 9 |
| `MCP_UNPINNED_SOURCE` | high | 6 |
| `MCP_PERMISSIVE_TOOLS_ALL` | medium | 1 |

## Notable Popular MCP Servers (Sample from the 327 Audited)

| Server | Type | Egress Allowlist | Commit Pinned | OAuth | Tools Audited | Score | Grade | Key Findings |
|---|---|---|---|---|---:|---:|---|---|
| `github-official` | container | Yes | Yes | Yes | 0 | 100 | **A** | None |
| `stripe` | container | No | Yes | No | 0 | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_PERMISSIVE_TOOLS_ALL` |
| `stripe-remote` | remote | n/a (remote) | n/a | Yes | 25 | 90 | **A** | `MCP_UNANNOTATED_DESTRUCTIVE_TOOLS` |
| `playwright` | container | No | Yes | No | 0 | 85 | **B** | `MCP_UNRESTRICTED_EGRESS` |
| `slack` | container | No | Yes | No | 0 | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |
| `SQLite` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS`, `MCP_HOST_VOLUME_MOUNT`, `MCP_ARCHIVED_SERVER` |
| `cloudflare-observability` | remote | n/a (remote) | n/a | Yes | 0 | 100 | **A** | None |
| `notion` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `linear` | remote | n/a (remote) | n/a | Yes | 0 | 100 | **A** | None |
| `sentry` | container | No | Yes | No | 0 | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |
| `grafana` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `aws-api` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `aws-terraform` | container | No | Yes | No | 0 | 85 | **B** | `MCP_UNRESTRICTED_EGRESS` |
| `kubernetes` | container | No | Yes | No | 0 | 85 | **B** | `MCP_UNRESTRICTED_EGRESS`, `MCP_HOST_VOLUME_MOUNT` |
| `mongodb` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `redis` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `puppeteer` | container | No | Yes | No | 0 | 80 | **B** | `MCP_UNRESTRICTED_EGRESS`, `MCP_ARCHIVED_SERVER` |
| `brave` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `firecrawl` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `context7` | remote | n/a (remote) | n/a | No | 0 | 95 | **A** | `MCP_STATIC_SECRETS_NO_OAUTH` |
| `hubspot` | remote | n/a (remote) | n/a | No | 0 | 95 | **A** | `MCP_STATIC_SECRETS_NO_OAUTH` |
| `sonarqube` | container | No | Yes | No | 25 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `atlassian` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `atlassian-remote` | remote | n/a (remote) | n/a | Yes | 0 | 100 | **A** | None |
| `obsidian` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `filesystem` | container | Offline | Yes | No | 0 | 95 | **A** | `MCP_HOST_VOLUME_MOUNT` |
| `git` | container | No | Yes | No | 0 | 85 | **B** | `MCP_UNRESTRICTED_EGRESS`, `MCP_HOST_VOLUME_MOUNT` |
| `fetch` | container | No | Yes | No | 0 | 85 | **B** | `MCP_UNRESTRICTED_EGRESS` |
| `memory` | container | No | Yes | No | 0 | 85 | **B** | `MCP_UNRESTRICTED_EGRESS`, `MCP_HOST_VOLUME_MOUNT` |
| `dockerhub` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `neon` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `tavily` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `exa` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `perplexity-ask` | container | No | Yes | No | 0 | 75 | **B** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH` |

## Lowest-Scoring Manifests (Highest Exposure Surface)

| Server | Type | Score | Grade | Findings |
|---|---|---:|---|---|
| `victorialogs` | container | 55 | **D** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_UNPINNED_SOURCE`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `victoriametrics` | container | 55 | **D** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_UNPINNED_SOURCE`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `victoriatraces` | container | 55 | **D** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_UNPINNED_SOURCE`, `MCP_STATIC_SECRETS_NO_OAUTH` |
| `okta-mcp-server` | container | 60 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_HOST_VOLUME_MOUNT`, `MCP_UNANNOTATED_DESTRUCTIVE_TOOLS` |
| `aws-kb-retrieval-server` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |
| `buildkite` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_UNANNOTATED_DESTRUCTIVE_TOOLS` |
| `everart` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |
| `github` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |
| `gitlab` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |
| `google-maps` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |
| `keboola-mcp` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_UNANNOTATED_DESTRUCTIVE_TOOLS` |
| `maestro-mcp-server` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_UNANNOTATED_DESTRUCTIVE_TOOLS` |
| `neo4j` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_UNANNOTATED_DESTRUCTIVE_TOOLS` |
| `sentry` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |
| `slack` | container | 65 | **C** | `MCP_UNRESTRICTED_EGRESS_WITH_SECRETS`, `MCP_STATIC_SECRETS_NO_OAUTH`, `MCP_ARCHIVED_SERVER` |

## Strong Posture Examples (Grade A)

`ais-fleet`, `apify`, `asana`, `ast-grep`, `astro-docs`, `atlassian-remote`, `audioscrape`, `brightdata`, `carbon-voice`, `circleci`, `close`, `cloudflare-ai-gateway`, `cloudflare-audit-logs`, `cloudflare-autorag`, `cloudflare-browser-rendering`

## Scoring Methodology & Honest Limitations

- **Scoring formula (100-point baseline):** Critical `-40`, High `-20`, Medium `-10`, Low `-5` (floored at `0`). **Egress policy cap:** Any container-packaged server without `run.allowHosts` or `disableNetwork: true` is capped at `85` (`Grade B` maximum) — unrestricted outbound egress cannot earn a `Grade A`. Grades: `A >= 90`, `B >= 75`, `C >= 60`, `D >= 40`, `F < 40`.
- **What this static audit covers:** Supply-chain metadata, network egress controls (`run.allowHosts`), commit pinning, transport encryption, secret/OAuth posture, archived status, and MCP `2025-06-18` tool-manifest annotations + poisoning checks across all 28 populated `tools.json` files.
- **What this static audit does NOT cover:** Runtime execution of container images or live `tools/list` probing of remote servers requiring OAuth/API credentials. A Grade `A` reflects strong registry manifest hygiene — not a full source-code penetration test of the upstream server binary.
- **Audit your own MCP server or CI pipeline:**
  - Free interactive MCP Trust Badge & Manifest Scanner: https://dexmond.com/free-tools/mcp-trust-badge.html
  - GitHub Marketplace CI Gate (`dexmond-gate-action@v1`): https://github.com/marketplace/actions/dexmond-security-gate
  - Self-serve Shield Pro/Team/Org API: https://dexmond.com/rlsguard.html
