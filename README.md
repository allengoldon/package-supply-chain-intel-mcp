# npm & PyPI Supply Chain Health, Download Growth & OSV CVE Intel MCP

**Quick Try (Zero-Clone):** `uvx --from git+https://github.com/allengoldon/package-supply-chain-intel-mcp package-supply-chain-intel-mcp --mcp` *(run `--help` for CLI flags, or `pip install git+https://github.com/allengoldon/package-supply-chain-intel-mcp`)*

Audit open-source **npm** and **PyPI** dependencies for supply-chain risk using **100% official, free, unauthenticated public JSON APIs** — packaged as an **Apify Store Actor (Pay-Per-Event)**, standalone Python CLI, and **Model Context Protocol (MCP)** stdio server.

Built for **DevSecOps / AppSec teams, platform engineering, license compliance reviewers, due-diligence auditors, and AI coding agents** that need deterministic 0–100 package health scores, active CVE intelligence, npm download velocity, and maintainer bus-factor metrics without API keys or brittle scraping.

---

## Key Capabilities

- **100% Official Free Public JSON APIs (Zero API Keys, Zero Scraping):**
  - **npm Registry:** `https://registry.npmjs.org/{package}` (dist-tags, release timestamps, deprecation flags, maintainers, SPDX licenses, direct dependencies)
  - **npm Downloads API:** `https://api.npmjs.org/downloads/range/last-month/{package}` (30-day daily download series, 7d vs prior-7d growth momentum)
  - **PyPI JSON API:** `https://pypi.org/pypi/{package}/json` (releases, yanked flags, ownership roles, PEP 639 `license_expression` & classifiers, PyPI advisories)
  - **OSV.dev API v1:** `https://api.osv.dev/v1/query` (active CVE / GHSA / PYSEC advisories, severity / CVSS vectors, and fixed remediation versions)
- **Unified Package Health Score (0–100) & Risk Flags:**
  - **Security Posture (0–40 pts):** Penalizes active OSV/CVE advisories by severity (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`), npm `deprecated`, and PyPI `yanked` releases.
  - **Version Freshness & Cadence (0–25 pts):** Scores days since latest release, 90d/365d release velocity, and outdated pinned versions (`OUTDATED_PINNED_VERSION`).
  - **Maintainer Bus-Factor Resilience (0–20 pts):** Flags single-maintainer dependencies (`SINGLE_MAINTAINER_BUS_FACTOR`) and missing source repositories (`NO_SOURCE_REPOSITORY`).
  - **Adoption & License Compliance (0–15 pts):** Classifies SPDX licenses (`approved_permissive`, `review_copyleft`, `blocked_or_missing`) and scores npm 7d download volume + week-over-week growth (or PyPI release cadence & packaging hygiene).
- **Executive Markdown Brief (`PACKAGE_HEALTH_BRIEF.md`):** Generates a ready-to-share compliance and CVE remediation brief alongside the structured Apify Dataset and `OUTPUT` JSON summary.
- **Zero-PII Compliance by Design:** Extracts maintainer handles/organization names only. Maintainer email addresses (`email`, `author_email`, `maintainer_email`) are strictly excluded, and free-text descriptions/advisories are scrubbed for emails and phone numbers.
- **SSRF-Hardened Networking:** Enforces HTTPS-only connections to the 4 allowlisted official hosts (`registry.npmjs.org`, `api.npmjs.org`, `pypi.org`, `api.osv.dev`), blocks private/loopback/CGNAT/link-local/IMDS IP resolutions, validates redirects, and enforces a 50 MiB response cap.
- **Exact Micro-USD PPE Ledger:** Supports Apify Pay-Per-Event (PPE) billing with `math.isfinite()` protection for Unlimited platform runs and graceful soft-stopping under finite budget caps.

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `apify-actor-start` | Charged once per Actor run initialization | `$0.005` |
| `registry-api-query` | Charged per official registry, downloads, or OSV API call | `$0.003` |
| `package-health-audited` | Charged per audited package health report emitted | `$0.010` |

Example run (4 packages across npm + PyPI, ~10 API calls, 4 audited reports): `$0.005 + 10 × $0.003 + 4 × $0.010 = $0.075`.

---

## Input Configuration

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `packages` | stringList | `["npm:@modelcontextprotocol/sdk", "npm:express", "pypi:fastapi", "pypi:pydantic"]` | Package specs (`npm:pkg@ver`, `pypi:pkg==ver`, or unprefixed using `defaultEcosystem`). |
| `npmPackages` | stringList | `[]` | Optional additional npm package specs. |
| `pypiPackages` | stringList | `[]` | Optional additional PyPI package specs. |
| `defaultEcosystem` | string | `"npm"` | Ecosystem assumed for unprefixed entries in `packages` (`npm` or `pypi`). |
| `includeOsv` | boolean | `true` | Query `api.osv.dev/v1/query` for active CVE/OSV advisories on the analyzed version. |
| `includeDownloads` | boolean | `true` | Query `api.npmjs.org/downloads/range/last-month` for npm 7d/30d download growth. |
| `onlyVulnerable` | boolean | `false` | Filter results to packages with at least 1 active OSV/CVE vulnerability. |
| `sortBy` | string | `"health_asc"` | Sort mode: `health_asc`, `health_desc`, `cves_desc`, or `downloads_desc`. |
| `maxOutputItems` | integer | `25` | Maximum audited package reports emitted (`1`–`200`). |
| `maxBudgetCents` | integer | `0` | Optional soft budget cap in USD cents (`0` inherits Apify spending limit). |

---

## Output Artifacts

1. **Dataset (`items`):** Package audit objects containing `ecosystem`, `package_name`, `analyzed_version`, `latest_version`, `is_outdated`, `health_score`, `health_grade`, `health_status`, `score_breakdown`, `risk_flags`, `days_since_latest_release`, `freshness_tier`, `releases_last_90d`, `releases_last_365d`, `downloads_last_7d`, `downloads_last_30d`, `downloads_growth_7d_pct`, `momentum_tier`, `active_vuln_count`, `known_cve_count`, `cve_ids`, `osv_ids`, `severity_counts`, `vulnerabilities`, `maintainers_count`, `maintainers`, `bus_factor_risk`, `license_spdx`, `license_category`, `license_compliance_status`, and `repository_url`.
2. **Key-Value Store `OUTPUT`:** Full JSON execution report with official API telemetry, vulnerable package counts, PPE billing breakdown, and audited package reports.
3. **Key-Value Store `PACKAGE_HEALTH_BRIEF.md`:** Executive Markdown supply-chain brief with API telemetry, health & CVE matrix, and per-package remediation cards.

---

## Local CLI Usage

No third-party dependencies are required for local CLI or MCP mode (Python 3.9+ standard library only).

```bash
# Audit default npm & PyPI packages (JSON output)
python3 -B -m src.main

# Audit pinned versions and export JSON + PACKAGE_HEALTH_BRIEF.md
python3 -B -m src.main \
  --packages "npm:lodash@4.17.20,npm:@modelcontextprotocol/sdk,pypi:fastapi,pypi:requests==2.31.0" \
  --sort-by health_asc \
  --format markdown \
  --output-json ./out/package_audit.json \
  --output-md ./out/PACKAGE_HEALTH_BRIEF.md
```

---

## MCP Server Integration (JSON-RPC 2.0 over stdio)

Start the MCP server directly:

```bash
python3 -B -m src.main --mcp
```

Example MCP client configuration (Claude Desktop / Cursor / Windsurf):

```json
{
  "mcpServers": {
    "package-supply-chain-intel": {
      "command": "python3",
      "args": ["-B", "-m", "src.main", "--mcp"],
      "cwd": "/path/to/package-supply-chain-intel-mcp"
    }
  }
}
```

### Exposed MCP Tools

- `audit_package_supply_chain`: Audits npm and PyPI packages and returns 0–100 health scores, CVE lists, download growth velocity, license compliance, and PPE ledger telemetry.
- `get_package_health_brief`: Returns `PACKAGE_HEALTH_BRIEF.md` executive supply-chain brief for CI/CD, Slack, or security triage.
- `list_supported_registries`: Returns static metadata for all 4 official JSON APIs and Zero-PII policy.

### Exposed MCP Resources

- `package-intel://sources`: JSON catalog of supported official registry and OSV APIs.
- `package-intel://pricing`: JSON Pay-Per-Event pricing schedule.

---

## Testing

```bash
python3 -B -m unittest discover -s tests -v
```

---

## Hosted Cloud MCP & Companion DevPulse Labs Tools

- **Run Hosted on Apify Store:** [Apify Actor (`devpulse_labs/package-supply-chain-intel-mcp`)](https://apify.com/devpulse_labs/package-supply-chain-intel-mcp) — Pay-Per-Event pricing with a free tier.
- **One-Click Hosted MCP Endpoint:** [`https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp`](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp) *(connect Claude Desktop, Cursor, or Windsurf using your Apify API token via `@apify/actors-mcp-server`).*
- **Build Your Own Hardened MCP Servers:** [**MCP Server & AI Agent Guardrail Production Starter Kit (`$29` Starter / `$49` Pro)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 Python stdlib & TypeScript ESM `stdio` + Streamable HTTP templates with SSRF DNS-pinning, token-bucket rate limiting, prompt-injection quarantine, and micro-USD budget circuit breakers.
- **Clip Web Tables & Technical Docs Offline:** [**Web Table & Docs Clipper Pro (`$19` Personal / `$49` Team)**](https://havsoul.gumroad.com/l/web-table-docs-clipper-pro) — 100% client-side Chrome extension (`connect-src 'none'`) exporting HTML tables (`colspan`/`rowspan`) & docs to GFM Markdown, deduplicated JSON, and Excel-safe UTF-8 CSV.
- **Audit Websites for AI Search (GEO/SEO):** [**AI Search GEO/SEO Agency Delivery Kit (`$29` Solo / `$59` Agency)**](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit) + free browser [**DevPulse GEO Tools (`llms.txt`, 14 AI Bots `robots.txt` & JSON-LD)**](https://allengoldon.github.io/llms-txt-geo-tools/).
- **Save 60%+ With the Flagship Bundle:** [**DevPulse All-Access Bundle (`$99` Solo / `$149` Agency Unlimited)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) **(`LIVE!`)** — flagship B2B engineering kits + Unified Audit Runner + All-18 Live Apify MCP Enterprise Bridge.
- **Full Ecosystem Hub:** Explore all 24 MCP servers (18 live on Apify), 13 live Gumroad packs, 16 zero-upload browser suites, 2 live Chrome Web Store extensions, and 1 GitHub Action at [github.com/allengoldon](https://github.com/allengoldon).
