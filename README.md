# npm & PyPI Supply Chain Health, Download Growth & OSV CVE Intel MCP

Audit open-source **npm** and **PyPI** dependencies for supply-chain risk using **100% official, free, unauthenticated public JSON APIs** — packaged as an **Apify Store Actor (Pay-Per-Event)**, standalone Python CLI, and **Model Context Protocol (MCP)** stdio server.

> **Run 24×7 Hosted or Upgrade Your DevSecOps Compliance Workflow:**
> - **Run Hosted on Apify Store / Cloud MCP:** [Apify Store (`devpulse_labs/package-supply-chain-intel-mcp`)](https://apify.com/devpulse_labs/package-supply-chain-intel-mcp) · [One-Click Hosted MCP (`mcp.apify.com`)](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp) · [GitHub Source](https://github.com/allengoldon/package-supply-chain-intel-mcp)
> - **Need Audit-Ready White-Label HTML/PDF Reports + 40-Question SOC 2 / KYB Pack?** → [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) · [**Live Interactive White-Label Report Preview**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) *(press `Cmd/Ctrl+P` in browser to test white-label PDF export)*
> - **Get All 10+ Engineering, GEO, DevSecOps & MCP Kits (Save 60%+):** → [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle)
> - **Enforce Automated GitHub CI/CD PR Blocking Gates:** → [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) · [Action Repo](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)

Built for **DevSecOps / AppSec teams, platform engineering, license compliance reviewers, due-diligence auditors, and AI coding agents** that need deterministic 0–100 package health scores, active CVE intelligence, npm download velocity, and maintainer bus-factor metrics without API keys or brittle scraping.

---

## Live Sample Output (Real Engine JSON + `PACKAGE_HEALTH_BRIEF.md`)

Running `package-supply-chain-intel-mcp` flags vulnerable pinned versions, maintainer bus-factor exposure, license compliance, and 7-day download momentum in one call:

```json
{
  "ecosystem": "npm",
  "package_name": "lodash",
  "analyzed_version": "4.17.20",
  "latest_version": "4.17.21",
  "is_outdated": true,
  "health_score": 33.0,
  "health_grade": "D",
  "health_status": "high_risk",
  "risk_flags": [
    "CRITICAL_VULNERABILITY",
    "ACTIVE_OSV_VULNERABILITIES",
    "KNOWN_CVES",
    "OUTDATED_PINNED_VERSION",
    "SINGLE_MAINTAINER_BUS_FACTOR"
  ],
  "active_vuln_count": 2,
  "cve_ids": ["CVE-2021-23337", "CVE-2020-28500"],
  "osv_ids": ["GHSA-35jh-r3h4-6jhm", "GHSA-29mw-wpgm-hmr9"],
  "maintainers_count": 1,
  "license_spdx": "MIT",
  "license_compliance_status": "approved_permissive"
}
```

Sample `PACKAGE_HEALTH_BRIEF.md` Health & CVE Matrix:

| Ecosystem | Package | Version | Score | Grade | Active Vulns (CVEs) | Age | 7d Downloads (WoW) | Maintainers | License |
| --- | --- | --- | ---: | :---: | ---: | ---: | --- | ---: | --- |
| `npm` | [lodash](https://www.npmjs.com/package/lodash) | `4.17.20 (latest: 4.17.21)` | 33.0 | `D` | 2 (2 CVE) | 2116d | 2.10M (-40.0%) | 1 | `MIT` |
| `PyPI` | [fastapi](https://pypi.org/project/fastapi/) | `0.165.2` | 97.0 | `A` | 0 (0 CVE) | 2d | n/a (PyPI API) | 2 | `MIT` |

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

## Integrated DevSecOps & Vendor KYB Security Radar Matrix

Combine `package-supply-chain-intel-mcp` with the rest of the DevPulse DevSecOps & KYB cluster for full-stack supply-chain, container, perimeter, and sanctions evidence:

| Tool / Pack | Focus Area | Links |
| --- | --- | --- |
| **`container-image-osv-dockerhub-radar-mcp`** | Docker Hub multi-arch tags, `:latest` digest drift, Dockerfile & SBOM OSV/KEV | [GitHub](https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp) |
| **`cisa-kev-nvd-radar-mcp`** | CISA KEV active exploits, ransomware linkage, CVSS/SSVC & BOD SLAs | [GitHub](https://github.com/allengoldon/cisa-kev-nvd-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp) |
| **`ofac-sanctions-kyb-radar-mcp`** | US Treasury OFAC SDN, Non-SDN & Trade.gov BIS vendor KYB screening | [GitHub](https://github.com/allengoldon/ofac-sanctions-kyb-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/ofac-sanctions-kyb-radar-mcp) |
| **`domain-tls-dns-security-mcp`** | Perimeter TLS/SSL certs, SPF/DMARC/DKIM/CAA DNS & HTTP headers | [GitHub](https://github.com/allengoldon/domain-tls-dns-security-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp) |
| **`devpulse-ai-ready-pr-gate`** | Free GitHub Action enforcing Dockerfile, OpenAPI, CSP/HSTS & SARIF gates | [GitHub Marketplace](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate) |
| **`DevSecOps & Vendor KYB Evidence Pack`** | Printable white-label HTML/PDF dossiers + 40-question SOC 2 / KYB pack ($29/$59) | [Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) · [Buy on Gumroad](https://havsoul.gumroad.com/l/devsecops-evidence-pack) |

---

## Upgrade to Audit-Ready Compliance Reports, CI/CD PR Gates & 24×7 Hosted MCP

Ready to turn npm & PyPI supply-chain CVE scans into customer security deliverables, SOC 2 evidence, and automated pull-request gates?

- **One-Click Audit-Grade White-Label HTML/PDF Reports + 40-Question SOC 2 / KYB Pack:** Preview the [**Interactive White-Label Compliance Dossier**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) (press `Cmd/Ctrl+P` in your browser to test print-ready white-label PDF output) and grab the [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) — bundles offline `package.json`/`requirements.txt`/`Dockerfile` scanners, printable security dossiers, a 40-question SOC 2 / KYB answer bank, and Apify MCP bridge scripts.
- **Full 10-in-1 Engineering & Security Toolkit (Save 60%+):** Unlock [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) for complete source code across DevSecOps, AI GEO/SEO, OpsGuard n8n/Make automation packs, and MCP server templates.
- **Automated GitHub CI/CD PR Blocking Gate:** Install [**DevPulse AI-Ready PR Gate on GitHub Marketplace**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) (`uses: allengoldon/devpulse-ai-ready-pr-gate@v1` · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)) to enforce OpenAPI, security header, secret/SSRF, and release readiness checks on every PR.
- **24×7 Hosted Cloud MCP Monitoring (Pay-Per-Event):** Run zero-config scheduled dependency audits on [Apify Store (`devpulse_labs/package-supply-chain-intel-mcp`)](https://apify.com/devpulse_labs/package-supply-chain-intel-mcp) or connect Claude Desktop, Cursor, and Windsurf to [`https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp`](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp).
- **Build Your Own Hardened MCP Servers:** [**MCP Production Starter Kit ($29/$49)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 Python stdlib & TypeScript MCP server templates with DNS-pinned SSRF defense and PPE budget circuit breakers.
