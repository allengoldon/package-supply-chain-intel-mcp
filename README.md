# npm & PyPI Supply Chain Health, Download Growth & OSV CVE Intel MCP

**Audit open-source npm and PyPI dependencies for `0–100` supply-chain health, active Google OSV/CVE advisories, 7d/30d download velocity, maintainer bus-factor exposure, and SPDX license compliance — zero API keys, zero scraping.**

| ☁️ Try Hosted Cloud MCP (24×7) | ⚡ Run Zero-Install via `uvx` | 📄 White-Label PDF & Commercial Kit |
| --- | --- | --- |
| [**Launch on Apify Cloud MCP →**](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp)<br>[Apify Store (`devpulse_labs`)](https://apify.com/devpulse_labs/package-supply-chain-intel-mcp) | [**Copy `.vscode/mcp.json` & `uvx` →**](#quick-start-zero-install-uvx--ide-mcp-setup)<br>[GitHub Source](https://github.com/allengoldon/package-supply-chain-intel-mcp) | [**Preview White-Label PDF Dossier (`Cmd/Ctrl+P`) →**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)<br>[**Buy DevSecOps Kit ($29/$59)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) · [**All-Access ($99/$149)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) |

> **Free Browser Sandboxes, Playbook & CI Gate:** [**DevSecOps Dockerfile & KEV Sandbox**](https://allengoldon.github.io/demos/devsecops-dockerfile-kev-sandbox.html) · [**Free MCP Client Sandbox Tester**](https://allengoldon.github.io/mcp-client-sandbox-tester/) · [**CISA KEV, SBOM & SOC 2 Compliance Playbook**](https://allengoldon.github.io/guides/cisa-kev-sbom-soc2-compliance-playbook.html) · [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) ([Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate))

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

## Quick Start: Zero-Install `uvx` & IDE MCP Setup

No third-party dependencies required for local CLI or MCP mode (Python 3.9+ standard library only).

### 1. Run Immediately via `uvx` (Zero Clone)

```bash
# Audit npm & PyPI dependencies and render PACKAGE_HEALTH_BRIEF.md
uvx --from git+https://github.com/allengoldon/package-supply-chain-intel-mcp \
  package-supply-chain-intel-mcp \
  --packages "npm:lodash@4.17.20,npm:@modelcontextprotocol/sdk,pypi:fastapi" \
  --sort-by health_asc \
  --format markdown

# Local CLI run exporting JSON + PACKAGE_HEALTH_BRIEF.md
python3 -B -m src.main \
  --packages "npm:lodash@4.17.20,npm:@modelcontextprotocol/sdk,pypi:fastapi,pypi:requests==2.31.0" \
  --sort-by health_asc \
  --format markdown \
  --output-json ./out/package_audit.json \
  --output-md ./out/PACKAGE_HEALTH_BRIEF.md
```

### 2. VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "package-supply-chain-intel": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/package-supply-chain-intel-mcp",
        "package-supply-chain-intel-mcp",
        "--mcp"
      ]
    }
  }
}
```

### 3. Claude Desktop / Cursor / Windsurf (`mcp.json`)

```json
{
  "mcpServers": {
    "package-supply-chain-intel": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/package-supply-chain-intel-mcp",
        "package-supply-chain-intel-mcp",
        "--mcp"
      ]
    }
  }
}
```

### 4. Hosted Cloud MCP (24×7 Zero-Maintenance)

- **One-Click Cloud MCP:** [`https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp`](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp)
- **Apify Store Actor:** [`https://apify.com/devpulse_labs/package-supply-chain-intel-mcp`](https://apify.com/devpulse_labs/package-supply-chain-intel-mcp)

---

## Free CLI/MCP vs. Commercial White-Label Kit ($29–$59 / $99–$149 Bundle)

| Capability | Free Open-Source CLI & MCP (MIT) | [DevSecOps & Vendor KYB Pack ($29 Solo / $59 Team)](https://havsoul.gumroad.com/l/devsecops-evidence-pack) | [DevPulse All-Access Bundle ($99 Solo / $149 Team)](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) |
| --- | :---: | :---: | :---: |
| Live npm/PyPI registry, OSV CVE, bus-factor & license JSON + MD | ✅ | ✅ | ✅ |
| `uvx` Stdio MCP Server + Apify Cloud MCP integration | ✅ | ✅ | ✅ |
| **White-label print/PDF Security Evidence Dossier** ([Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)) | — | ✅ | ✅ |
| **4-Tier CISA KEV SLA Policy + 40-Question SOC 2 / KYB Answer Bank** | — | ✅ | ✅ |
| **Offline `package.json`/`requirements.txt`/`Dockerfile` Scanners + Apify MCP Bridge Scripts** | — | ✅ | ✅ |
| **All 10+ DevSecOps, AI FinOps, GEO/SEO, OpsGuard & MCP Starter Kits (Save 60%+)** | — | — | ✅ |
| **Pricing Model** | Free (MIT) / Pay-Per-Event on Apify | **One-time purchase (Zero SaaS lock-in)** | **One-time purchase (All future v1.x updates)** |

---

## Key Capabilities

- **100% Official Free Public JSON APIs (Zero API Keys, Zero Scraping):**
  - **npm Registry:** `https://registry.npmjs.org/{package}` (dist-tags, release timestamps, deprecation flags, maintainers, SPDX licenses, direct dependencies)
  - **npm Downloads API:** `https://api.npmjs.org/downloads/range/last-month/{package}` (30-day daily download series, 7d vs prior-7d growth momentum)
  - **PyPI JSON API:** `https://pypi.org/pypi/{package}/json` (releases, yanked flags, ownership roles, PEP 639 `license_expression` & classifiers)
  - **OSV.dev API v1:** `https://api.osv.dev/v1/query` (active CVE / GHSA / PYSEC advisories, CVSS vectors, and fixed remediation versions)
- **Unified Package Health Score (0–100) & Risk Flags:**
  - **Security Posture (0–40 pts):** Penalizes active OSV/CVE advisories by severity, npm `deprecated`, and PyPI `yanked` releases.
  - **Version Freshness & Cadence (0–25 pts):** Scores days since latest release, 90d/365d release velocity, and outdated pinned versions.
  - **Maintainer Bus-Factor Resilience (0–20 pts):** Flags single-maintainer dependencies and missing source repositories.
  - **Adoption & License Compliance (0–15 pts):** Classifies SPDX licenses (`approved_permissive`, `review_copyleft`, `blocked_or_missing`) and download growth.
- **Zero-PII & SSRF-Hardened Networking:** Excludes maintainer email addresses, restricts HTTPS strictly to `registry.npmjs.org`, `api.npmjs.org`, `pypi.org`, and `api.osv.dev`, blocks private/loopback/CGNAT/link-local/IMDS IP resolutions, validates redirects, and enforces a 50 MiB response cap.

---

## Pay-Per-Event (PPE) Pricing & Input Configuration

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `apify-actor-start` | Charged once per Actor run initialization | `$0.005` |
| `registry-api-query` | Charged per official registry, downloads, or OSV API call | `$0.003` |
| `package-health-audited` | Charged per audited package health report emitted | `$0.010` |

Example run (4 packages across npm + PyPI, ~10 API calls, 4 audited reports): `$0.005 + 10 × $0.003 + 4 × $0.010 = $0.075`.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `packages` | stringList | `["npm:@modelcontextprotocol/sdk", "npm:express", "pypi:fastapi", "pypi:pydantic"]` | Package specs (`npm:pkg@ver`, `pypi:pkg==ver`, or unprefixed). |
| `npmPackages` / `pypiPackages` | stringList | `[]` | Additional npm or PyPI package specs. |
| `defaultEcosystem` | string | `"npm"` | Ecosystem assumed for unprefixed entries (`npm` or `pypi`). |
| `includeOsv` / `includeDownloads` | boolean | `true` | Toggle OSV CVE queries and npm 7d/30d download momentum. |
| `onlyVulnerable` / `sortBy` | boolean / string | `false` / `"health_asc"` | Filter to vulnerable packages or sort by `health_asc`/`cves_desc`/`downloads_desc`. |
| `maxOutputItems` / `maxBudgetCents` | integer | `25` / `0` | Max audited reports (`1`–`200`) and optional soft budget cap in USD cents. |

### Exposed MCP Tools & Resources

- **Tools:** `audit_package_supply_chain`, `get_package_health_brief`, `list_supported_registries`
- **Resources:** `package-intel://sources`, `package-intel://pricing`
- **Output Artifacts:** Apify Dataset (`items`), Key-Value Store `OUTPUT`, Key-Value Store `PACKAGE_HEALTH_BRIEF.md`.

---

## Integrated DevSecOps & Vendor KYB Security Radar Matrix

Combine `package-supply-chain-intel-mcp` with the rest of the DevPulse DevSecOps & KYB cluster for full-stack supply-chain, container, perimeter, and sanctions evidence:

| Tool / Pack | Focus Area | Links |
| --- | --- | --- |
| **`container-image-osv-dockerhub-radar-mcp`** | Docker Hub multi-arch tags, `:latest` digest drift, Dockerfile & SBOM OSV/KEV | [GitHub](https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp) |
| **`cisa-kev-nvd-radar-mcp`** | CISA KEV active exploits, ransomware linkage, CVSS/SSVC & BOD SLAs | [GitHub](https://github.com/allengoldon/cisa-kev-nvd-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp) |
| **`ofac-sanctions-kyb-radar-mcp`** | US Treasury OFAC SDN, Non-SDN & Trade.gov BIS vendor KYB screening | [GitHub](https://github.com/allengoldon/ofac-sanctions-kyb-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/ofac-sanctions-kyb-radar-mcp) |
| **`domain-tls-dns-security-mcp`** | Perimeter TLS/SSL certs, SPF/DMARC/DKIM/CAA DNS & HTTP headers | [GitHub](https://github.com/allengoldon/domain-tls-dns-security-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp) |
| **`github-repo-adoption-health-mcp`** | GitHub stars/releases, npm/PyPI traction & OpenSSF Scorecard health | [GitHub](https://github.com/allengoldon/github-repo-adoption-health-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/github-repo-adoption-health-mcp) |
| **`devpulse-ai-ready-pr-gate`** | Free GitHub Action enforcing Dockerfile, OpenAPI, CSP/HSTS & SARIF gates | [GitHub Marketplace](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate) |
| **`DevSecOps & Vendor KYB Evidence Pack`** | Printable white-label HTML/PDF dossiers + 40-question SOC 2 / KYB pack ($29/$59) | [Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) · [Buy on Gumroad](https://havsoul.gumroad.com/l/devsecops-evidence-pack) |

---

## Testing

```bash
python3 -B -m unittest discover -s tests -v
```

---

## Upgrade to Audit-Ready Compliance Reports, CI/CD PR Gates & 24×7 Hosted MCP

- **One-Click White-Label HTML/PDF Reports + 40-Question SOC 2 / KYB Pack:** Preview the [**Interactive White-Label Compliance Dossier**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) *(press `Cmd/Ctrl+P` in browser to test print-ready PDF export)* and grab the [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack).
- **Full 10-in-1 Engineering & Security Toolkit (Save 60%+):** Unlock [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle).
- **Free Interactive Browser Sandbox:** Run zero-upload KEV/Dockerfile SARIF scans in [**DevSecOps Dockerfile & KEV Sandbox**](https://allengoldon.github.io/demos/devsecops-dockerfile-kev-sandbox.html).
- **Automated GitHub CI/CD PR Blocking Gate:** Install [**DevPulse AI-Ready PR Gate on GitHub Marketplace**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) (`uses: allengoldon/devpulse-ai-ready-pr-gate@v1` · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)).
- **24×7 Hosted Cloud MCP Monitoring (Pay-Per-Event):** Run zero-config scheduled dependency audits on [Apify Store (`devpulse_labs/package-supply-chain-intel-mcp`)](https://apify.com/devpulse_labs/package-supply-chain-intel-mcp) or connect Claude Desktop, Cursor, and Windsurf to [`https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp`](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp) · [GitHub Source](https://github.com/allengoldon/package-supply-chain-intel-mcp).
