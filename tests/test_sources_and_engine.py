"""Unit tests for npm/PyPI/OSV parsers, Zero-PII scrubbing, scoring, and RadarEngine."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from src.engine import RadarEngine
from src.fetcher import NotFoundError
from src.models import RadarConfig, parse_package_spec
from src.sources import classify_license, compute_npm_download_metrics, scrub_pii

FIXED_NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)


def _make_daily_downloads(prev_7d_val: int, last_7d_val: int) -> Dict[str, Any]:
    rows = []
    # 30 days: days 0..15 = 1000, days 16..22 (prev 7d) = prev_7d_val, days 23..29 (last 7d) = last_7d_val
    for idx in range(30):
        day = f"2026-11-{idx + 1:02d}" if idx < 23 else f"2026-12-{idx - 22:02d}"
        if 16 <= idx <= 22:
            val = prev_7d_val
        elif idx >= 23:
            val = last_7d_val
        else:
            val = 1000
        rows.append({"day": day, "downloads": val})
    return {"downloads": rows}


class _StubFetcher:
    def get_json(self, url: str) -> Any:
        if "registry.npmjs.org/%40modelcontextprotocol%2Fsdk" in url or "registry.npmjs.org/@modelcontextprotocol%2Fsdk" in url:
            return {
                "name": "@modelcontextprotocol/sdk",
                "description": "TypeScript SDK for MCP. Contact ops@example.com or +1-555-019-9999.",
                "dist-tags": {"latest": "1.32.2"},
                "license": "MIT",
                "maintainers": [
                    {"name": "maint1", "email": "maint1@example.com"},
                    {"name": "maint2", "email": "maint2@example.com"},
                    {"name": "maint3", "email": "maint3@example.com"},
                    {"name": "maint4", "email": "maint4@example.com"},
                ],
                "repository": {"type": "git", "url": "git+https://github.com/modelcontextprotocol/typescript-sdk.git"},
                "time": {
                    "created": "2024-11-01T00:00:00Z",
                    "1.30.0": "2026-08-01T00:00:00Z",
                    "1.31.0": "2026-10-01T00:00:00Z",
                    "1.32.2": "2026-12-01T12:00:00Z",
                },
                "versions": {
                    "1.32.2": {
                        "license": "MIT",
                        "dependencies": {"zod": "^3.23.0"},
                        "engines": {"node": ">=18"},
                    }
                },
            }

        if "registry.npmjs.org/lodash" in url:
            return {
                "name": "lodash",
                "description": "Lodash modular utilities.",
                "dist-tags": {"latest": "4.17.21"},
                "license": "MIT",
                "maintainers": [{"name": "jdalton", "email": "john@example.com"}],
                "repository": {"type": "git", "url": "git://github.com/lodash/lodash.git"},
                "time": {
                    "4.17.20": "2020-08-13T00:00:00Z",
                    "4.17.21": "2021-02-20T00:00:00Z",
                },
                "versions": {
                    "4.17.20": {"license": "MIT", "dependencies": {}},
                    "4.17.21": {"license": "MIT", "dependencies": {}},
                },
            }

        if "api.npmjs.org/downloads/range/last-month/@modelcontextprotocol/sdk" in url:
            return _make_daily_downloads(prev_7d_val=100_000, last_7d_val=200_000)

        if "api.npmjs.org/downloads/range/last-month/lodash" in url:
            return _make_daily_downloads(prev_7d_val=500_000, last_7d_val=300_000)

        if "pypi.org/pypi/fastapi/json" in url:
            return {
                "info": {
                    "name": "fastapi",
                    "version": "0.165.2",
                    "summary": "FastAPI framework, high performance",
                    "author_email": "tiangolo@example.com",
                    "license": None,
                    "license_expression": "MIT",
                    "requires_python": ">=3.8",
                    "requires_dist": ["starlette>=0.40.0", "pydantic>=2.0.0", "pytest; extra == 'test'"],
                    "project_urls": {"Source": "https://github.com/fastapi/fastapi"},
                },
                "ownership": {
                    "organization": "fastapi-org",
                    "roles": [
                        {"role": "Owner", "user": "tiangolo"},
                        {"role": "Maintainer", "user": "fastapi-bot"},
                    ],
                },
                "releases": {
                    "0.160.0": [{"upload_time_iso_8601": "2026-09-15T00:00:00Z"}],
                    "0.164.0": [{"upload_time_iso_8601": "2026-11-10T00:00:00Z"}],
                    "0.165.2": [{"upload_time_iso_8601": "2026-12-05T12:00:00Z"}],
                },
                "vulnerabilities": [],
            }

        if "missing-pkg" in url:
            raise NotFoundError("HTTP 404 Not Found")

        raise AssertionError(f"Unexpected GET URL: {url}")

    def post_json(self, url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        assert url == "https://api.osv.dev/v1/query"
        pkg = payload.get("package", {})
        if pkg.get("name") == "lodash" and payload.get("version") == "4.17.20":
            return {
                "vulns": [
                    {
                        "id": "GHSA-35jh-r3h4-6jhm",
                        "aliases": ["CVE-2021-23337"],
                        "summary": "Command Injection in lodash. Contact sec@example.com",
                        "database_specific": {"severity": "CRITICAL"},
                        "affected": [
                            {
                                "ranges": [
                                    {"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}
                                ]
                            }
                        ],
                    },
                    {
                        "id": "GHSA-29mw-wpgm-hmr9",
                        "aliases": ["CVE-2020-28500"],
                        "severity": [
                            {
                                "type": "CVSS_V3",
                                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
                            }
                        ],
                        "summary": "ReDoS in lodash",
                        "affected": [
                            {
                                "ranges": [
                                    {"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}
                                ]
                            }
                        ],
                    },
                ]
            }
        return {}


class TestSourcesAndEngine(unittest.TestCase):
    def test_package_spec_parsing_and_deduplication(self) -> None:
        t1 = parse_package_spec("npm:@modelcontextprotocol/sdk@1.32.2")
        self.assertEqual((t1.ecosystem, t1.name, t1.version), ("npm", "@modelcontextprotocol/sdk", "1.32.2"))

        t2 = parse_package_spec("pypi:fastapi==0.165.2")
        self.assertEqual((t2.ecosystem, t2.name, t2.version), ("PyPI", "fastapi", "0.165.2"))

        t3 = parse_package_spec({"ecosystem": "pypi", "name": "Fast_API", "version": "0.165.2"})
        self.assertEqual((t3.ecosystem, t3.name, t3.version), ("PyPI", "Fast_API", "0.165.2"))

        cfg = RadarConfig.from_input(
            {
                "packages": ["npm:Express", "express", "pypi:fast_api", "pypi:fast-api"],
                "defaultEcosystem": "npm",
            }
        )
        self.assertEqual(len(cfg.targets), 2)

        with self.assertRaises(ValueError):
            parse_package_spec("pypi:@bad/scope")

    def test_license_classifier_and_pii_scrubbing(self) -> None:
        self.assertEqual(classify_license("MIT")[2], "approved_permissive")
        self.assertEqual(classify_license("MIT OR Apache-2.0")[2], "approved_permissive")
        self.assertEqual(classify_license("GPL-3.0")[2], "review_copyleft")
        self.assertEqual(classify_license("UNKNOWN")[2], "blocked_or_missing")

        cleaned = scrub_pii("<b>Alert</b> user@example.com or +1 415 555 0100")
        self.assertNotIn("user@example.com", cleaned)
        self.assertNotIn("415 555 0100", cleaned)
        self.assertIn("[redacted-email]", cleaned)

    def test_npm_download_growth_calculation(self) -> None:
        dl7, prev7, dl30, growth, avg, tier = compute_npm_download_metrics(
            _make_daily_downloads(prev_7d_val=100_000, last_7d_val=150_000)
        )
        self.assertEqual(dl7, 1_050_000)
        self.assertEqual(prev7, 700_000)
        self.assertEqual(dl30, 16_000 + 700_000 + 1_050_000)
        self.assertEqual(growth, 50.0)
        self.assertEqual(tier, "surging")
        self.assertGreater(avg, 0)

    def test_engine_audits_scores_scrubs_pii_and_sorts_riskiest_first(self) -> None:
        engine = RadarEngine(fetcher=_StubFetcher(), now_provider=lambda: FIXED_NOW)
        cfg = RadarConfig.from_input(
            {
                "packages": [
                    "npm:@modelcontextprotocol/sdk",
                    "npm:lodash@4.17.20",
                    "pypi:fastapi",
                    "pypi:missing-pkg",
                ],
                "sortBy": "health_asc",
            }
        )
        result = engine.run(cfg)

        self.assertEqual(result.total_requested, 4)
        self.assertEqual(result.total_audited, 4)
        self.assertEqual(result.total_returned, 4)
        self.assertEqual(result.vulnerable_packages_count, 1)

        by_name = {p.package_name: p for p in result.packages}

        # Missing package degrades cleanly
        self.assertEqual(by_name["missing-pkg"].status, "not_found")
        self.assertEqual(by_name["missing-pkg"].health_score, 0.0)
        self.assertIn("PACKAGE_NOT_FOUND", by_name["missing-pkg"].risk_flags)

        # Vulnerable & stale lodash@4.17.20 scores low & exposes CVEs + fixed version
        lodash = by_name["lodash"]
        self.assertEqual(lodash.active_vuln_count, 2)
        self.assertEqual(lodash.known_cve_count, 2)
        self.assertIn("CVE-2021-23337", lodash.cve_ids)
        self.assertIn("CVE-2020-28500", lodash.cve_ids)
        self.assertIn("CRITICAL_VULNERABILITY", lodash.risk_flags)
        self.assertIn("OUTDATED_PINNED_VERSION", lodash.risk_flags)
        self.assertIn("SINGLE_MAINTAINER_BUS_FACTOR", lodash.risk_flags)
        self.assertIn("DECLINING_DOWNLOADS", lodash.risk_flags)
        self.assertLess(lodash.health_score, 40.0)
        self.assertNotIn("john@example.com", str(lodash.to_dict()))
        self.assertNotIn("sec@example.com", str(lodash.to_dict()))

        # Healthy MCP SDK scores Grade A with surging downloads & Zero-PII
        mcp_sdk = by_name["@modelcontextprotocol/sdk"]
        self.assertEqual(mcp_sdk.health_grade, "A")
        self.assertEqual(mcp_sdk.health_status, "healthy")
        self.assertEqual(mcp_sdk.downloads_growth_7d_pct, 100.0)
        self.assertEqual(mcp_sdk.momentum_tier, "surging")
        self.assertEqual(mcp_sdk.license_compliance_status, "approved_permissive")
        self.assertNotIn("maint1@example.com", str(mcp_sdk.to_dict()))
        self.assertNotIn("ops@example.com", str(mcp_sdk.to_dict()))

        # Healthy PyPI fastapi extracts PEP 639 license_expression and org ownership
        fastapi = by_name["fastapi"]
        self.assertEqual(fastapi.license_spdx, "MIT")
        self.assertTrue(fastapi.has_org_ownership)
        self.assertIn("tiangolo", fastapi.maintainers)
        self.assertNotIn("tiangolo@example.com", str(fastapi.to_dict()))
        self.assertGreaterEqual(fastapi.health_score, 85.0)
        self.assertIn("Open-Source Supply Chain Health & OSV Vulnerability Brief", result.markdown_brief)

    def test_only_vulnerable_filter_and_finite_budget_soft_stop(self) -> None:
        engine = RadarEngine(fetcher=_StubFetcher(), now_provider=lambda: FIXED_NOW)
        cfg_vuln = RadarConfig.from_input(
            {
                "packages": ["npm:@modelcontextprotocol/sdk", "npm:lodash@4.17.20"],
                "onlyVulnerable": True,
            }
        )
        res_vuln = engine.run(cfg_vuln)
        self.assertEqual(res_vuln.total_returned, 1)
        self.assertEqual(res_vuln.packages[0].package_name, "lodash")

        # Budget $0.024 -> start($0.005) + 3 queries($0.009) = $0.014 -> audits pkg 1, then emission($0.010) = $0.024
        # Pkg 2 cannot afford query($0.003) -> soft stop cleanly!
        cfg_cap = RadarConfig.from_input(
            {
                "packages": ["npm:@modelcontextprotocol/sdk", "pypi:fastapi"],
                "maxBudgetUsd": 0.024,
            }
        )
        res_cap = engine.run(cfg_cap)
        self.assertTrue(res_cap.budget_stopped)
        self.assertEqual(res_cap.total_returned, 1)
        self.assertLessEqual(res_cap.billing["total_usd"], 0.024)


if __name__ == "__main__":
    unittest.main()
