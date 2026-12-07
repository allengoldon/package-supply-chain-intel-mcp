"""Core orchestration, 0-100 package health scoring, CVE/license triage, and Markdown brief generator."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from src.billing import (
    BillingLedger,
    EVENT_ACTOR_START,
    EVENT_PACKAGE_AUDITED,
    EVENT_REGISTRY_QUERY,
)
from src.fetcher import FetchError, NotFoundError, SafeHttpFetcher
from src.models import (
    PackageHealthReport,
    PackageTarget,
    RadarConfig,
    RadarRunResult,
    SOURCE_LABELS,
    SourceExecutionStat,
)
from src.sources import (
    compute_npm_download_metrics,
    extract_npm_metadata_fields,
    extract_pypi_metadata_fields,
    fetch_npm_downloads_range,
    fetch_npm_package_metadata,
    fetch_osv_vulnerabilities,
    fetch_pypi_package_metadata,
    format_utc_iso,
    parse_vulnerabilities,
)


def classify_freshness_tier(days_since_latest: Optional[int]) -> str:
    if days_since_latest is None:
        return "unknown"
    if days_since_latest <= 90:
        return "active"
    if days_since_latest <= 180:
        return "stable"
    if days_since_latest <= 365:
        return "aging"
    if days_since_latest <= 730:
        return "stale"
    return "abandoned"


def score_package_health(report: PackageHealthReport) -> PackageHealthReport:
    """Compute deterministic 0-100 health score, grade, status, and supply-chain risk flags."""
    if report.status != "ok":
        report.health_score = 0.0
        report.health_grade = "F"
        report.health_status = "critical"
        report.score_breakdown = {
            "security_pts": 0.0,
            "freshness_pts": 0.0,
            "maintainer_pts": 0.0,
            "adoption_license_pts": 0.0,
        }
        return report

    flags: List[str] = []

    # 1. Security & Vulnerability Posture (0-40 pts)
    sev = report.severity_counts
    crit = int(sev.get("critical", 0))
    high = int(sev.get("high", 0))
    mod = int(sev.get("moderate", 0))
    low = int(sev.get("low", 0))
    unk = int(sev.get("unknown", 0))

    sec_deduction = crit * 22.0 + high * 14.0 + mod * 7.0 + low * 3.0 + unk * 6.0
    if report.deprecated:
        sec_deduction += 15.0
        flags.append("DEPRECATED_PACKAGE")
    if report.yanked:
        sec_deduction += 15.0
        flags.append("YANKED_RELEASE")
    if crit > 0:
        flags.append("CRITICAL_VULNERABILITY")
    if report.active_vuln_count > 0:
        flags.append("ACTIVE_OSV_VULNERABILITIES")
    if report.known_cve_count > 0:
        flags.append("KNOWN_CVES")

    security_pts = max(0.0, min(40.0, 40.0 - sec_deduction))

    # 2. Version Freshness & Release Cadence (0-25 pts)
    days = report.days_since_latest_release
    report.freshness_tier = classify_freshness_tier(days)
    if days is None:
        base_freshness = 3.0
    elif days <= 30:
        base_freshness = 20.0
    elif days <= 90:
        base_freshness = 17.0
    elif days <= 180:
        base_freshness = 13.0
    elif days <= 365:
        base_freshness = 9.0
    elif days <= 730:
        base_freshness = 4.0
        flags.append("STALE_RELEASE")
    else:
        base_freshness = 1.0
        flags.append("ABANDONED_RELEASE")

    cadence_bonus = 5.0 if report.releases_last_365d >= 3 else (3.0 if report.releases_last_365d >= 1 else 0.0)
    outdated_penalty = 5.0 if report.is_outdated else 0.0
    if report.is_outdated:
        flags.append("OUTDATED_PINNED_VERSION")

    freshness_pts = max(0.0, min(25.0, base_freshness + cadence_bonus - outdated_penalty))

    # 3. Maintainer & Bus-Factor Resilience (0-20 pts)
    mc = report.maintainers_count
    if mc >= 4:
        maint_pts = 16.0
        report.bus_factor_risk = "low"
    elif mc >= 2:
        maint_pts = 12.0
        report.bus_factor_risk = "low"
    elif mc == 1:
        maint_pts = 6.0
        report.bus_factor_risk = "high"
        flags.append("SINGLE_MAINTAINER_BUS_FACTOR")
    else:
        maint_pts = 2.0
        report.bus_factor_risk = "unknown"
        flags.append("NO_LISTED_MAINTAINERS")

    if report.has_org_ownership and mc >= 1:
        maint_pts = min(16.0, maint_pts + 2.0)

    if report.repository_url:
        maint_pts += 4.0
    else:
        flags.append("NO_SOURCE_REPOSITORY")

    maintainer_pts = max(0.0, min(20.0, maint_pts))

    # 4. Adoption & License Compliance (0-15 pts)
    if report.license_compliance_status == "approved_permissive":
        lic_pts = 8.0
    elif report.license_compliance_status == "review_copyleft":
        lic_pts = 6.0 if report.license_category == "weak_copyleft" else 3.0
        flags.append("COPYLEFT_OR_CUSTOM_LICENSE")
    else:
        lic_pts = 1.0
        flags.append("UNKNOWN_OR_RESTRICTED_LICENSE")

    if report.ecosystem == "npm":
        dl_7d = report.downloads_last_7d
        growth = report.downloads_growth_7d_pct
        if dl_7d is None:
            adopt_pts = 3.0
        else:
            if dl_7d >= 1_000_000:
                vol_pts = 4.0
            elif dl_7d >= 100_000:
                vol_pts = 3.0
            elif dl_7d >= 10_000:
                vol_pts = 2.0
            elif dl_7d >= 1_000:
                vol_pts = 1.0
            else:
                vol_pts = 0.0
                flags.append("LOW_DOWNLOAD_VOLUME")

            if growth is None:
                mom_pts = 1.5
            elif growth >= 10.0:
                mom_pts = 3.0
            elif growth >= -5.0:
                mom_pts = 2.0
            elif growth >= -25.0:
                mom_pts = 1.0
            else:
                mom_pts = 0.0
                flags.append("DECLINING_DOWNLOADS")
            adopt_pts = vol_pts + mom_pts
    else:
        # PyPI official JSON API omits download totals; score release activity & packaging hygiene fairly.
        adopt_pts = 0.0
        if report.releases_last_90d >= 2:
            adopt_pts += 3.0
        elif report.releases_last_365d >= 1:
            adopt_pts += 2.0
        if report.total_versions_count >= 10:
            adopt_pts += 2.0
        elif report.total_versions_count >= 3:
            adopt_pts += 1.0
        if report.requires_runtime:
            adopt_pts += 1.0
        if report.description:
            adopt_pts += 1.0
        adopt_pts = min(7.0, adopt_pts)

    adoption_license_pts = max(0.0, min(15.0, lic_pts + adopt_pts))

    total_score = round(
        max(0.0, min(100.0, security_pts + freshness_pts + maintainer_pts + adoption_license_pts)),
        1,
    )

    if total_score >= 85.0:
        grade, health_status = "A", "healthy"
    elif total_score >= 70.0:
        grade, health_status = "B", "healthy"
    elif total_score >= 50.0:
        grade, health_status = "C", "caution"
    elif total_score >= 30.0:
        grade, health_status = "D", "high_risk"
    else:
        grade, health_status = "F", "critical"

    # Hard cap grade when critical vulnerabilities or deprecation exist
    if crit > 0 and grade in ("A", "B"):
        grade = "C"
        health_status = "high_risk"
    elif (report.deprecated or report.yanked) and grade in ("A", "B"):
        grade = "C"
        health_status = "caution"

    report.health_score = total_score
    report.health_grade = grade
    report.health_status = health_status
    report.score_breakdown = {
        "security_pts": round(security_pts, 1),
        "freshness_pts": round(freshness_pts, 1),
        "maintainer_pts": round(maintainer_pts, 1),
        "adoption_license_pts": round(adoption_license_pts, 1),
    }
    report.risk_flags = flags
    return report


def _format_downloads(value: Optional[int], growth: Optional[float]) -> str:
    if value is None:
        return "n/a (PyPI API)"
    if value >= 1_000_000:
        base = f"{value / 1_000_000:.2f}M"
    elif value >= 1_000:
        base = f"{value / 1_000:.1f}K"
    else:
        base = str(value)
    if growth is None:
        return base
    sign = "+" if growth >= 0 else ""
    return f"{base} ({sign}{growth:.1f}%)"


def build_markdown_brief(
    run_timestamp: str,
    config: RadarConfig,
    source_stats: Sequence[SourceExecutionStat],
    packages: Sequence[PackageHealthReport],
    billing: Dict[str, Any],
    vulnerable_count: int,
) -> str:
    """Render an executive PACKAGE_HEALTH_BRIEF.md supply-chain intelligence brief."""
    lines: List[str] = [
        "# Open-Source Supply Chain Health & OSV Vulnerability Brief",
        "",
        f"- **Generated (UTC):** `{run_timestamp}`",
        f"- **Packages Audited:** `{len(packages)}` (requested: `{len(config.targets)}` | vulnerable: `{vulnerable_count}`)",
        f"- **OSV CVE Check:** `{config.include_osv}` | **npm Download Growth:** `{config.include_downloads}` | **Sort:** `{config.sort_by}`",
        f"- **PPE Billing Summary:** `${billing.get('total_usd', 0.0):.6f} USD` (budget stopped: `{billing.get('budget_stopped', False)}`)",
        "",
        "## Official API Telemetry",
        "",
        "| Official Source | Status | Requests | Packages | Errors | Duration (ms) |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]

    for stat in source_stats:
        err_suffix = f" ({stat.last_error[:50]})" if stat.last_error else ""
        lines.append(
            f"| {stat.source_name} | {stat.status}{err_suffix} | {stat.requests_made} | "
            f"{stat.packages_processed} | {stat.errors_count} | {stat.duration_ms} |"
        )

    lines.extend(["", "## Package Health & CVE Matrix", ""])
    if not packages:
        lines.append(
            "_No packages matched the active audit criteria (try disabling `onlyVulnerable` or verifying package names)._"
        )
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Ecosystem | Package | Version | Score | Grade | Active Vulns (CVEs) | Age | 7d Downloads (WoW) | Maintainers | License |",
            "| --- | --- | --- | ---: | :---: | ---: | ---: | --- | ---: | --- |",
        ]
    )
    for p in packages:
        ver_display = (
            f"{p.analyzed_version} (latest: {p.latest_version})"
            if p.is_outdated and p.latest_version
            else (p.analyzed_version or p.latest_version or "n/a")
        )
        age_str = f"{p.days_since_latest_release}d" if p.days_since_latest_release is not None else "n/a"
        dl_str = _format_downloads(p.downloads_last_7d, p.downloads_growth_7d_pct)
        vuln_str = f"{p.active_vuln_count} ({p.known_cve_count} CVE)"
        lines.append(
            f"| `{p.ecosystem}` | [{p.package_name}]({p.registry_url or '#'}) | `{ver_display}` | "
            f"{p.health_score:.1f} | `{p.health_grade}` | {vuln_str} | {age_str} | "
            f"{dl_str} | {p.maintainers_count} | `{p.license_spdx}` |"
        )

    lines.extend(["", "## Compliance & Remediation Cards", ""])
    for idx, p in enumerate(packages, start=1):
        flags_str = ", ".join(p.risk_flags) if p.risk_flags else "NONE"
        maint_str = ", ".join(p.maintainers[:6]) if p.maintainers else "Not disclosed"
        if len(p.maintainers) > 6:
            maint_str += f" (+{len(p.maintainers) - 6} more)"
        lines.extend(
            [
                f"### {idx}. `{p.ecosystem}:{p.package_name}` @ `{p.analyzed_version or 'n/a'}` — Score `{p.health_score:.1f}/100` (`{p.health_grade}` / `{p.health_status}`)",
                f"- **Freshness:** Latest `{p.latest_version or 'n/a'}` ({p.latest_release_date or 'n/a'}) | Releases 90d/365d: `{p.releases_last_90d}/{p.releases_last_365d}` | Tier: `{p.freshness_tier}`",
                f"- **License Compliance:** `{p.license_spdx}` (`{p.license_category}` / `{p.license_compliance_status}`) — {p.license_notes}",
                f"- **Maintainers & Bus Factor:** `{p.maintainers_count}` (`{p.bus_factor_risk}` risk) — {maint_str}",
                f"- **Downloads / Velocity:** {_format_downloads(p.downloads_last_7d, p.downloads_growth_7d_pct)} | 30d: `{p.downloads_last_30d if p.downloads_last_30d is not None else 'n/a'}`",
                f"- **Risk Flags:** `{flags_str}`",
            ]
        )
        if p.vulnerabilities:
            cve_preview = ", ".join(p.cve_ids[:8]) if p.cve_ids else ", ".join(p.osv_ids[:8])
            lines.append(f"- **Active Vulnerabilities (`{p.active_vuln_count}`):** `{cve_preview}`")
            for v in p.vulnerabilities[:5]:
                fix_str = ", ".join(v.fixed_versions[:3]) if v.fixed_versions else "no fix listed"
                alias_str = f" ({', '.join(v.cve_ids)})" if v.cve_ids else ""
                lines.append(
                    f"  - `[{v.severity}]` **{v.osv_id}**{alias_str} — fix: `{fix_str}` — {v.summary}"
                )
        elif p.status != "ok":
            lines.append(f"- **Audit Status:** `{p.status}` ({p.error or 'unavailable'})")
        else:
            lines.append("- **Active Vulnerabilities:** `0` known active OSV advisories for analyzed version.")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


class RadarEngine:
    """Coordinates official npm/PyPI/OSV queries, PPE budgeting, scoring, and brief generation."""

    def __init__(
        self,
        fetcher: Optional[SafeHttpFetcher] = None,
        now_provider: Optional[Callable[[], datetime]] = None,
        charge_callback: Optional[Callable[[str, int], None]] = None,
    ) -> None:
        self._fetcher = fetcher
        self._now_provider = now_provider or (lambda: datetime.now(timezone.utc))
        self._charge_callback = charge_callback

    def run(self, config: RadarConfig) -> RadarRunResult:
        now = self._now_provider().astimezone(timezone.utc)
        run_timestamp = format_utc_iso(now) or ""
        fetcher = self._fetcher or SafeHttpFetcher(timeout_seconds=config.timeout_seconds)
        ledger = BillingLedger(
            max_budget_usd=config.max_budget_usd,
            charge_callback=self._charge_callback,
        )

        stats_map: Dict[str, SourceExecutionStat] = {
            sid: SourceExecutionStat(source=sid, source_name=SOURCE_LABELS[sid], status="skipped")
            for sid in ("npm_registry", "npm_downloads", "pypi_json", "osv_api")
        }

        if not ledger.charge(EVENT_ACTOR_START, 1):
            for stat in stats_map.values():
                stat.status = "budget_stopped"
                stat.last_error = "Budget exhausted before actor start."
            billing_dict = ledger.to_dict()
            source_stats = list(stats_map.values())
            brief = build_markdown_brief(
                run_timestamp, config, source_stats, [], billing_dict, 0
            )
            return RadarRunResult(
                run_timestamp=run_timestamp,
                query_summary=self._query_summary(config),
                total_requested=len(config.targets),
                total_audited=0,
                total_returned=0,
                vulnerable_packages_count=0,
                budget_stopped=True,
                source_stats=source_stats,
                billing=billing_dict,
                packages=[],
                markdown_brief=brief,
            )

        audited_reports: List[PackageHealthReport] = []
        emit_unit_cost = ledger.unit_price_micro_usd(EVENT_PACKAGE_AUDITED)
        query_unit_cost = ledger.unit_price_micro_usd(EVENT_REGISTRY_QUERY)

        for target in config.targets:
            remaining = ledger.remaining_micro_usd()
            if remaining is not None:
                pending_emittable = min(
                    config.max_output_items,
                    sum(
                        1
                        for r in audited_reports
                        if (not config.only_vulnerable or r.active_vuln_count > 0)
                    ),
                )
                reserved_emit = pending_emittable * emit_unit_cost
                if (remaining - reserved_emit) < query_unit_cost:
                    ledger.mark_budget_stopped()
                    break

            report = self._audit_single_target(
                target=target,
                config=config,
                fetcher=fetcher,
                ledger=ledger,
                stats_map=stats_map,
                now=now,
            )
            audited_reports.append(report)
            if ledger.budget_stopped:
                break

        # Finalize skipped vs ok/error source statuses cleanly
        for stat in stats_map.values():
            if stat.requests_made > 0:
                if stat.errors_count > 0 and stat.packages_processed == 0:
                    stat.status = "error"
                elif stat.errors_count > 0:
                    stat.status = "partial"
                else:
                    stat.status = "ok"

        vulnerable_count = sum(1 for r in audited_reports if r.active_vuln_count > 0)

        filtered = [
            r for r in audited_reports if (not config.only_vulnerable or r.active_vuln_count > 0)
        ]
        self._sort_reports(filtered, config.sort_by)

        emitted: List[PackageHealthReport] = []
        for report in filtered[: config.max_output_items]:
            if not ledger.charge(EVENT_PACKAGE_AUDITED, 1):
                break
            emitted.append(report)

        source_stats = list(stats_map.values())
        billing_dict = ledger.to_dict()
        brief = build_markdown_brief(
            run_timestamp=run_timestamp,
            config=config,
            source_stats=source_stats,
            packages=emitted,
            billing=billing_dict,
            vulnerable_count=vulnerable_count,
        )

        return RadarRunResult(
            run_timestamp=run_timestamp,
            query_summary=self._query_summary(config),
            total_requested=len(config.targets),
            total_audited=len(audited_reports),
            total_returned=len(emitted),
            vulnerable_packages_count=vulnerable_count,
            budget_stopped=ledger.budget_stopped,
            source_stats=source_stats,
            billing=billing_dict,
            packages=emitted,
            markdown_brief=brief,
        )

    def _audit_single_target(
        self,
        target: PackageTarget,
        config: RadarConfig,
        fetcher: SafeHttpFetcher,
        ledger: BillingLedger,
        stats_map: Dict[str, SourceExecutionStat],
        now: datetime,
    ) -> PackageHealthReport:
        reg_source = "npm_registry" if target.ecosystem == "npm" else "pypi_json"
        reg_stat = stats_map[reg_source]
        t0 = time.monotonic()

        if not ledger.charge(EVENT_REGISTRY_QUERY, 1):
            reg_stat.status = "budget_stopped"
            return score_package_health(
                PackageHealthReport(
                    ecosystem=target.ecosystem,
                    package_name=target.name,
                    analyzed_version=target.version or "",
                    latest_version="",
                    status="budget_stopped",
                    error="Budget exhausted before registry query.",
                    risk_flags=["BUDGET_STOPPED"],
                )
            )

        reg_stat.requests_made += 1
        try:
            if target.ecosystem == "npm":
                raw_meta = fetch_npm_package_metadata(target.name, fetcher.get_json)
                fields = extract_npm_metadata_fields(target, raw_meta, now)
                pypi_vulns = None
            else:
                raw_meta = fetch_pypi_package_metadata(target.name, fetcher.get_json)
                fields = extract_pypi_metadata_fields(target, raw_meta, now)
                pypi_vulns = fields.pop("pypi_vulns", None)
            reg_stat.packages_processed += 1
        except NotFoundError as exc:
            reg_stat.errors_count += 1
            reg_stat.last_error = str(exc)
            return score_package_health(
                PackageHealthReport(
                    ecosystem=target.ecosystem,
                    package_name=target.name,
                    analyzed_version=target.version or "",
                    latest_version="",
                    status="not_found",
                    error=f"Package not found in {target.ecosystem} registry.",
                    risk_flags=["PACKAGE_NOT_FOUND"],
                )
            )
        except FetchError as exc:
            reg_stat.errors_count += 1
            reg_stat.last_error = str(exc)
            return score_package_health(
                PackageHealthReport(
                    ecosystem=target.ecosystem,
                    package_name=target.name,
                    analyzed_version=target.version or "",
                    latest_version="",
                    status="error",
                    error=str(exc),
                    risk_flags=["REGISTRY_FETCH_ERROR"],
                )
            )
        finally:
            reg_stat.duration_ms += int((time.monotonic() - t0) * 1000)

        version_found = fields.pop("version_found", True)
        if target.version and not version_found:
            return score_package_health(
                PackageHealthReport(
                    ecosystem=target.ecosystem,
                    package_name=fields["package_name"],
                    analyzed_version=target.version,
                    latest_version=fields["latest_version"],
                    status="not_found",
                    error=f"Requested version '{target.version}' not found for {fields['package_name']}.",
                    risk_flags=["VERSION_NOT_FOUND"],
                )
            )

        # Download velocity (npm only)
        dl_7d = prev_7d = dl_30d = growth_pct = daily_avg = None
        momentum_tier = "unavailable"
        dl_note = (
            "PyPI official JSON API does not publish download counters; release cadence is scored instead."
            if target.ecosystem == "PyPI"
            else "npm download query disabled."
        )

        if target.ecosystem == "npm" and config.include_downloads:
            dl_stat = stats_map["npm_downloads"]
            if ledger.charge(EVENT_REGISTRY_QUERY, 1):
                dl_stat.requests_made += 1
                dt0 = time.monotonic()
                try:
                    dl_payload = fetch_npm_downloads_range(fields["package_name"], fetcher.get_json)
                    dl_7d, prev_7d, dl_30d, growth_pct, daily_avg, momentum_tier = (
                        compute_npm_download_metrics(dl_payload)
                    )
                    dl_stat.packages_processed += 1
                    dl_note = "Official api.npmjs.org last-month daily range."
                except FetchError as exc:
                    dl_stat.errors_count += 1
                    dl_stat.last_error = str(exc)
                    dl_note = f"npm downloads unavailable ({exc})."
                finally:
                    dl_stat.duration_ms += int((time.monotonic() - dt0) * 1000)
            else:
                dl_note = "Skipped npm downloads query due to finite PPE budget cap."

        # OSV vulnerability lookup
        osv_payload: Optional[Dict[str, Any]] = None
        if config.include_osv:
            osv_stat = stats_map["osv_api"]
            if ledger.charge(EVENT_REGISTRY_QUERY, 1):
                osv_stat.requests_made += 1
                ot0 = time.monotonic()
                try:
                    osv_payload = fetch_osv_vulnerabilities(
                        ecosystem=target.ecosystem,
                        package_name=fields["package_name"],
                        version=fields["analyzed_version"] or None,
                        post_json=fetcher.post_json,
                    )
                    osv_stat.packages_processed += 1
                except FetchError as exc:
                    osv_stat.errors_count += 1
                    osv_stat.last_error = str(exc)
                finally:
                    osv_stat.duration_ms += int((time.monotonic() - ot0) * 1000)

        vulns, cve_ids, osv_ids, sev_counts = parse_vulnerabilities(
            osv_payload=osv_payload,
            pypi_vulns=pypi_vulns,
        )

        report = PackageHealthReport(
            ecosystem=target.ecosystem,
            package_name=fields["package_name"],
            analyzed_version=fields["analyzed_version"],
            latest_version=fields["latest_version"],
            is_outdated=fields["is_outdated"],
            status="ok",
            latest_release_date=fields["latest_release_date"],
            analyzed_release_date=fields["analyzed_release_date"],
            days_since_latest_release=fields["days_since_latest_release"],
            releases_last_90d=fields["releases_last_90d"],
            releases_last_365d=fields["releases_last_365d"],
            total_versions_count=fields["total_versions_count"],
            deprecated=fields["deprecated"],
            deprecation_notice=fields["deprecation_notice"],
            yanked=fields["yanked"],
            downloads_last_7d=dl_7d,
            downloads_prev_7d=prev_7d,
            downloads_last_30d=dl_30d,
            downloads_growth_7d_pct=growth_pct,
            daily_avg_downloads=daily_avg,
            momentum_tier=momentum_tier,
            downloads_source_note=dl_note,
            active_vuln_count=len(vulns),
            known_cve_count=len(cve_ids),
            cve_ids=cve_ids,
            osv_ids=osv_ids,
            severity_counts=sev_counts,
            vulnerabilities=vulns,
            maintainers_count=fields["maintainers_count"],
            maintainers=fields["maintainers"],
            has_org_ownership=fields["has_org_ownership"],
            license_spdx=fields["license_spdx"],
            license_category=fields["license_category"],
            license_compliance_status=fields["license_compliance_status"],
            license_notes=fields["license_notes"],
            dependencies_count=fields["dependencies_count"],
            requires_runtime=fields["requires_runtime"],
            repository_url=fields["repository_url"],
            homepage_url=fields["homepage_url"],
            registry_url=fields["registry_url"],
            description=fields["description"],
        )
        return score_package_health(report)

    @staticmethod
    def _sort_reports(reports: List[PackageHealthReport], sort_by: str) -> None:
        if sort_by == "health_desc":
            reports.sort(key=lambda r: (-r.health_score, r.active_vuln_count, r.package_name))
        elif sort_by == "cves_desc":
            reports.sort(key=lambda r: (-r.active_vuln_count, -r.known_cve_count, r.health_score, r.package_name))
        elif sort_by == "downloads_desc":
            reports.sort(
                key=lambda r: (
                    -(r.downloads_last_7d if r.downloads_last_7d is not None else -1),
                    -r.health_score,
                    r.package_name,
                )
            )
        else:  # health_asc (riskiest first)
            reports.sort(key=lambda r: (r.health_score, -r.active_vuln_count, r.package_name))

    @staticmethod
    def _query_summary(config: RadarConfig) -> Dict[str, Any]:
        return {
            "packages": [t.display_spec for t in config.targets],
            "default_ecosystem": config.default_ecosystem,
            "include_osv": config.include_osv,
            "include_downloads": config.include_downloads,
            "only_vulnerable": config.only_vulnerable,
            "sort_by": config.sort_by,
            "max_output_items": config.max_output_items,
            "max_budget_usd": config.max_budget_usd,
        }
