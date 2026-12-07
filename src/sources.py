"""Official public API adapters (npm registry, npm downloads, PyPI JSON, OSV.dev) & Zero-PII normalizers."""

from __future__ import annotations

import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from src.models import PackageTarget, SOURCE_LABELS, VulnerabilitySummary

NPM_REGISTRY_BASE = "https://registry.npmjs.org"
NPM_DOWNLOADS_BASE = "https://api.npmjs.org/downloads/range/last-month"
PYPI_JSON_BASE = "https://pypi.org/pypi"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s\-().]{7,}\d)(?!\d)")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")

_PERMISSIVE_LICENSES = frozenset(
    {
        "MIT",
        "APACHE-2.0",
        "APACHE 2.0",
        "APACHE2",
        "ISC",
        "BSD-2-CLAUSE",
        "BSD-3-CLAUSE",
        "BSD",
        "0BSD",
        "UNLICENSE",
        "CC0-1.0",
        "PSF-2.0",
        "PYTHON-2.0",
        "WTFPL",
        "ZLIB",
        "ARTISTIC-2.0",
        "BLUEOAK-1.0.0",
    }
)
_WEAK_COPYLEFT_PREFIXES = ("MPL-", "LGPL-", "EPL-", "CDDL-", "CPL-")
_STRONG_COPYLEFT_PREFIXES = ("GPL-", "AGPL-", "SSPL-", "EUPL-", "OSL-")


def parse_date_utc(raw: Optional[str]) -> Optional[datetime]:
    """Parse ISO-8601 timestamps from npm, PyPI, and OSV into UTC datetime."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(text[:19], fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def scrub_pii(text: Optional[str], max_len: int = 360) -> str:
    """Strip HTML tags, normalize whitespace, and redact embedded emails/phones."""
    if not text:
        return ""
    cleaned = _HTML_TAG_RE.sub(" ", str(text))
    cleaned = _EMAIL_RE.sub("[redacted-email]", cleaned)
    cleaned = _PHONE_RE.sub("[redacted-phone]", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def normalize_repo_url(raw_repo: Any) -> str:
    """Extract and normalize an HTTPS repository URL without credentials."""
    url = ""
    if isinstance(raw_repo, dict):
        url = str(raw_repo.get("url") or "").strip()
    elif isinstance(raw_repo, str):
        url = raw_repo.strip()
    if not url:
        return ""
    if url.startswith("git+"):
        url = url[4:]
    if url.startswith("git://"):
        url = "https://" + url[6:]
    elif url.startswith("ssh://git@"):
        url = "https://" + url[10:]
    elif url.startswith("git@") and ":" in url:
        host_part, path_part = url[4:].split(":", 1)
        url = f"https://{host_part}/{path_part}"
    if url.endswith(".git"):
        url = url[:-4]
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    # Strip any embedded userinfo
    netloc = parsed.hostname or ""
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urllib.parse.urlunparse(("https", netloc, parsed.path, "", "", ""))


def _extract_license_string_from_npm(pkg_meta: Dict[str, Any], ver_meta: Dict[str, Any]) -> str:
    for candidate in (ver_meta.get("license"), pkg_meta.get("license")):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
        if isinstance(candidate, dict):
            lic_type = str(candidate.get("type") or candidate.get("name") or "").strip()
            if lic_type:
                return lic_type
        if isinstance(candidate, list) and candidate:
            parts = []
            for item in candidate:
                if isinstance(item, dict) and item.get("type"):
                    parts.append(str(item["type"]).strip())
                elif isinstance(item, str) and item.strip():
                    parts.append(item.strip())
            if parts:
                return " OR ".join(parts)
    return "UNKNOWN"


def _extract_license_string_from_pypi(info: Dict[str, Any]) -> str:
    lic_expr = str(info.get("license_expression") or "").strip()
    if lic_expr:
        return lic_expr

    raw_lic = str(info.get("license") or "").strip()
    if raw_lic and len(raw_lic) <= 80 and "\n" not in raw_lic:
        return raw_lic

    classifiers = info.get("classifiers") or []
    for clf in classifiers:
        if isinstance(clf, str) and clf.startswith("License :: OSI Approved ::"):
            label = clf.split("::")[-1].strip()
            label_upper = label.upper()
            if "MIT" in label_upper:
                return "MIT"
            if "APACHE" in label_upper and "2.0" in label_upper:
                return "Apache-2.0"
            if "BSD" in label_upper:
                return "BSD-3-Clause"
            if "ISC" in label_upper:
                return "ISC"
            if "MOZILLA" in label_upper and "2.0" in label_upper:
                return "MPL-2.0"
            if "LESSER GENERAL PUBLIC" in label_upper or "LGPL" in label_upper:
                return "LGPL-3.0"
            if "AFFERO" in label_upper:
                return "AGPL-3.0"
            if "GENERAL PUBLIC" in label_upper or "GPL" in label_upper:
                return "GPL-3.0"
            if "PYTHON SOFTWARE FOUNDATION" in label_upper:
                return "PSF-2.0"
            return label

    if raw_lic:
        first_line = raw_lic.splitlines()[0].strip()
        if "MIT" in first_line.upper():
            return "MIT"
        if "APACHE" in first_line.upper():
            return "Apache-2.0"
        if "BSD" in first_line.upper():
            return "BSD-3-Clause"
    return "UNKNOWN"


def classify_license(raw_license: str) -> Tuple[str, str, str, str]:
    """Normalize license string and return (spdx, category, compliance_status, notes)."""
    cleaned = (raw_license or "").strip()
    if not cleaned or cleaned.upper() in ("UNKNOWN", "NONE", "N/A", "UNSPECIFIED"):
        return (
            "UNKNOWN",
            "unknown",
            "blocked_or_missing",
            "No SPDX license identifier declared in registry metadata.",
        )

    upper = cleaned.upper()
    # Normalize common aliases
    canonical = cleaned
    if upper in ("MIT LICENSE", "THE MIT LICENSE"):
        canonical = "MIT"
    elif upper in ("APACHE 2.0", "APACHE-2", "APACHE LICENSE 2.0", "APACHE LICENSE, VERSION 2.0"):
        canonical = "Apache-2.0"
    elif upper in ("BSD LICENSE", "3-CLAUSE BSD LICENSE", "BSD 3-CLAUSE"):
        canonical = "BSD-3-Clause"
    elif upper in ("2-CLAUSE BSD LICENSE", "BSD 2-CLAUSE"):
        canonical = "BSD-2-Clause"
    elif upper in ("PYTHON SOFTWARE FOUNDATION LICENSE", "PSF"):
        canonical = "PSF-2.0"

    canon_upper = canonical.upper()
    tokens = [
        tok.strip("() ")
        for tok in re.split(r"\s+(?:OR|AND|/)\s+", canon_upper)
        if tok.strip("() ")
    ]

    if " OR " in canon_upper and any(t in _PERMISSIVE_LICENSES for t in tokens):
        return (
            canonical,
            "permissive",
            "approved_permissive",
            "Dual/disjunctive license includes an OSI-approved permissive option.",
        )

    if any(t.startswith(_STRONG_COPYLEFT_PREFIXES) or t in ("GPL", "AGPL") for t in tokens):
        return (
            canonical,
            "strong_copyleft",
            "review_copyleft",
            "Strong copyleft license (GPL/AGPL) requires legal review for proprietary/commercial distribution.",
        )

    if any(t.startswith(_WEAK_COPYLEFT_PREFIXES) or t in ("LGPL", "MPL") for t in tokens):
        return (
            canonical,
            "weak_copyleft",
            "review_copyleft",
            "Weak copyleft license requires dynamic linking or notice compliance.",
        )

    if canon_upper in _PERMISSIVE_LICENSES or all(t in _PERMISSIVE_LICENSES for t in tokens if t):
        return (
            canonical,
            "permissive",
            "approved_permissive",
            "Permissive open-source license compatible with commercial SaaS and enterprise use.",
        )

    if "PROPRIETARY" in canon_upper or "COMMERCIAL" in canon_upper or "UNLICENSED" in canon_upper:
        return (
            canonical,
            "proprietary_or_custom",
            "blocked_or_missing",
            "Proprietary or unlicensed package; commercial redistribution is restricted.",
        )

    return (
        canonical,
        "custom_or_other",
        "review_copyleft",
        "Non-standard or custom license string; manual legal verification recommended.",
    )


def fetch_npm_package_metadata(
    package_name: str,
    fetch_json: Callable[[str], Any],
) -> Dict[str, Any]:
    """Fetch official npm registry packument JSON."""
    encoded = urllib.parse.quote(package_name, safe="@")
    url = f"{NPM_REGISTRY_BASE}/{encoded}"
    data = fetch_json(url)
    if not isinstance(data, dict):
        return {}
    return data


def fetch_npm_downloads_range(
    package_name: str,
    fetch_json: Callable[[str], Any],
) -> Dict[str, Any]:
    """Fetch last-month daily npm download counts from api.npmjs.org."""
    encoded = urllib.parse.quote(package_name, safe="@/")
    url = f"{NPM_DOWNLOADS_BASE}/{encoded}"
    data = fetch_json(url)
    if not isinstance(data, dict):
        return {}
    return data


def fetch_pypi_package_metadata(
    package_name: str,
    fetch_json: Callable[[str], Any],
) -> Dict[str, Any]:
    """Fetch official PyPI package metadata JSON."""
    encoded = urllib.parse.quote(package_name, safe="")
    url = f"{PYPI_JSON_BASE}/{encoded}/json"
    data = fetch_json(url)
    if not isinstance(data, dict):
        return {}
    return data


def fetch_osv_vulnerabilities(
    ecosystem: str,
    package_name: str,
    version: Optional[str],
    post_json: Callable[[str, Dict[str, Any]], Any],
) -> Dict[str, Any]:
    """Query api.osv.dev/v1/query for vulnerabilities affecting a package version."""
    payload: Dict[str, Any] = {
        "package": {
            "name": package_name,
            "ecosystem": ecosystem,
        }
    }
    if version:
        payload["version"] = version
    data = post_json(OSV_QUERY_URL, payload)
    if not isinstance(data, dict):
        return {}
    return data


def _extract_npm_maintainers(pkg_meta: Dict[str, Any], ver_meta: Dict[str, Any]) -> List[str]:
    """Extract sanitized maintainer handles ONLY (zero email addresses)."""
    raw_list = ver_meta.get("maintainers") or pkg_meta.get("maintainers") or []
    handles: List[str] = []
    seen = set()
    if isinstance(raw_list, list):
        for entry in raw_list:
            handle = ""
            if isinstance(entry, dict):
                handle = str(entry.get("name") or "").strip()
            elif isinstance(entry, str):
                # Strip email suffix like "alice <alice@example.com>"
                handle = entry.split("<", 1)[0].strip()
            handle = scrub_pii(handle, max_len=64)
            if handle and handle != "[redacted-email]" and handle.lower() not in seen:
                seen.add(handle.lower())
                handles.append(handle)
    return handles


def _extract_pypi_maintainers(pypi_meta: Dict[str, Any], info: Dict[str, Any]) -> Tuple[List[str], bool]:
    """Extract PyPI owner/maintainer handles (zero email addresses) and org ownership flag."""
    handles: List[str] = []
    seen = set()
    has_org = False

    ownership = pypi_meta.get("ownership")
    if isinstance(ownership, dict):
        if ownership.get("organization"):
            has_org = True
        roles = ownership.get("roles") or []
        if isinstance(roles, list):
            for item in roles:
                if isinstance(item, dict):
                    user = scrub_pii(str(item.get("user") or "").strip(), max_len=64)
                    if user and user != "[redacted-email]" and user.lower() not in seen:
                        seen.add(user.lower())
                        handles.append(user)

    if not handles:
        for field_name in ("maintainer", "author"):
            raw = str(info.get(field_name) or "").strip()
            if raw:
                for part in raw.split(","):
                    cleaned = scrub_pii(part.split("<", 1)[0].strip(), max_len=64)
                    if cleaned and cleaned != "[redacted-email]" and cleaned.lower() not in seen:
                        seen.add(cleaned.lower())
                        handles.append(cleaned)
    return handles, has_org


def compute_release_cadence(
    release_dates: Sequence[datetime],
    now: datetime,
) -> Tuple[int, int]:
    """Count releases published within the last 90 and 365 days."""
    cutoff_90 = now - timedelta(days=90)
    cutoff_365 = now - timedelta(days=365)
    c90 = 0
    c365 = 0
    for dt in release_dates:
        if dt >= cutoff_365:
            c365 += 1
            if dt >= cutoff_90:
                c90 += 1
    return c90, c365


def compute_npm_download_metrics(
    downloads_payload: Optional[Dict[str, Any]],
) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[float], Optional[float], str]:
    """Compute 7d, prev-7d, 30d downloads and WoW growth percentage from npm range data."""
    if not downloads_payload or not isinstance(downloads_payload, dict):
        return None, None, None, None, None, "unavailable"

    daily = downloads_payload.get("downloads")
    if not isinstance(daily, list) or not daily:
        return None, None, None, None, None, "unavailable"

    counts: List[int] = []
    for row in daily:
        if isinstance(row, dict):
            try:
                counts.append(max(0, int(row.get("downloads", 0))))
            except (TypeError, ValueError):
                counts.append(0)

    if not counts:
        return None, None, None, None, None, "unavailable"

    total_30d = sum(counts)
    last_7d = sum(counts[-7:])
    prev_7d_slice = counts[-14:-7]
    prev_7d = sum(prev_7d_slice) if prev_7d_slice else None
    daily_avg = round(total_30d / len(counts), 1)

    growth_pct: Optional[float] = None
    if prev_7d is not None and prev_7d > 0:
        growth_pct = round(((last_7d - prev_7d) / prev_7d) * 100.0, 2)
    elif prev_7d == 0 and last_7d > 0:
        growth_pct = 100.0
    elif prev_7d == 0 and last_7d == 0:
        growth_pct = 0.0

    if last_7d < 500:
        tier = "low_volume"
    elif growth_pct is not None and growth_pct >= 15.0:
        tier = "surging"
    elif growth_pct is not None and growth_pct >= 2.0:
        tier = "growing"
    elif growth_pct is not None and growth_pct <= -15.0:
        tier = "declining"
    else:
        tier = "steady"

    return last_7d, prev_7d, total_30d, growth_pct, daily_avg, tier


def _derive_severity_from_osv(vuln: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        raw_sev = str(db_spec.get("severity") or "").strip().upper()
        if raw_sev in ("CRITICAL", "HIGH", "MODERATE", "LOW"):
            return raw_sev, None
        if raw_sev == "MEDIUM":
            return "MODERATE", None

    cvss_vector: Optional[str] = None
    sev_list = vuln.get("severity")
    if isinstance(sev_list, list):
        for entry in sev_list:
            if isinstance(entry, dict):
                score_val = str(entry.get("score") or "").strip()
                if not score_val:
                    continue
                if score_val.startswith("CVSS:"):
                    cvss_vector = score_val
                    # Heuristic from CVSS v3 impact triples when numeric base score is omitted
                    if "/C:H/I:H/A:H" in score_val:
                        return "CRITICAL", cvss_vector
                    if ":H" in score_val:
                        return "HIGH", cvss_vector
                    if ":L" in score_val:
                        return "MODERATE", cvss_vector
                    return "LOW", cvss_vector
                try:
                    num = float(score_val)
                    if num >= 9.0:
                        return "CRITICAL", score_val
                    if num >= 7.0:
                        return "HIGH", score_val
                    if num >= 4.0:
                        return "MODERATE", score_val
                    if num > 0.0:
                        return "LOW", score_val
                except ValueError:
                    pass
    return "UNKNOWN", cvss_vector


def _extract_fixed_versions(vuln: Dict[str, Any]) -> List[str]:
    fixed: List[str] = []
    seen = set()
    affected = vuln.get("affected")
    if isinstance(affected, list):
        for aff in affected:
            if not isinstance(aff, dict):
                continue
            ranges = aff.get("ranges")
            if not isinstance(ranges, list):
                continue
            for rng in ranges:
                if not isinstance(rng, dict):
                    continue
                events = rng.get("events")
                if not isinstance(events, list):
                    continue
                for ev in events:
                    if isinstance(ev, dict) and ev.get("fixed"):
                        ver = str(ev["fixed"]).strip()
                        if ver and ver not in seen:
                            seen.add(ver)
                            fixed.append(ver)
    return fixed[:10]


def parse_vulnerabilities(
    osv_payload: Optional[Dict[str, Any]],
    pypi_vulns: Optional[Sequence[Dict[str, Any]]] = None,
) -> Tuple[List[VulnerabilitySummary], List[str], List[str], Dict[str, int]]:
    """Normalize and deduplicate OSV.dev + PyPI vulnerability records."""
    by_id: Dict[str, VulnerabilitySummary] = {}

    if isinstance(osv_payload, dict):
        for vuln in osv_payload.get("vulns") or []:
            if not isinstance(vuln, dict):
                continue
            osv_id = str(vuln.get("id") or "").strip()
            if not osv_id:
                continue
            aliases = [
                str(a).strip()
                for a in (vuln.get("aliases") or [])
                if isinstance(a, str) and a.strip()
            ]
            cve_ids = sorted({a for a in aliases if a.upper().startswith("CVE-")})
            if osv_id.upper().startswith("CVE-") and osv_id not in cve_ids:
                cve_ids.insert(0, osv_id)
            severity, cvss_vec = _derive_severity_from_osv(vuln)
            summary = scrub_pii(
                vuln.get("summary") or vuln.get("details") or "",
                max_len=240,
            )
            refs = vuln.get("references") or []
            ref_url = f"https://osv.dev/vulnerability/{urllib.parse.quote(osv_id)}"
            if isinstance(refs, list):
                for r in refs:
                    if isinstance(r, dict) and r.get("type") == "ADVISORY" and r.get("url"):
                        ref_url = str(r["url"]).strip()
                        break

            by_id[osv_id] = VulnerabilitySummary(
                osv_id=osv_id,
                cve_ids=cve_ids,
                severity=severity,
                cvss_vector=cvss_vec,
                summary=summary,
                fixed_versions=_extract_fixed_versions(vuln),
                published=vuln.get("published"),
                modified=vuln.get("modified"),
                reference_url=ref_url,
            )

    if pypi_vulns:
        for pv in pypi_vulns:
            if not isinstance(pv, dict):
                continue
            pv_id = str(pv.get("id") or "").strip()
            if not pv_id or pv_id in by_id:
                continue
            aliases = [
                str(a).strip()
                for a in (pv.get("aliases") or [])
                if isinstance(a, str) and a.strip()
            ]
            cve_ids = sorted({a for a in aliases if a.upper().startswith("CVE-")})
            by_id[pv_id] = VulnerabilitySummary(
                osv_id=pv_id,
                cve_ids=cve_ids,
                severity="UNKNOWN",
                cvss_vector=None,
                summary=scrub_pii(pv.get("summary") or pv.get("details") or "", max_len=240),
                fixed_versions=[
                    str(v).strip()
                    for v in (pv.get("fixed_in") or [])
                    if isinstance(v, str) and v.strip()
                ][:10],
                reference_url=str(pv.get("link") or f"https://osv.dev/vulnerability/{pv_id}"),
            )

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "LOW": 3, "UNKNOWN": 4}
    vulns_list = sorted(
        by_id.values(),
        key=lambda v: (severity_rank.get(v.severity, 9), v.osv_id),
    )

    severity_counts = {"critical": 0, "high": 0, "moderate": 0, "low": 0, "unknown": 0}
    all_cves: List[str] = []
    seen_cves = set()
    osv_ids: List[str] = []

    for v in vulns_list:
        osv_ids.append(v.osv_id)
        sev_key = v.severity.lower()
        if sev_key in severity_counts:
            severity_counts[sev_key] += 1
        else:
            severity_counts["unknown"] += 1
        for cve in v.cve_ids:
            if cve not in seen_cves:
                seen_cves.add(cve)
                all_cves.append(cve)

    return vulns_list, all_cves, osv_ids, severity_counts


def extract_npm_metadata_fields(
    target: PackageTarget,
    npm_meta: Dict[str, Any],
    now: datetime,
) -> Dict[str, Any]:
    """Normalize npm packument metadata for the target or latest version."""
    dist_tags = npm_meta.get("dist-tags") or {}
    latest_version = str(dist_tags.get("latest") or "").strip()
    versions = npm_meta.get("versions") or {}
    if not latest_version and isinstance(versions, dict) and versions:
        latest_version = list(versions.keys())[-1]

    analyzed_version = target.version or latest_version
    ver_meta = versions.get(analyzed_version, {}) if isinstance(versions, dict) else {}
    if not isinstance(ver_meta, dict):
        ver_meta = {}

    times = npm_meta.get("time") or {}
    release_dates: List[datetime] = []
    if isinstance(times, dict):
        for ver_key, ts_raw in times.items():
            if ver_key in ("created", "modified"):
                continue
            dt = parse_date_utc(ts_raw)
            if dt is not None:
                release_dates.append(dt)

    latest_dt = parse_date_utc(times.get(latest_version)) if isinstance(times, dict) else None
    if latest_dt is None and isinstance(times, dict):
        latest_dt = parse_date_utc(times.get("modified"))
    analyzed_dt = parse_date_utc(times.get(analyzed_version)) if isinstance(times, dict) else None

    days_since_latest: Optional[int] = None
    if latest_dt is not None:
        days_since_latest = max(0, int((now - latest_dt).total_seconds() // 86400))

    r90, r365 = compute_release_cadence(release_dates, now)

    raw_dep = ver_meta.get("deprecated")
    deprecated = bool(raw_dep)
    deprecation_notice = scrub_pii(str(raw_dep), max_len=200) if raw_dep else None

    maintainers = _extract_npm_maintainers(npm_meta, ver_meta)
    raw_license = _extract_license_string_from_npm(npm_meta, ver_meta)
    spdx, lic_cat, lic_status, lic_notes = classify_license(raw_license)

    deps = ver_meta.get("dependencies")
    deps_count = len(deps) if isinstance(deps, dict) else 0

    engines = ver_meta.get("engines")
    requires_runtime = None
    if isinstance(engines, dict) and engines.get("node"):
        requires_runtime = f"node {engines['node']}"

    pkg_name = str(npm_meta.get("name") or target.name).strip()
    repo_url = normalize_repo_url(ver_meta.get("repository") or npm_meta.get("repository"))
    homepage_url = str(ver_meta.get("homepage") or npm_meta.get("homepage") or "").strip()
    if not homepage_url.startswith("https://"):
        homepage_url = ""

    return {
        "package_name": pkg_name,
        "analyzed_version": analyzed_version,
        "latest_version": latest_version,
        "is_outdated": bool(latest_version and analyzed_version and analyzed_version != latest_version),
        "version_found": bool(analyzed_version and (not isinstance(versions, dict) or analyzed_version in versions)),
        "latest_release_date": format_utc_iso(latest_dt),
        "analyzed_release_date": format_utc_iso(analyzed_dt),
        "days_since_latest_release": days_since_latest,
        "releases_last_90d": r90,
        "releases_last_365d": r365,
        "total_versions_count": len(versions) if isinstance(versions, dict) else 0,
        "deprecated": deprecated,
        "deprecation_notice": deprecation_notice,
        "yanked": False,
        "maintainers": maintainers,
        "maintainers_count": len(maintainers),
        "has_org_ownership": pkg_name.startswith("@"),
        "license_spdx": spdx,
        "license_category": lic_cat,
        "license_compliance_status": lic_status,
        "license_notes": lic_notes,
        "dependencies_count": deps_count,
        "requires_runtime": requires_runtime,
        "repository_url": repo_url,
        "homepage_url": homepage_url,
        "registry_url": f"https://www.npmjs.com/package/{pkg_name}",
        "description": scrub_pii(ver_meta.get("description") or npm_meta.get("description") or "", max_len=240),
    }


def extract_pypi_metadata_fields(
    target: PackageTarget,
    pypi_meta: Dict[str, Any],
    now: datetime,
) -> Dict[str, Any]:
    """Normalize PyPI JSON API metadata for the target or latest version."""
    info = pypi_meta.get("info") or {}
    if not isinstance(info, dict):
        info = {}
    releases = pypi_meta.get("releases") or {}
    if not isinstance(releases, dict):
        releases = {}

    latest_version = str(info.get("version") or "").strip()
    analyzed_version = target.version or latest_version

    release_dates: List[datetime] = []
    latest_dt: Optional[datetime] = None
    analyzed_dt: Optional[datetime] = None
    yanked = bool(info.get("yanked", False))

    for ver_str, files in releases.items():
        if not isinstance(files, list) or not files:
            continue
        ver_dt: Optional[datetime] = None
        for fobj in files:
            if isinstance(fobj, dict):
                cand = parse_date_utc(fobj.get("upload_time_iso_8601") or fobj.get("upload_time"))
                if cand is not None and (ver_dt is None or cand < ver_dt):
                    ver_dt = cand
                if ver_str == analyzed_version and fobj.get("yanked"):
                    yanked = True
        if ver_dt is not None:
            release_dates.append(ver_dt)
            if ver_str == latest_version:
                latest_dt = ver_dt
            if ver_str == analyzed_version:
                analyzed_dt = ver_dt

    days_since_latest: Optional[int] = None
    if latest_dt is not None:
        days_since_latest = max(0, int((now - latest_dt).total_seconds() // 86400))

    r90, r365 = compute_release_cadence(release_dates, now)
    maintainers, has_org = _extract_pypi_maintainers(pypi_meta, info)

    raw_license = _extract_license_string_from_pypi(info)
    spdx, lic_cat, lic_status, lic_notes = classify_license(raw_license)

    requires_dist = info.get("requires_dist")
    # Count non-extra direct dependencies conservatively
    deps_count = 0
    if isinstance(requires_dist, list):
        for req_line in requires_dist:
            if isinstance(req_line, str) and "; extra ==" not in req_line:
                deps_count += 1

    project_urls = info.get("project_urls") or {}
    repo_candidate = ""
    if isinstance(project_urls, dict):
        for key in ("Source", "Source Code", "Repository", "GitHub", "Code", "Homepage"):
            if project_urls.get(key):
                repo_candidate = str(project_urls[key])
                break
    repo_url = normalize_repo_url(repo_candidate or info.get("home_page"))
    homepage_url = str(info.get("home_page") or info.get("project_url") or "").strip()
    if not homepage_url.startswith("https://"):
        homepage_url = ""

    pkg_name = str(info.get("name") or target.name).strip()
    requires_py = str(info.get("requires_python") or "").strip() or None

    return {
        "package_name": pkg_name,
        "analyzed_version": analyzed_version,
        "latest_version": latest_version,
        "is_outdated": bool(latest_version and analyzed_version and analyzed_version != latest_version),
        "version_found": bool(analyzed_version and (not releases or analyzed_version in releases or analyzed_version == latest_version)),
        "latest_release_date": format_utc_iso(latest_dt),
        "analyzed_release_date": format_utc_iso(analyzed_dt),
        "days_since_latest_release": days_since_latest,
        "releases_last_90d": r90,
        "releases_last_365d": r365,
        "total_versions_count": len(releases),
        "deprecated": False,
        "deprecation_notice": None,
        "yanked": yanked,
        "maintainers": maintainers,
        "maintainers_count": len(maintainers),
        "has_org_ownership": has_org,
        "license_spdx": spdx,
        "license_category": lic_cat,
        "license_compliance_status": lic_status,
        "license_notes": lic_notes,
        "dependencies_count": deps_count,
        "requires_runtime": f"python {requires_py}" if requires_py else None,
        "repository_url": repo_url,
        "homepage_url": homepage_url,
        "registry_url": f"https://pypi.org/project/{pkg_name}/",
        "description": scrub_pii(info.get("summary") or "", max_len=240),
        "pypi_vulns": pypi_meta.get("vulnerabilities") or [],
    }


def get_supported_registries_catalog() -> List[Dict[str, Any]]:
    """Static metadata catalog of official public APIs used by Package Supply Chain Intel."""
    return [
        {
            "source_id": "npm_registry",
            "name": SOURCE_LABELS["npm_registry"],
            "endpoint": f"{NPM_REGISTRY_BASE}/{{package}}",
            "auth_required": False,
            "ecosystem": "npm",
            "provides": [
                "latest dist-tag and version timestamps",
                "deprecation flags",
                "maintainer handles (emails stripped)",
                "SPDX license & direct dependencies count",
            ],
            "zero_pii_policy": "Maintainer email fields are strictly excluded.",
        },
        {
            "source_id": "npm_downloads",
            "name": SOURCE_LABELS["npm_downloads"],
            "endpoint": f"{NPM_DOWNLOADS_BASE}/{{package}}",
            "auth_required": False,
            "ecosystem": "npm",
            "provides": [
                "30-day daily download series",
                "7d vs prior-7d download growth velocity (%)",
                "momentum tier classification",
            ],
            "zero_pii_policy": "Aggregate package download counts only.",
        },
        {
            "source_id": "pypi_json",
            "name": SOURCE_LABELS["pypi_json"],
            "endpoint": f"{PYPI_JSON_BASE}/{{package}}/json",
            "auth_required": False,
            "ecosystem": "PyPI",
            "provides": [
                "latest version & upload timestamps",
                "yanked flags and release cadence",
                "PyPI ownership roles / maintainer handles (emails stripped)",
                "PEP 639 license_expression & classifiers",
            ],
            "zero_pii_policy": "author_email and maintainer_email fields are strictly excluded.",
        },
        {
            "source_id": "osv_api",
            "name": SOURCE_LABELS["osv_api"],
            "endpoint": OSV_QUERY_URL,
            "auth_required": False,
            "ecosystem": "npm & PyPI",
            "provides": [
                "Active CVE, GHSA, and PYSEC advisories per package/version",
                "Severity & CVSS vectors",
                "Fixed version remediation targets",
            ],
            "zero_pii_policy": "Public security advisory data only (CC-BY 4.0).",
        },
    ]
