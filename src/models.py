"""Data models, package spec parser, and input normalization for Package Supply Chain Intel."""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

SUPPORTED_ECOSYSTEMS: Tuple[str, ...] = ("npm", "PyPI")
SUPPORTED_SORT_MODES: Tuple[str, ...] = (
    "health_asc",
    "health_desc",
    "cves_desc",
    "downloads_desc",
)

SOURCE_LABELS: Dict[str, str] = {
    "npm_registry": "npm Official Registry (registry.npmjs.org)",
    "npm_downloads": "npm Downloads Statistics (api.npmjs.org)",
    "pypi_json": "PyPI Official JSON API (pypi.org)",
    "osv_api": "OSV.dev Vulnerability Database (api.osv.dev)",
}

DEFAULT_PACKAGES: Tuple[str, ...] = (
    "npm:@modelcontextprotocol/sdk",
    "npm:express",
    "pypi:fastapi",
    "pypi:pydantic",
)

_PYPI_NORM_RE = re.compile(r"[-_.]+")
_PKG_NAME_RE = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9.+_-]{1,80}$")


def normalize_ecosystem(raw: str) -> str:
    lowered = raw.strip().lower()
    if lowered in ("npm", "node", "nodejs", "js"):
        return "npm"
    if lowered in ("pypi", "py", "python", "pip"):
        return "PyPI"
    raise ValueError(f"Unsupported package ecosystem: '{raw}'. Expected 'npm' or 'pypi'.")


def canonicalize_package_name(ecosystem: str, name: str) -> str:
    cleaned = name.strip()
    if ecosystem == "PyPI":
        return _PYPI_NORM_RE.sub("-", cleaned).lower()
    return cleaned.lower()


def _parse_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on"):
        return True
    if text in ("0", "false", "no", "n", "off"):
        return False
    return default


def _clamp_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def parse_optional_budget_usd(value: Any) -> Optional[float]:
    """Parse an optional budget limit in USD safely.

    Returns ``None`` when unlimited, empty, non-finite (e.g., ``float('inf')``
    from Apify Unlimited budget runs), or non-positive.
    """
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or parsed <= 0.0:
        return None
    return parsed


@dataclass(frozen=True)
class PackageTarget:
    """Normalized target package (ecosystem, name, optional pinned version)."""

    ecosystem: str  # "npm" or "PyPI"
    name: str
    version: Optional[str] = None

    @property
    def canonical_key(self) -> Tuple[str, str, str]:
        return (
            self.ecosystem.lower(),
            canonicalize_package_name(self.ecosystem, self.name),
            (self.version or "").strip(),
        )

    @property
    def display_spec(self) -> str:
        prefix = "npm" if self.ecosystem == "npm" else "pypi"
        if self.version:
            sep = "@" if self.ecosystem == "npm" else "=="
            return f"{prefix}:{self.name}{sep}{self.version}"
        return f"{prefix}:{self.name}"


def parse_package_spec(
    raw: Any,
    default_ecosystem: str = "npm",
) -> Optional[PackageTarget]:
    """Parse a string or dict package specification into a validated PackageTarget."""
    default_eco = normalize_ecosystem(default_ecosystem)

    if isinstance(raw, Mapping):
        raw_name = str(raw.get("name") or raw.get("package") or "").strip()
        if not raw_name:
            return None
        eco_val = raw.get("ecosystem")
        ecosystem = normalize_ecosystem(str(eco_val)) if eco_val else default_eco
        ver_val = raw.get("version")
        version = str(ver_val).strip() if ver_val is not None and str(ver_val).strip() else None
        if not _PKG_NAME_RE.match(raw_name):
            raise ValueError(f"Invalid package name: '{raw_name}'")
        if version is not None and not _VERSION_RE.match(version):
            raise ValueError(f"Invalid package version: '{version}'")
        return PackageTarget(ecosystem=ecosystem, name=raw_name, version=version)

    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None

    ecosystem = default_eco
    rest = text
    if ":" in text:
        prefix, candidate = text.split(":", 1)
        if prefix.strip().lower() in ("npm", "node", "nodejs", "js", "pypi", "py", "python", "pip"):
            ecosystem = normalize_ecosystem(prefix)
            rest = candidate.strip()

    if not rest:
        return None

    name = rest
    version: Optional[str] = None

    if "==" in rest:
        name, version = rest.split("==", 1)
    elif rest.startswith("@"):
        # Scoped npm package: @scope/pkg or @scope/pkg@1.2.3
        slash_idx = rest.find("/")
        if slash_idx == -1:
            raise ValueError(f"Invalid scoped npm package name: '{rest}'")
        after_slash = rest[slash_idx + 1 :]
        if "@" in after_slash:
            pkg_part, version = after_slash.split("@", 1)
            name = rest[: slash_idx + 1] + pkg_part
        else:
            name = rest
    elif "@" in rest:
        name, version = rest.split("@", 1)

    name = name.strip()
    version = version.strip() if version and version.strip() else None

    if not _PKG_NAME_RE.match(name):
        raise ValueError(f"Invalid package name: '{name}'")
    if ecosystem == "PyPI" and name.startswith("@"):
        raise ValueError(f"PyPI package names cannot be npm-scoped: '{name}'")
    if version is not None and not _VERSION_RE.match(version):
        raise ValueError(f"Invalid package version: '{version}'")

    return PackageTarget(ecosystem=ecosystem, name=name, version=version)


def _split_raw_items(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return []


@dataclass(frozen=True)
class RadarConfig:
    """Normalized execution configuration for a Package Supply Chain Intel audit."""

    targets: Tuple[PackageTarget, ...]
    default_ecosystem: str = "npm"
    include_osv: bool = True
    include_downloads: bool = True
    only_vulnerable: bool = False
    sort_by: str = "health_asc"
    max_output_items: int = 25
    max_budget_usd: Optional[float] = None
    timeout_seconds: float = 20.0

    @classmethod
    def from_input(
        cls,
        raw: Optional[Mapping[str, Any]] = None,
        env_max_charge_usd: Optional[str] = None,
    ) -> "RadarConfig":
        """Build a validated RadarConfig from Apify camelCase or CLI snake_case dict."""
        data: Mapping[str, Any] = raw or {}

        raw_default_eco = str(
            data.get("defaultEcosystem", data.get("default_ecosystem", "npm")) or "npm"
        ).strip()
        try:
            default_ecosystem = normalize_ecosystem(raw_default_eco)
        except ValueError:
            default_ecosystem = "npm"

        parsed_targets: List[PackageTarget] = []
        seen_keys = set()

        def _append_targets(items: Iterable[Any], eco: str) -> None:
            for item in items:
                target = parse_package_spec(item, default_ecosystem=eco)
                if target is None:
                    continue
                key = target.canonical_key
                if key not in seen_keys:
                    seen_keys.add(key)
                    parsed_targets.append(target)

        has_explicit_input = any(
            k in data and data.get(k) not in (None, "", [])
            for k in ("packages", "npmPackages", "npm_packages", "pypiPackages", "pypi_packages")
        )

        if has_explicit_input:
            _append_targets(_split_raw_items(data.get("packages")), default_ecosystem)
            _append_targets(
                _split_raw_items(data.get("npmPackages", data.get("npm_packages"))),
                "npm",
            )
            _append_targets(
                _split_raw_items(data.get("pypiPackages", data.get("pypi_packages"))),
                "PyPI",
            )
        else:
            _append_targets(DEFAULT_PACKAGES, default_ecosystem)

        include_osv = _parse_bool(data.get("includeOsv", data.get("include_osv")), True)
        include_downloads = _parse_bool(
            data.get("includeDownloads", data.get("include_downloads")), True
        )
        only_vulnerable = _parse_bool(
            data.get("onlyVulnerable", data.get("only_vulnerable")), False
        )

        raw_sort = str(data.get("sortBy", data.get("sort_by", "health_asc")) or "health_asc").strip().lower()
        sort_by = raw_sort if raw_sort in SUPPORTED_SORT_MODES else "health_asc"

        max_output_items = _clamp_int(
            data.get("maxOutputItems", data.get("max_output_items", 25)),
            default=25,
            minimum=1,
            maximum=200,
        )

        explicit_usd = parse_optional_budget_usd(
            data.get("maxBudgetUsd", data.get("max_budget_usd"))
        )
        if explicit_usd is None:
            raw_cents = data.get("maxBudgetCents", data.get("max_budget_cents"))
            try:
                cents_val = int(raw_cents) if raw_cents is not None else 0
            except (TypeError, ValueError):
                cents_val = 0
            if cents_val > 0:
                explicit_usd = cents_val / 100.0

        env_usd = parse_optional_budget_usd(env_max_charge_usd)
        if explicit_usd is not None and env_usd is not None:
            max_budget_usd: Optional[float] = min(explicit_usd, env_usd)
        elif explicit_usd is not None:
            max_budget_usd = explicit_usd
        else:
            max_budget_usd = env_usd

        raw_timeout = data.get("timeoutSeconds", data.get("timeout_seconds", 20.0))
        try:
            timeout_seconds = float(raw_timeout)
            if not math.isfinite(timeout_seconds):
                timeout_seconds = 20.0
        except (TypeError, ValueError):
            timeout_seconds = 20.0
        timeout_seconds = max(3.0, min(60.0, timeout_seconds))

        return cls(
            targets=tuple(parsed_targets),
            default_ecosystem=default_ecosystem,
            include_osv=include_osv,
            include_downloads=include_downloads,
            only_vulnerable=only_vulnerable,
            sort_by=sort_by,
            max_output_items=max_output_items,
            max_budget_usd=max_budget_usd,
            timeout_seconds=timeout_seconds,
        )


@dataclass
class VulnerabilitySummary:
    """Normalized OSV / PyPI vulnerability advisory summary."""

    osv_id: str
    cve_ids: List[str] = field(default_factory=list)
    severity: str = "UNKNOWN"
    cvss_vector: Optional[str] = None
    summary: str = ""
    fixed_versions: List[str] = field(default_factory=list)
    published: Optional[str] = None
    modified: Optional[str] = None
    reference_url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PackageHealthReport:
    """Unified npm / PyPI package supply-chain health & compliance report."""

    ecosystem: str
    package_name: str
    analyzed_version: str
    latest_version: str
    is_outdated: bool = False
    status: str = "ok"
    error: Optional[str] = None

    # Health scoring (0-100)
    health_score: float = 0.0
    health_grade: str = "F"
    health_status: str = "critical"
    score_breakdown: Dict[str, float] = field(default_factory=dict)
    risk_flags: List[str] = field(default_factory=list)

    # Version freshness & release cadence
    latest_release_date: Optional[str] = None
    analyzed_release_date: Optional[str] = None
    days_since_latest_release: Optional[int] = None
    freshness_tier: str = "unknown"
    releases_last_90d: int = 0
    releases_last_365d: int = 0
    total_versions_count: int = 0
    deprecated: bool = False
    deprecation_notice: Optional[str] = None
    yanked: bool = False

    # Download velocity (npm via api.npmjs.org; PyPI omits public counts in official JSON API)
    downloads_last_7d: Optional[int] = None
    downloads_prev_7d: Optional[int] = None
    downloads_last_30d: Optional[int] = None
    downloads_growth_7d_pct: Optional[float] = None
    daily_avg_downloads: Optional[float] = None
    momentum_tier: str = "unavailable"
    downloads_source_note: str = ""

    # OSV / CVE security posture
    active_vuln_count: int = 0
    known_cve_count: int = 0
    cve_ids: List[str] = field(default_factory=list)
    osv_ids: List[str] = field(default_factory=list)
    severity_counts: Dict[str, int] = field(default_factory=dict)
    vulnerabilities: List[VulnerabilitySummary] = field(default_factory=list)

    # Maintainer & license compliance (Zero-PII: handles/orgs only, zero emails)
    maintainers_count: int = 0
    maintainers: List[str] = field(default_factory=list)
    bus_factor_risk: str = "unknown"
    has_org_ownership: bool = False
    license_spdx: str = "UNKNOWN"
    license_category: str = "unknown"
    license_compliance_status: str = "blocked_or_missing"
    license_notes: str = ""
    dependencies_count: int = 0
    requires_runtime: Optional[str] = None
    repository_url: str = ""
    homepage_url: str = ""
    registry_url: str = ""
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["vulnerabilities"] = [v.to_dict() for v in self.vulnerabilities]
        return data


@dataclass
class SourceExecutionStat:
    """Per-API source execution telemetry."""

    source: str
    source_name: str
    status: str
    requests_made: int = 0
    packages_processed: int = 0
    errors_count: int = 0
    last_error: Optional[str] = None
    duration_ms: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RadarRunResult:
    """Complete output of a Package Supply Chain Health & OSV Intel run."""

    run_timestamp: str
    query_summary: Dict[str, Any]
    total_requested: int
    total_audited: int
    total_returned: int
    vulnerable_packages_count: int
    budget_stopped: bool
    source_stats: List[SourceExecutionStat]
    billing: Dict[str, Any]
    packages: List[PackageHealthReport]
    markdown_brief: str

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "run_timestamp": self.run_timestamp,
            "query_summary": self.query_summary,
            "total_requested": self.total_requested,
            "total_audited": self.total_audited,
            "total_returned": self.total_returned,
            "vulnerable_packages_count": self.vulnerable_packages_count,
            "budget_stopped": self.budget_stopped,
            "source_stats": [s.to_dict() for s in self.source_stats],
            "billing": self.billing,
            "packages": [p.to_dict() for p in self.packages],
        }
