"""Apify Actor and local CLI entrypoint for npm & PyPI Supply Chain Health & OSV Intel."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from src.engine import RadarEngine
from src.mcp_server import run_mcp_stdio
from src.models import RadarConfig, SUPPORTED_SORT_MODES


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="package-supply-chain-intel-mcp",
        description=(
            "Audit npm and PyPI packages via official registry JSON APIs, npm downloads, "
            "and OSV.dev vulnerabilities for 0-100 health scoring and compliance."
        ),
    )
    parser.add_argument(
        "--packages",
        type=str,
        default=None,
        help="Comma-separated package specs (e.g., npm:lodash@4.17.20,pypi:fastapi).",
    )
    parser.add_argument(
        "--npm-packages",
        type=str,
        default=None,
        help="Comma-separated npm packages (e.g., express,@modelcontextprotocol/sdk).",
    )
    parser.add_argument(
        "--pypi-packages",
        type=str,
        default=None,
        help="Comma-separated PyPI packages (e.g., fastapi,pydantic).",
    )
    parser.add_argument(
        "--default-ecosystem",
        choices=("npm", "pypi"),
        default="npm",
        help="Default ecosystem for unprefixed names in --packages.",
    )
    parser.add_argument(
        "--no-osv",
        action="store_true",
        help="Skip api.osv.dev vulnerability lookups.",
    )
    parser.add_argument(
        "--no-downloads",
        action="store_true",
        help="Skip api.npmjs.org download growth lookups.",
    )
    parser.add_argument(
        "--only-vulnerable",
        action="store_true",
        help="Only emit packages with active OSV/CVE vulnerabilities.",
    )
    parser.add_argument(
        "--sort-by",
        choices=SUPPORTED_SORT_MODES,
        default="health_asc",
        help="Sort order for returned package reports.",
    )
    parser.add_argument(
        "--max-output-items",
        type=int,
        default=25,
        help="Max audited package reports to emit (1-200).",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=float,
        default=None,
        help="Optional finite PPE budget cap in USD.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Stdout format for local CLI execution.",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional file path to write the full JSON audit report.",
    )
    parser.add_argument(
        "--output-md",
        type=str,
        default=None,
        help="Optional file path to write PACKAGE_HEALTH_BRIEF.md.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Run as a JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.",
    )
    return parser


def _config_from_cli_args(args: argparse.Namespace) -> RadarConfig:
    raw: Dict[str, Any] = {
        "default_ecosystem": args.default_ecosystem,
        "include_osv": not args.no_osv,
        "include_downloads": not args.no_downloads,
        "only_vulnerable": args.only_vulnerable,
        "sort_by": args.sort_by,
        "max_output_items": args.max_output_items,
    }
    if args.packages is not None:
        raw["packages"] = args.packages
    if args.npm_packages is not None:
        raw["npm_packages"] = args.npm_packages
    if args.pypi_packages is not None:
        raw["pypi_packages"] = args.pypi_packages
    if args.max_budget_usd is not None:
        raw["max_budget_usd"] = args.max_budget_usd

    return RadarConfig.from_input(
        raw,
        env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
    )


def run_cli(
    argv: Optional[Sequence[str]] = None,
    engine: Optional[RadarEngine] = None,
) -> int:
    """Execute the standalone CLI or MCP stdio server."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio(engine=engine)

    config = _config_from_cli_args(args)
    active_engine = engine or RadarEngine()
    result = active_engine.run(config)
    summary = result.to_summary_dict()

    if args.output_json:
        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(summary, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if args.output_md:
        out_md = Path(args.output_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(result.markdown_brief, encoding="utf-8")

    if args.format == "markdown":
        sys.stdout.write(result.markdown_brief)
    else:
        sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


async def run_apify_actor() -> None:
    """Run inside the Apify platform runtime with PPE charging and Dataset/KV outputs."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        raw_input = await Actor.get_input() or {}
        config = RadarConfig.from_input(
            raw_input,
            env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
        )
        engine = RadarEngine()
        result = await asyncio.to_thread(engine.run, config)

        charge_fn = getattr(Actor, "charge", None)
        if callable(charge_fn):
            for event_name, count in result.billing.get("events", {}).items():
                if count > 0:
                    try:
                        await charge_fn(event_name=event_name, count=int(count))
                    except Exception as exc:  # pragma: no cover - platform SDK fallback
                        Actor.log.warning(
                            f"PPE charge warning for {event_name} x{count}: {exc}"
                        )

        if result.packages:
            await Actor.push_data([p.to_dict() for p in result.packages])

        await Actor.set_value("OUTPUT", result.to_summary_dict())
        await Actor.set_value(
            "PACKAGE_HEALTH_BRIEF.md",
            result.markdown_brief,
            content_type="text/markdown",
        )
        Actor.log.info(
            f"Completed Package Supply Chain Intel run: audited={result.total_audited}, "
            f"returned={result.total_returned}, vulnerable={result.vulnerable_packages_count}, "
            f"total_usd={result.billing.get('total_usd')}"
        )


def _should_use_apify_runtime(argv: Sequence[str]) -> bool:
    if argv:
        return False
    if os.environ.get("APIFY_IS_AT_HOME", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
    except ImportError:
        return False
    return bool(os.environ.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _should_use_apify_runtime(effective_argv):
        asyncio.run(run_apify_actor())
        return 0
    return run_cli(effective_argv)


if __name__ == "__main__":
    raise SystemExit(main())
