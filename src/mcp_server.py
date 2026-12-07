"""JSON-RPC 2.0 stdio Model Context Protocol (MCP) Server for Package Supply Chain Intel."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, IO, List, Mapping, Optional

from src import __version__
from src.engine import RadarEngine
from src.models import RadarConfig
from src.sources import get_supported_registries_catalog

MCP_PROTOCOL_VERSION: str = "2024-11-05"
PACKAGE_ROOT: Path = Path(__file__).resolve().parent.parent


def _load_pricing_plan() -> Dict[str, Any]:
    plan_path = PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json"
    if plan_path.is_file():
        return json.loads(plan_path.read_text(encoding="utf-8"))
    return {"pricingModel": "PAY_PER_EVENT", "events": []}


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "audit_package_supply_chain",
        "description": (
            "Audit npm and PyPI packages against official registry JSON APIs, npm download "
            "velocity, and OSV.dev CVE advisories to return unified 0-100 health scores, "
            "freshness tiers, maintainer bus-factor, and SPDX license compliance."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Packages to audit (e.g., ['npm:lodash@4.17.20', 'pypi:fastapi', "
                        "'npm:@modelcontextprotocol/sdk'])."
                    ),
                },
                "npm_packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional npm-only package specs.",
                },
                "pypi_packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional PyPI-only package specs.",
                },
                "default_ecosystem": {
                    "type": "string",
                    "enum": ["npm", "pypi"],
                    "default": "npm",
                },
                "include_osv": {"type": "boolean", "default": True},
                "include_downloads": {"type": "boolean", "default": True},
                "only_vulnerable": {"type": "boolean", "default": False},
                "sort_by": {
                    "type": "string",
                    "enum": ["health_asc", "health_desc", "cves_desc", "downloads_desc"],
                    "default": "health_asc",
                },
                "max_output_items": {"type": "integer", "default": 25},
                "max_budget_usd": {
                    "type": "number",
                    "description": "Optional finite PPE budget cap in USD.",
                },
            },
        },
    },
    {
        "name": "get_package_health_brief",
        "description": (
            "Generate an executive Markdown PACKAGE_HEALTH_BRIEF.md report summarizing "
            "package health scores (0-100), OSV CVE vulnerabilities, fixed versions, "
            "npm download momentum, maintainer bus-factor, and license compliance."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "packages": {"type": "array", "items": {"type": "string"}},
                "npm_packages": {"type": "array", "items": {"type": "string"}},
                "pypi_packages": {"type": "array", "items": {"type": "string"}},
                "default_ecosystem": {"type": "string", "enum": ["npm", "pypi"], "default": "npm"},
                "include_osv": {"type": "boolean", "default": True},
                "include_downloads": {"type": "boolean", "default": True},
                "only_vulnerable": {"type": "boolean", "default": False},
                "max_output_items": {"type": "integer", "default": 25},
            },
        },
    },
    {
        "name": "list_supported_registries",
        "description": (
            "List official free public JSON APIs used by Package Supply Chain Intel "
            "(registry.npmjs.org, api.npmjs.org, pypi.org, api.osv.dev) and Zero-PII policy."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


RESOURCE_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "uri": "package-intel://sources",
        "name": "Supported Package Registries & OSV Catalog",
        "description": "Official public JSON API endpoints and Zero-PII compliance policy.",
        "mimeType": "application/json",
    },
    {
        "uri": "package-intel://pricing",
        "name": "Pay-Per-Event Pricing Plan",
        "description": "Apify Pay-Per-Event (PPE) event definitions and USD rates.",
        "mimeType": "application/json",
    },
]


class PackageIntelMcpServer:
    """Stateless JSON-RPC 2.0 MCP server wrapping RadarEngine."""

    def __init__(self, engine: Optional[RadarEngine] = None) -> None:
        self._engine = engine or RadarEngine()

    def handle_request(self, request: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single JSON-RPC 2.0 request object and return a response dict (or None for notifications)."""
        if not isinstance(request, Mapping):
            return self._error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") if isinstance(request.get("params"), Mapping) else {}

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method.")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "package-supply-chain-intel-mcp",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        if method == "resources/list":
            return self._result(req_id, {"resources": RESOURCE_DEFINITIONS})

        if method == "resources/read":
            return self._handle_resource_read(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            return self._error(req_id, -32602, "Tool arguments must be a JSON object.")

        if tool_name == "list_supported_registries":
            payload = {"sources": get_supported_registries_catalog()}
            return self._result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, indent=2, ensure_ascii=True),
                        }
                    ],
                    "structuredContent": payload,
                    "isError": False,
                },
            )

        if tool_name in ("audit_package_supply_chain", "get_package_health_brief"):
            try:
                config = RadarConfig.from_input(arguments)
            except ValueError as exc:
                return self._error(req_id, -32602, f"Invalid package specification: {exc}")

            result = self._engine.run(config)
            if tool_name == "audit_package_supply_chain":
                summary = result.to_summary_dict()
                return self._result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(summary, indent=2, ensure_ascii=True),
                            }
                        ],
                        "structuredContent": summary,
                        "isError": False,
                    },
                )

            return self._result(
                req_id,
                {
                    "content": [{"type": "text", "text": result.markdown_brief}],
                    "structuredContent": {
                        "run_timestamp": result.run_timestamp,
                        "total_returned": result.total_returned,
                        "vulnerable_packages_count": result.vulnerable_packages_count,
                        "billing": result.billing,
                        "markdown_brief": result.markdown_brief,
                    },
                    "isError": False,
                },
            )

        return self._error(req_id, -32602, f"Unknown tool: {tool_name}")

    def _handle_resource_read(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        uri = str(params.get("uri") or "").strip()
        if uri == "package-intel://sources":
            text = json.dumps(get_supported_registries_catalog(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {
                    "contents": [
                        {"uri": uri, "mimeType": "application/json", "text": text}
                    ]
                },
            )
        if uri == "package-intel://pricing":
            text = json.dumps(_load_pricing_plan(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {
                    "contents": [
                        {"uri": uri, "mimeType": "application/json", "text": text}
                    ]
                },
            )
        return self._error(req_id, -32602, f"Unknown resource URI: {uri}")

    def serve_stdio(
        self,
        stdin: Optional[IO[str]] = None,
        stdout: Optional[IO[str]] = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 MCP traffic over stdio."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(resp, ensure_ascii=True) + "\n")
                out_stream.flush()
                continue

            response = self.handle_request(request)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=True) + "\n")
                out_stream.flush()

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }


def run_mcp_stdio(engine: Optional[RadarEngine] = None) -> int:
    server = PackageIntelMcpServer(engine=engine)
    server.serve_stdio()
    return 0
