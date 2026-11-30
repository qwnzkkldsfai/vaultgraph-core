"""Zero-Dependency Stdio MCP Server (`2024-11-05`) for vaultgraph-core."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from vaultgraph_core import __version__
from vaultgraph_core.license_guard import audit_directory
from vaultgraph_core.sample_store import SampleGraphStore

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "vg_query",
        "description": "Query the local VaultGraph Core sample Knowledge Graph + RRF retriever.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "top_k": {"type": "integer", "default": 5, "minimum": 1, "maximum": 20},
                "mode": {"type": "string", "enum": ["hybrid", "baseline"], "default": "hybrid"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "vg_graph_neighbors",
        "description": "Inspect 1-hop cross-control graph neighbors in the loaded sample corpus.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity": {"type": "string"},
                "limit": {"type": "integer", "default": 20, "minimum": 1, "maximum": 50},
            },
            "required": ["entity"],
        },
    },
    {
        "name": "vg_license_audit",
        "description": "Scan a project directory for AGPL / GPL / CC-BY-NC-SA dependency contamination.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
            },
        },
    },
]


def handle_mcp_request(request: dict[str, Any], store: SampleGraphStore) -> dict[str, Any] | None:
    req_id = request.get("id")
    method = str(request.get("method") or "")
    params = request.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "vaultgraph-core", "version": __version__},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS_SPEC}}

    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        if name == "vg_query":
            hits = store.query(
                str(args.get("query", "")),
                top_k=int(args.get("top_k", 5)),
                mode=str(args.get("mode", "hybrid")),
            )
            payload = [
                {
                    "section_id": h.section_id,
                    "title": h.title,
                    "framework": h.framework,
                    "score": h.score,
                    "text": h.text,
                    "matched_entities": h.matched_entities,
                }
                for h in hits
            ]
        elif name == "vg_graph_neighbors":
            payload = store.graph_neighbors(
                str(args.get("entity", "")),
                limit=int(args.get("limit", 20)),
            )
        elif name == "vg_license_audit":
            target = Path(str(args.get("target") or Path(__file__).resolve().parents[2]))
            if not target.exists():
                target = Path(__file__).resolve().parent
            payload = audit_directory(target, check_installed=False).to_dict()
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]},
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_mcp_stdio_server(
    store: SampleGraphStore,
    *,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
) -> int:
    store.load()
    for line in stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            stdout.write(json.dumps(err) + "\n")
            stdout.flush()
            continue
        resp = handle_mcp_request(req, store)
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
    return 0
