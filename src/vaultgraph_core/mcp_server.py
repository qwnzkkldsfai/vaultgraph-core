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
        "description": (
            "Search the local air-gapped VaultGraph Core sample compliance Knowledge Graph using either "
            "hybrid 1-hop graph expansion + Reciprocal Rank Fusion (mode='hybrid') or keyword-only "
            "retrieval (mode='baseline'). Read-only, deterministic, and uses zero external API calls."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Natural-language compliance question or control/weakness ID (e.g. 'NIST SI-10 SQL injection CWE-89').",
                },
                "top_k": {
                    "type": "integer",
                    "description": "Maximum number of ranked control sections to return (1 to 20).",
                    "default": 5,
                    "minimum": 1,
                    "maximum": 20,
                },
                "mode": {
                    "type": "string",
                    "description": "Retrieval strategy: 'hybrid' enables 1-hop knowledge-graph entity expansion + RRF; 'baseline' runs pure keyword scoring.",
                    "enum": ["hybrid", "baseline"],
                    "default": "hybrid",
                },
            },
            "required": ["query"],
        },
        "annotations": {
            "title": "Query Sample GraphRAG Retriever",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "vg_graph_neighbors",
        "description": (
            "Inspect 1-hop cross-framework entity relationships (such as CWE-89, SAMPLE-LLM:LLM04, "
            "or SAMPLE-AIACT:Art-14) in the loaded local sample knowledge graph without modifying files."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "entity": {
                    "type": "string",
                    "description": "Entity identifier or canonical control code whose 1-hop graph neighbors should be returned.",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of adjacent neighbor entities/sections to return (1 to 50).",
                    "default": 20,
                    "minimum": 1,
                    "maximum": 50,
                },
            },
            "required": ["entity"],
        },
        "annotations": {
            "title": "Inspect 1-Hop Control Graph Neighbors",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "vg_license_audit",
        "description": (
            "Statically audit a local project directory (Python AST imports, pyproject.toml, and "
            "requirements.txt) for copyleft or non-commercial dependency traps including AGPL-3.0, "
            "GPL, SSPL, and CC-BY-NC-SA-4.0. Performs read-only filesystem inspection only."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Optional local directory path to scan. Defaults to the current project or workspace root when omitted.",
                },
            },
        },
        "annotations": {
            "title": "Run Clean-Room License Quarantine Audit",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


MAX_MCP_CONTENT_LENGTH = 4 * 1024 * 1024  # 4 MiB


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _parse_bounded_int(value: Any, *, default: int, minimum: int, maximum: int, name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Parameter '{name}' must be an integer between {minimum} and {maximum}.")
    if value < minimum or value > maximum:
        raise ValueError(f"Parameter '{name}' must be between {minimum} and {maximum}; got {value}.")
    return value


def handle_mcp_request(request: Any, store: SampleGraphStore) -> dict[str, Any] | None:
    if not isinstance(request, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: JSON-RPC payload must be an object.")
    req_id = request.get("id")
    method = request.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing string 'method'.")
    params = request.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32602, "Invalid params: 'params' must be an object.")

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
        args = params.get("arguments")
        if args is None:
            args = {}
        elif not isinstance(args, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object.")

        if name == "vg_query":
            unknown_keys = sorted(set(args) - {"query", "top_k", "mode"})
            if unknown_keys:
                return _jsonrpc_error(req_id, -32602, f"Invalid params: unexpected argument(s) {', '.join(unknown_keys)}.")
            if "query" not in args:
                return _jsonrpc_error(req_id, -32602, "Invalid params: missing required parameter 'query'.")
            q_raw = args["query"]
            if not isinstance(q_raw, str):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'query' must be a string.")
            try:
                top_k = _parse_bounded_int(
                    args.get("top_k"), default=5, minimum=1, maximum=20, name="top_k"
                )
            except ValueError as exc:
                return _jsonrpc_error(req_id, -32602, str(exc))
            mode = str(args.get("mode", "hybrid"))
            if mode not in {"hybrid", "baseline"}:
                return _jsonrpc_error(req_id, -32602, f"Invalid params: unsupported mode '{mode}'.")
            hits = store.query(q_raw, top_k=top_k, mode=mode)
            payload: Any = [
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
            unknown_keys = sorted(set(args) - {"entity", "limit"})
            if unknown_keys:
                return _jsonrpc_error(req_id, -32602, f"Invalid params: unexpected argument(s) {', '.join(unknown_keys)}.")
            if "entity" not in args:
                return _jsonrpc_error(req_id, -32602, "Invalid params: missing required parameter 'entity'.")
            ent_raw = args["entity"]
            if not isinstance(ent_raw, str):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'entity' must be a string.")
            try:
                limit = _parse_bounded_int(
                    args.get("limit"), default=20, minimum=1, maximum=50, name="limit"
                )
            except ValueError as exc:
                return _jsonrpc_error(req_id, -32602, str(exc))
            payload = store.graph_neighbors(ent_raw, limit=limit)
        elif name == "vg_license_audit":
            unknown_keys = sorted(set(args) - {"target"})
            if unknown_keys:
                return _jsonrpc_error(req_id, -32602, f"Invalid params: unexpected argument(s) {', '.join(unknown_keys)}.")
            raw_target = args.get("target")
            if raw_target is not None:
                if not isinstance(raw_target, str) or not raw_target.strip():
                    return _jsonrpc_error(req_id, -32602, "Invalid params: 'target' must be a non-empty path.")
                target = Path(raw_target.strip())
                if not target.is_dir():
                    return _jsonrpc_error(req_id, -32602, f"Invalid params: target directory not found: {raw_target}")
            else:
                cwd = Path.cwd()
                repo_cand = Path(__file__).resolve().parents[2]
                if (cwd / "pyproject.toml").is_file() or (cwd / "requirements.txt").is_file():
                    target = cwd
                elif (repo_cand / "pyproject.toml").is_file():
                    target = repo_cand
                else:
                    target = cwd
            payload = audit_directory(target, check_installed=False).to_dict()
        else:
            return _jsonrpc_error(req_id, -32601, f"Unknown tool: {name}")

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]},
        }

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def _write_framed_message(stdout: TextIO, msg: dict[str, Any], use_lsp: bool) -> None:
    body = json.dumps(msg, ensure_ascii=True)
    if use_lsp:
        body_bytes = body.encode("utf-8")
        stdout.write(f"Content-Length: {len(body_bytes)}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{body}")
    else:
        stdout.write(body + "\n")
    stdout.flush()


def _read_exact_chars_or_eof(stdin: TextIO, length: int) -> str:
    # Read character-counted or UTF-8 frame cleanly from TextIO
    buf: list[str] = []
    byte_count = 0
    while byte_count < length:
        ch = stdin.read(1)
        if not ch:
            break
        buf.append(ch)
        byte_count += len(ch.encode("utf-8"))
    return "".join(buf)


def run_mcp_stdio_server(
    store: SampleGraphStore,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    if stdin is None and hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if stdout is None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="strict")
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout

    store.load()
    while True:
        first_line = in_stream.readline()
        if not first_line:
            break
        stripped = first_line.strip()
        if not stripped:
            continue

        use_lsp = False
        raw_payload = stripped
        if ":" in stripped and not stripped.startswith(("{", "[")):
            headers: dict[str, str] = {}
            cur: str | None = stripped
            while cur:
                if ":" in cur:
                    k, v = cur.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
                nxt = in_stream.readline()
                if not nxt:
                    cur = None
                    break
                cur = nxt.strip()
                if not cur:
                    break
            if "content-length" in headers:
                use_lsp = True
                try:
                    content_length = int(headers["content-length"])
                except ValueError:
                    _write_framed_message(out_stream, _jsonrpc_error(None, -32600, "Invalid Content-Length header."), True)
                    continue
                if content_length <= 0 or content_length > MAX_MCP_CONTENT_LENGTH:
                    _write_framed_message(
                        out_stream,
                        _jsonrpc_error(None, -32600, f"Content-Length out of bounds (1..{MAX_MCP_CONTENT_LENGTH})."),
                        True,
                    )
                    continue
                raw_payload = _read_exact_chars_or_eof(in_stream, content_length)
            else:
                _write_framed_message(out_stream, _jsonrpc_error(None, -32700, "Parse error: missing Content-Length or JSON object."), False)
                continue

        try:
            req = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            _write_framed_message(out_stream, _jsonrpc_error(None, -32700, str(exc)), use_lsp)
            continue

        resp = handle_mcp_request(req, store)
        if resp is not None:
            _write_framed_message(out_stream, resp, use_lsp)
    return 0
