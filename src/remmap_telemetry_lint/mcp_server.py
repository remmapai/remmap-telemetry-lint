"""Stdio JSON-RPC 2.0 MCP server for remmap-telemetry-lint."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .config_audit import audit_config_text
from .logs_audit import audit_logs_text
from .report import summary
from .scrub import scrub_text

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}
MAX_CONTENT = 5_000_000

_ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
_FORMAT = {"type": "string", "enum": ["json", "markdown", "text"], "default": "json"}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_telemetry_config",
        "title": "Audit agent telemetry configuration",
        "description": "Audit agent, MCP and OpenTelemetry configuration text (.env, JSON, YAML or TOML) for SIEM blind spots: disabled agent telemetry, missing MCP tool attribution, missing OTLP endpoint, raw prompt logging, deprecated MCP logging, and exposed MCP servers (TL001-TL006). Offline and read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Configuration file content to audit."},
                "filename": {"type": "string", "description": "Optional file name used in findings and format hints, e.g. .env."},
                "format": _FORMAT,
            },
            "required": ["content"],
        },
        "annotations": dict(_ANNOTATIONS),
    },
    {
        "name": "audit_telemetry_logs",
        "title": "Audit agent/SIEM log records",
        "description": "Audit JSON, JSONL or NDJSON agent and SIEM log records against Elastic ECS, OCSF 1.9 or OpenTelemetry GenAI field conventions for missing attribution, opaque mcp_tool placeholders, missing trace linkage, missing delegation identity, unverified tool hints, raw prompt content, embedded secrets and log-based prompt injection (TL101-TL108). Offline and read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Log content (JSON document, JSON array, or JSONL/NDJSON)."},
                "schema": {"type": "string", "enum": ["auto", "ecs", "ocsf", "otel"], "default": "auto"},
                "filename": {"type": "string"},
                "format": _FORMAT,
            },
            "required": ["content"],
        },
        "annotations": dict(_ANNOTATIONS),
    },
    {
        "name": "scrub_siem_logs",
        "title": "Scrub logs before SIEM ingestion",
        "description": "Deterministically redact secrets and common personal-data patterns, neutralize log-based prompt-injection payloads (marking remmap.injection_detected), and optionally normalize records to OCSF 1.9 or Elastic ECS JSONL. Returns the sanitized log text and a summary. Offline; does not write files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Log content to sanitize."},
                "normalize": {"type": "string", "enum": ["none", "ocsf", "ecs"], "default": "none"},
            },
            "required": ["content"],
        },
        "annotations": dict(_ANNOTATIONS),
    },
]


def _result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _findings_payload(findings: list[Finding], fmt: str, command: str, name: str, extra: dict[str, Any] | None = None) -> str:
    from .report import render

    return render(findings, fmt, command, [name], extra)


def _content(args: dict[str, Any]) -> str:
    if "content" not in args:
        raise KeyError("content")
    content = args["content"]
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    if len(content) > MAX_CONTENT:
        raise ValueError("content exceeds the 5 MB limit")
    return content


def call_tool(name: str, args: dict[str, Any]) -> str:
    content = _content(args)
    fname = str(args.get("filename") or "<mcp>")
    fmt = args.get("format", "json")
    if fmt not in {"json", "markdown", "text"}:
        raise ValueError("format must be json, markdown or text")
    if name == "audit_telemetry_config":
        return _findings_payload(audit_config_text(content, fname), fmt, "config", fname)
    if name == "audit_telemetry_logs":
        schema = args.get("schema", "auto")
        if schema not in {"auto", "ecs", "ocsf", "otel"}:
            raise ValueError("schema must be auto, ecs, ocsf or otel")
        findings, n = audit_logs_text(content, fname, schema)
        return _findings_payload(findings, fmt, "logs", fname, {"records": n, "schema": schema})
    if name == "scrub_siem_logs":
        normalize = args.get("normalize", "none")
        if normalize not in {"none", "ocsf", "ecs"}:
            raise ValueError("normalize must be none, ocsf or ecs")
        out, stats = scrub_text(content, normalize, fname)
        return json.dumps({"output": out, "report": stats}, indent=2)
    raise LookupError(name)


def handle_request(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return _error(None, -32600, "Invalid Request")
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        params = {}
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return _result(req_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "remmap-telemetry-lint", "version": __version__},
        })
    if isinstance(method, str) and method.startswith("notifications/"):
        return None
    if req_id is None:
        return None
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _error(req_id, -32602, "arguments must be an object")
        try:
            payload = call_tool(str(name), args)
        except KeyError as exc:
            return _error(req_id, -32602, f"Missing required argument: {exc.args[0]}")
        except LookupError:
            return _error(req_id, -32602, f"Unknown tool: {name}")
        except (ValueError, TypeError) as exc:
            return _result(req_id, _tool_result({"error": str(exc)}, True))
        return _result(req_id, _tool_result(payload))
    return _error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(in_stream: TextIO | None = None, out_stream: TextIO | None = None) -> int:
    stdin = in_stream or sys.stdin
    stdout = out_stream or sys.stdout
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp: dict[str, Any] | None = _error(None, -32700, "Parse error")
        else:
            resp = handle_request(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
