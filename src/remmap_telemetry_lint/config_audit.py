"""Audit agent, MCP and OpenTelemetry configuration files for SIEM blind spots."""

from __future__ import annotations

import json
import os
import re
from typing import Any

from .rules import Finding

CONFIG_EXTS = {".env", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".txt", ""}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

_KV = re.compile(r"^\s*(?:-\s+)?(?:export\s+)?[\"']?([A-Za-z_][A-Za-z0-9_.\-/]*)[\"']?\s*[:=]\s*(.*?)\s*,?\s*$")
_SECTION = re.compile(r"^\s*\[\[?([^\]]+)\]\]?\s*$")


def _clean_value(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    v = re.sub(r"\s+#.*$", "", v)
    return v.strip()


def _flatten_json(obj: Any, prefix: str, out: list[tuple[str, str, str]]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            _flatten_json(v, key, out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _flatten_json(v, f"{prefix}[{i}]", out)
    else:
        if obj is None:
            val = ""
        elif isinstance(obj, bool):
            val = "true" if obj else "false"
        else:
            val = str(obj)
        out.append((prefix, val, prefix))


def parse_config(text: str, path: str = "") -> list[tuple[str, str, int]]:
    """Return (key, value, line) triples from JSON, .env, YAML-lite, TOML-lite or INI-lite text."""
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("[") and path.endswith(".json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if data is not None:
            flat: list[tuple[str, str, str]] = []
            _flatten_json(data, "", flat)
            entries = []
            for key, val, _ in flat:
                leaf = re.sub(r"\[\d+\]$", "", key).split(".")[-1]
                line = _find_line(text, leaf)
                entries.append((key, val, line))
            return entries
    entries = []
    section = ""
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith(("#", "//", ";")):
            continue
        sec = _SECTION.match(raw)
        if sec:
            section = sec.group(1).strip()
            continue
        m = _KV.match(raw)
        if not m:
            continue
        key = m.group(1)
        if section:
            key = f"{section}.{key}"
        entries.append((key, _clean_value(m.group(2)), lineno))
    return entries


def _find_line(text: str, leaf: str) -> int:
    needle = f'"{leaf}"'
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    return 1


def _leaf(key: str) -> str:
    return re.sub(r"\[\d+\]$", "", key).split(".")[-1]


def _truthy(v: str) -> bool:
    return v.strip().lower() in {"1", "true", "yes", "on", "enabled"}


def _index(entries: list[tuple[str, str, int]]) -> dict[str, list[tuple[str, int]]]:
    idx: dict[str, list[tuple[str, int]]] = {}
    for key, val, line in entries:
        idx.setdefault(_leaf(key).upper(), []).append((val, line))
        idx.setdefault(key.upper(), []).append((val, line))
    return idx


def iter_config_files(paths: list[str]) -> list[str]:
    files: list[str] = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for n in sorted(names):
                    ext = os.path.splitext(n)[1].lower()
                    if n.startswith(".env") or ext in CONFIG_EXTS - {""}:
                        files.append(os.path.join(root, n))
        else:
            files.append(p)
    return files


def audit_config_text(text: str, path: str) -> list[Finding]:
    entries = parse_config(text, path)
    idx = _index(entries)
    findings: list[Finding] = []
    lower_text = text.lower()
    name = os.path.basename(path).lower()

    def add(rule: str, line: int | None, msg: str, field: str | None = None) -> None:
        findings.append(Finding(rule, path, line, msg, field))

    claude_context = "claude" in lower_text or "claude" in path.lower()
    telemetry_context = any(k.startswith("OTEL_") or k.startswith("CLAUDE_CODE_") for k in idx) or claude_context
    mcp_context = "mcp" in lower_text or "mcpservers" in lower_text.replace("_", "")

    # TL001
    tel = idx.get("CLAUDE_CODE_ENABLE_TELEMETRY")
    if tel:
        val, line = tel[0]
        if not _truthy(val):
            add("TL001", line, f"CLAUDE_CODE_ENABLE_TELEMETRY is set to {val!r}; agent telemetry is not exported.", "CLAUDE_CODE_ENABLE_TELEMETRY")
    elif claude_context:
        add("TL001", None, "CLAUDE_CODE_ENABLE_TELEMETRY is not set; Claude Code telemetry is off by default.", "CLAUDE_CODE_ENABLE_TELEMETRY")

    # TL002
    details = idx.get("OTEL_LOG_TOOL_DETAILS")
    if details:
        val, line = details[0]
        if not _truthy(val):
            add("TL002", line, f"OTEL_LOG_TOOL_DETAILS is set to {val!r}; MCP tool calls may be logged as \"mcp_tool\".", "OTEL_LOG_TOOL_DETAILS")
    elif telemetry_context:
        add("TL002", None, "OTEL_LOG_TOOL_DETAILS is not set; MCP tool calls may be logged as \"mcp_tool\" without server or tool names.", "OTEL_LOG_TOOL_DETAILS")

    # TL003
    endpoint_keys = [k for k in idx if k.startswith("OTEL_EXPORTER_OTLP") and k.endswith("ENDPOINT")]
    has_endpoint = any(idx[k][0][0] for k in endpoint_keys)
    collector_exporter = bool(re.search(r"(?im)^\s*(?:exporters?|otlp|otlphttp)\s*:", text)) and "endpoint" in lower_text
    if not has_endpoint and not collector_exporter and telemetry_context:
        add("TL003", None, "No OTLP exporter endpoint is configured; agent telemetry may never reach a collector or SIEM.", "OTEL_EXPORTER_OTLP_ENDPOINT")

    # TL004
    prompt_keys = ["OTEL_LOG_USER_PROMPTS", "OTEL_LOG_ASSISTANT_RESPONSES", "OTEL_LOG_TOOL_CONTENT", "LOG_PROMPTS", "LOG_PROMPT_TEXT", "CAPTURE_PROMPTS"]
    seen: set[tuple[str, int]] = set()
    for pk in prompt_keys:
        for val, line in idx.get(pk, []):
            if (pk, line) in seen:
                continue
            seen.add((pk, line))
            if _truthy(val):
                add("TL004", line, f"{pk} is enabled; raw prompt/response content will be written to logs.", pk)
    for key, val, line in entries:
        if _leaf(key).lower() in {"prompt_text", "gen_ai.input.messages"} and _truthy(val):
            add("TL004", line, f"{key} logging is enabled; raw prompt content will be written to logs.", key)

    # TL005
    if mcp_context:
        deprecated = re.search(r"(?i)logging/setLevel|notifications/message|\"logging\"\s*:\s*\{\s*\}|protocol[ _-]?logging", text)
        sink = re.search(r"(?i)\bstderr\b|\botel|opentelemetry|audit[_-]?(?:log|sink|file)|log[_-]?file|\"logs\"\s*:", text)
        if deprecated:
            line = text[: deprecated.start()].count("\n") + 1
            add("TL005", line, "MCP server config relies on MCP protocol logging, which is deprecated; add a stderr or OpenTelemetry audit sink.")
        elif not sink and re.search(r"(?i)mcpservers|mcp_servers|\"command\"\s*:|\"transport\"", text):
            add("TL005", None, "MCP server config defines no stderr or OpenTelemetry audit sink.")

    # TL006
    for key, val, line in entries:
        leaf = _leaf(key).lower()
        if leaf in {"host", "bind", "bind_host", "hostname", "listen", "address", "addr"} and re.search(r"(^|//)(0\.0\.0\.0|\[::\]|::)(:\d+)?$", val.strip()):
            if mcp_context:
                add("TL006", line, f"MCP server binds to wildcard host {val!r}.", key)
        if leaf in {"args", "command"} or key.endswith("]"):
            pass
    if mcp_context:
        for m in re.finditer(r"(?i)(?:--host|--bind|--listen|-H)[=\s\"\],]+(0\.0\.0\.0|\[::\]|::)(?=[\s\"',\]]|$)", text):
            line = text[: m.start()].count("\n") + 1
            add("TL006", line, f"MCP server is started with wildcard bind {m.group(1)!r}.", "host")
        # Remote servers without auth headers: find url entries inside server blocks.
        servers: dict[str, dict[str, Any]] = {}
        for key, val, line in entries:
            m = re.search(r"(?i)(?:mcp_?servers)\.([^\.]+)\.(.+)$", key.replace("[", ".").replace("]", ""))
            if not m:
                # YAML-lite: servers.<name>.url when the file is an MCP config
                m2 = re.match(r"(?i)^(?:servers)\.([^.]+)\.(\w+)$", key)
                if not m2:
                    continue
                m = m2
            sname = m.group(1)
            field = (m.group(2) or "").lower()
            servers.setdefault(sname, {"line": line})[field or "_"] = val
        for sname, info in servers.items():
            url = str(info.get("url", ""))
            if not url.lower().startswith(("http://", "https://")):
                continue
            host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0].lower()
            if host in {"localhost", "127.0.0.1", "::1"}:
                continue
            has_auth = any(k in info for k in ("headers", "authorization", "auth", "bearer_token", "api_key", "oauth"))
            if not has_auth:
                # headers may be flattened as headers.Authorization
                has_auth = any(k.startswith("headers.") for k in info)
            if not has_auth:
                add("TL006", info.get("line"), f"Remote MCP server {sname!r} ({url}) has no authentication headers.", "headers")
    return findings


def audit_config_paths(paths: list[str]) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    scanned: list[str] = []
    for f in iter_config_files(paths):
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            findings.append(Finding("TL000", f, None, f"Could not read file: {exc.strerror}"))
            continue
        scanned.append(f)
        findings.extend(audit_config_text(text, f))
    return findings, scanned
