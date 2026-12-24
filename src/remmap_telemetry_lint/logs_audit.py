"""Audit JSON / JSONL / NDJSON agent and SIEM log records for telemetry blind spots and hostile content."""

from __future__ import annotations

import json
import os
import re
from typing import Any, Iterator

from . import detect
from .rules import Finding

LOG_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}

ATTRIBUTION_KEYS = [
    "gen_ai.tool.name", "gen_ai.operation.name", "mcp.method.name", "event.action",
    "ai_operation", "ai_operation.name", "ai_operation.tool_name", "activity_name", "activity_id", "api.operation", "tool.name", "mcp.tool.name",
]
CORRELATION_KEYS = [
    "trace.id", "trace.uid", "trace_id", "traceId", "session.id", "gen_ai.tool.call.id",
    "gen_ai.conversation.id", "session_uid", "correlation_id", "metadata.correlation_uid",
]
RAW_CONTENT_KEYS = [
    "prompt_text", "gen_ai.prompt", "gen_ai.completion", "gen_ai.input.messages",
    "gen_ai.output.messages", "gen_ai.system_instructions", "llm.prompts", "response_text",
]
TOOL_OUTPUT_KEYS = ["tool.output", "gen_ai.tool.output", "tool_output", "mcp.tool.output", "gen_ai.tool.call.result"]
MUTATING_WORDS = re.compile(r"(?i)\b(?:write|delete|remove|update|create|put|post|patch|drop|insert|exec|execute|send|modify|rename|chmod|kill|deploy|publish|upload|truncate|grant|revoke)\b|^(?:rm|mv|cp)\b")
DESTRUCTIVE_WORDS = re.compile(r"(?i)\b(?:delete|remove|drop|destroy|truncate|purge|wipe|erase|kill|terminate|revoke|rm)\b")


def flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                if isinstance(v, dict) and not v:
                    out[key] = v
                out.update(flatten(v, key))
            else:
                out[key] = v
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            key = f"{prefix}.{i}" if prefix else str(i)
            if isinstance(v, (dict, list)):
                out.update(flatten(v, key))
            else:
                out[key] = v
        if obj and all(not isinstance(v, (dict, list)) for v in obj):
            out[prefix] = obj
    else:
        out[prefix] = obj
    return out


def _strip_index(key: str) -> str:
    return re.sub(r"\.\d+(?=\.|$)", "", key)


def get_any(flat: dict[str, Any], names: list[str]) -> tuple[str, Any] | None:
    lowered = {n.lower() for n in names}
    for k, v in flat.items():
        kk = _strip_index(k)
        leaf_ok = kk.lower() in lowered
        # OTel attributes may be nested under attributes / resource / body
        suffix_ok = any(kk.lower().endswith("." + n) for n in lowered)
        if (leaf_ok or suffix_ok) and v not in (None, "", [], {}):
            return k, v
    return None


def has_key_prefix(flat: dict[str, Any], prefix: str) -> bool:
    p = prefix.lower()
    return any(_strip_index(k).lower() == p or _strip_index(k).lower().startswith(p + ".") or ("." + p + ".") in _strip_index(k).lower() for k in flat)


def detect_schema(flat: dict[str, Any]) -> str:
    if has_key_prefix(flat, "ai_agent") or has_key_prefix(flat, "ai_operation") or has_key_prefix(flat, "delegation") or "class_uid" in flat or "metadata.product.vendor_name" in flat:
        return "ocsf"
    if "ecs.version" in flat or has_key_prefix(flat, "event") and ("trace.id" in flat or has_key_prefix(flat, "agent") or "@timestamp" in flat):
        return "ecs"
    if any(k.startswith("gen_ai.") or ".gen_ai." in k or k in {"traceId", "spanId", "resource", "severityText"} or k.startswith(("resource.", "attributes.", "scope.")) for k in flat):
        return "otel"
    if has_key_prefix(flat, "event") or "@timestamp" in flat:
        return "ecs"
    return "unknown"


def iter_records(text: str, path: str) -> Iterator[tuple[int, Any, str | None]]:
    """Yield (line, record, error). Supports a single JSON document/array or JSONL/NDJSON."""
    stripped = text.strip()
    if not stripped:
        return
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        doc = None
        parsed_whole = False
    else:
        parsed_whole = True
    if parsed_whole:
        if isinstance(doc, list):
            for i, rec in enumerate(doc, 1):
                yield i, rec, None
        else:
            yield 1, doc, None
        return
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            yield lineno, json.loads(raw), None
        except json.JSONDecodeError as exc:
            yield lineno, None, f"invalid JSON: {exc.msg}"


def _strings(flat: dict[str, Any]) -> Iterator[tuple[str, str]]:
    for k, v in flat.items():
        if isinstance(v, str):
            yield k, v
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, str):
                    yield k, item


def _hint(flat: dict[str, Any], name: str) -> tuple[str, Any] | None:
    for k, v in flat.items():
        if _strip_index(k).lower().endswith(name.lower()):
            return k, v
    return None


def _as_bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in {"true", "false"}:
        return v.lower() == "true"
    return None


def audit_record(rec: Any, path: str, line: int, schema: str = "auto") -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(rec, dict):
        return [Finding("TL000", path, line, "Log record is not a JSON object.")]
    flat = flatten(rec)
    kind = detect_schema(flat) if schema == "auto" else schema

    def add(rule: str, msg: str, field: str | None = None) -> None:
        findings.append(Finding(rule, path, line, msg, field))

    attribution = get_any(flat, ATTRIBUTION_KEYS)
    if not attribution:
        add("TL101", "No operation/intent attribution field (gen_ai.tool.name, gen_ai.operation.name, mcp.method.name, event.action).")

    for k, v in _strings(flat):
        if v.strip() == "mcp_tool":
            add("TL102", f"Field {k} holds the opaque placeholder \"mcp_tool\".", k)
            break

    if not get_any(flat, CORRELATION_KEYS):
        add("TL103", "No trace/session correlation field (trace.id, trace.uid, session.id, gen_ai.tool.call.id).")

    if has_key_prefix(flat, "ai_agent") and get_any(flat, ["ai_agent.uid", "ai_agent.name"]):
        delegated = get_any(flat, ["delegation.uid", "delegation.name"])
        actor = get_any(flat, ["actor.user.uid", "actor.user.name", "actor.process.user.uid", "actor.process.uid", "actor.uid", "user.id", "user.name", "enduser.id"])
        if not delegated and not actor:
            add("TL104", "ai_agent identity is present without delegation.uid or an actor identity.", "ai_agent.uid")

    action_bits: list[str] = []
    hint_keys = ("readonlyhint", "destructivehint", "idempotenthint", "openworldhint")
    for k, v in flat.items():
        kk = _strip_index(k).lower()
        if not isinstance(v, str) or kk.endswith(hint_keys):
            continue
        if any(kk == n.lower() or kk.endswith("." + n.lower()) for n in ATTRIBUTION_KEYS):
            if v not in action_bits:
                action_bits.append(v)
    action_text = " ".join(action_bits)
    ro = _hint(flat, "readOnlyHint")
    if ro and _as_bool(ro[1]) is True and MUTATING_WORDS.search(action_text.replace("_", " ").replace("-", " ")):
        add("TL105", f"readOnlyHint is true but the recorded action looks mutating ({action_text.strip()!r}).", ro[0])
    dh = _hint(flat, "destructiveHint")
    if action_text and DESTRUCTIVE_WORDS.search(action_text.replace("_", " ").replace("-", " ")) and (dh is None or _as_bool(dh[1]) is not True):
        add("TL105", f"Destructive-looking action ({action_text.strip()!r}) has no destructiveHint: true.", dh[0] if dh else None)

    raw = get_any(flat, RAW_CONTENT_KEYS)
    if raw:
        add("TL106", f"Raw prompt/response content present in field {raw[0]}.", raw[0])
    else:
        tout = get_any(flat, TOOL_OUTPUT_KEYS)
        if tout and isinstance(tout[1], str) and tout[1].strip():
            add("TL106", f"Tool output present in field {tout[0]}; review or scrub before SIEM ingestion.", tout[0])

    secret_field = None
    inj_field = None
    for k, v in _strings(flat):
        if secret_field is None and detect.find_secrets(v):
            secret_field = k
        if inj_field is None and detect.find_injections(v):
            inj_field = (k, detect.find_injections(v)[0][0])
    if secret_field:
        add("TL107", f"Credential-like value found in field {secret_field} (value not shown).", secret_field)
    if inj_field:
        add("TL108", f"Log-based prompt-injection pattern ({inj_field[1]}) found in field {inj_field[0]}.", inj_field[0])
    return findings


def iter_log_files(paths: list[str]) -> list[str]:
    files: list[str] = []
    for p in paths:
        if p == "-":
            files.append(p)
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in LOG_SKIP_DIRS)
                for n in sorted(names):
                    if os.path.splitext(n)[1].lower() in {".json", ".jsonl", ".ndjson", ".log"}:
                        files.append(os.path.join(root, n))
        else:
            files.append(p)
    return files


def audit_logs_text(text: str, path: str, schema: str = "auto") -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    count = 0
    for line, rec, err in iter_records(text, path):
        if err:
            findings.append(Finding("TL000", path, line, f"Skipped line: {err}"))
            continue
        count += 1
        findings.extend(audit_record(rec, path, line, schema))
    return findings, count


def audit_log_paths(paths: list[str], schema: str = "auto", stdin_text: str | None = None) -> tuple[list[Finding], int, list[str]]:
    import sys

    findings: list[Finding] = []
    total = 0
    scanned: list[str] = []
    for f in iter_log_files(paths):
        if f == "-":
            text = stdin_text if stdin_text is not None else sys.stdin.read()
        else:
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except FileNotFoundError:
                raise
            except OSError as exc:
                findings.append(Finding("TL000", f, None, f"Could not read file: {exc.strerror}"))
                continue
        scanned.append(f)
        fnds, n = audit_logs_text(text, "<stdin>" if f == "-" else f, schema)
        findings.extend(fnds)
        total += n
    return findings, total, scanned
