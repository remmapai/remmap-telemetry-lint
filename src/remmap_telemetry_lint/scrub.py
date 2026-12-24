"""Deterministic pre-SIEM log sanitizer: secret/PII redaction, injection neutralization, OCSF/ECS normalization."""

from __future__ import annotations

import json
from typing import Any

from . import detect
from .logs_audit import ATTRIBUTION_KEYS, flatten, get_any, iter_records


def _replace_spans(text: str, spans: list[tuple[str, int, int]]) -> str:
    out = []
    pos = 0
    for kind, start, end in spans:
        out.append(text[pos:start])
        out.append(f"[REDACTED:{kind}]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


def scrub_string(text: str, stats: dict[str, int]) -> tuple[str, list[str]]:
    kinds: list[str] = []
    injections = detect.find_injections(text)
    if injections:
        pieces = []
        pos = 0
        for kind, start, end in injections:
            pieces.append(text[pos:start])
            pieces.append("[INJECTION_NEUTRALIZED]")
            pos = end
            kinds.append(kind)
            stats["injections_neutralized"] = stats.get("injections_neutralized", 0) + 1
        pieces.append(text[pos:])
        text = "".join(pieces)
    secrets = detect.find_secrets(text)
    if secrets:
        text = _replace_spans(text, secrets)
        for kind, _, _ in secrets:
            stats["secrets_redacted"] = stats.get("secrets_redacted", 0) + 1
            stats[f"secret:{kind}"] = stats.get(f"secret:{kind}", 0) + 1
    pii = detect.find_pii(text)
    if pii:
        text = _replace_spans(text, pii)
        for kind, _, _ in pii:
            stats["pii_redacted"] = stats.get("pii_redacted", 0) + 1
            stats[f"pii:{kind}"] = stats.get(f"pii:{kind}", 0) + 1
    return text, kinds


def scrub_value(value: Any, stats: dict[str, int], kinds: list[str]) -> Any:
    if isinstance(value, str):
        new, k = scrub_string(value, stats)
        kinds.extend(k)
        return new
    if isinstance(value, dict):
        return {k: scrub_value(v, stats, kinds) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_value(v, stats, kinds) for v in value]
    return value


def _first(flat: dict[str, Any], names: list[str]) -> Any:
    hit = get_any(flat, names)
    return hit[1] if hit else None


def normalize_ocsf(rec: dict[str, Any]) -> dict[str, Any]:
    """Emit an OCSF 1.9 API Activity style record (class_uid 6003) with AI profile fields."""
    flat = flatten(rec)
    out: dict[str, Any] = {
        "class_uid": rec.get("class_uid", 6003),
        "category_uid": rec.get("category_uid", 6),
        "metadata": {"version": "1.9.0", "product": {"name": "remmap-telemetry-lint", "vendor_name": "RemMap"}},
    }
    ts = _first(flat, ["time", "@timestamp", "timestamp", "observedTimestamp"])
    if ts is not None:
        out["time"] = ts
    op = _first(flat, ATTRIBUTION_KEYS)
    tool = _first(flat, ["gen_ai.tool.name", "tool.name", "mcp.tool.name", "ai_operation.tool_name"])
    method = _first(flat, ["mcp.method.name", "ai_operation.method_name"])
    ai_op: dict[str, Any] = {}
    if op is not None:
        ai_op["name"] = op
    if tool is not None:
        ai_op["tool_name"] = tool
    if method is not None:
        ai_op["method_name"] = method
    call_id = _first(flat, ["gen_ai.tool.call.id", "ai_operation.call_id"])
    if call_id is not None:
        ai_op["call_id"] = call_id
    if ai_op:
        out["ai_operation"] = ai_op
    agent_uid = _first(flat, ["ai_agent.uid", "gen_ai.agent.id", "agent.id"])
    agent_name = _first(flat, ["ai_agent.name", "gen_ai.agent.name", "agent.name", "service.name"])
    if agent_uid is not None or agent_name is not None:
        out["ai_agent"] = {k: v for k, v in (("uid", agent_uid), ("name", agent_name)) if v is not None}
    deleg = _first(flat, ["delegation.uid"])
    actor = _first(flat, ["actor.user.uid", "actor.user.name", "user.id", "user.name", "enduser.id"])
    if deleg is not None:
        out["delegation"] = {"uid": deleg}
    elif actor is not None:
        out["actor"] = {"user": {"uid": actor}}
    trace = _first(flat, ["trace.uid", "trace.id", "trace_id", "traceId"])
    if trace is not None:
        out["trace"] = {"uid": trace}
    session = _first(flat, ["session.id", "gen_ai.conversation.id", "session_uid"])
    if session is not None:
        out["session"] = {"uid": session}
    out["unmapped"] = rec
    if isinstance(rec.get("remmap"), dict):
        out["remmap"] = rec["remmap"]
    return out


def normalize_ecs(rec: dict[str, Any]) -> dict[str, Any]:
    """Emit an Elastic ECS style record with OpenTelemetry GenAI attributes."""
    flat = flatten(rec)

    def put(target: dict[str, Any], dotted: str, value: Any) -> None:
        if value is None:
            return
        parts = dotted.split(".")
        cur = target
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = value

    out: dict[str, Any] = {"ecs": {"version": "8.17.0"}}
    put(out, "@timestamp", _first(flat, ["@timestamp", "time", "timestamp", "observedTimestamp"]))
    put(out, "event.action", _first(flat, ATTRIBUTION_KEYS))
    put(out, "event.kind", "event")
    put(out, "trace.id", _first(flat, ["trace.id", "trace.uid", "trace_id", "traceId"]))
    put(out, "session.id", _first(flat, ["session.id", "gen_ai.conversation.id", "session_uid"]))
    put(out, "gen_ai.tool.name", _first(flat, ["gen_ai.tool.name", "tool.name", "mcp.tool.name", "ai_operation.tool_name"]))
    put(out, "gen_ai.operation.name", _first(flat, ["gen_ai.operation.name", "ai_operation.name"]))
    put(out, "gen_ai.tool.call.id", _first(flat, ["gen_ai.tool.call.id", "ai_operation.call_id"]))
    put(out, "mcp.method.name", _first(flat, ["mcp.method.name", "ai_operation.method_name"]))
    put(out, "agent.id", _first(flat, ["ai_agent.uid", "gen_ai.agent.id", "agent.id"]))
    put(out, "agent.name", _first(flat, ["ai_agent.name", "gen_ai.agent.name", "agent.name", "service.name"]))
    put(out, "user.id", _first(flat, ["delegation.uid", "actor.user.uid", "user.id", "enduser.id"]))
    out["remmap"] = {"original": rec}
    if isinstance(rec.get("remmap"), dict):
        out["remmap"].update(rec["remmap"])
    return out


def scrub_text(text: str, normalize: str = "none", source: str = "<stdin>") -> tuple[str, dict[str, Any]]:
    stats: dict[str, Any] = {"records": 0, "secrets_redacted": 0, "pii_redacted": 0, "injections_neutralized": 0, "unparsed_lines": 0}
    lines: list[str] = []
    raw_lines = text.splitlines()
    for line, rec, err in iter_records(text, source):
        if err:
            raw = raw_lines[line - 1] if line - 1 < len(raw_lines) else ""
            cleaned, kinds = scrub_string(raw, stats)
            if kinds:
                cleaned = cleaned + " [remmap.injection_detected=true]"
            stats["unparsed_lines"] += 1
            lines.append(cleaned)
            continue
        stats["records"] += 1
        kinds = []
        cleaned_rec = scrub_value(rec, stats, kinds)
        if kinds and isinstance(cleaned_rec, dict):
            meta = dict(cleaned_rec["remmap"]) if isinstance(cleaned_rec.get("remmap"), dict) else {}
            meta["injection_detected"] = True
            meta["injection_patterns"] = sorted(set(kinds))
            cleaned_rec["remmap"] = meta
        if isinstance(cleaned_rec, dict):
            if normalize == "ocsf":
                cleaned_rec = normalize_ocsf(cleaned_rec)
            elif normalize == "ecs":
                cleaned_rec = normalize_ecs(cleaned_rec)
        lines.append(json.dumps(cleaned_rec, ensure_ascii=False))
    stats["normalize"] = normalize
    return ("\n".join(lines) + ("\n" if lines else "")), stats
