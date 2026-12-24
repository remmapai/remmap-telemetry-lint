"""Render findings as text, JSON, Markdown or SARIF."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .rules import Finding, RULES, SEVERITIES

INFO_URI = "https://github.com/remmapai/remmap-telemetry-lint"
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def summary(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in SEVERITIES}


def render(findings: list[Finding], fmt: str, command: str, scanned: list[str], extra: dict[str, Any] | None = None) -> str:
    if fmt == "json":
        doc: dict[str, Any] = {
            "tool": "remmap-telemetry-lint",
            "version": __version__,
            "command": command,
            "scanned": scanned,
            "summary": summary(findings),
            "findings": [f.to_dict() for f in findings],
        }
        if extra:
            doc.update(extra)
        return json.dumps(doc, indent=2) + "\n"
    if fmt == "markdown":
        lines = ["## remmap-telemetry-lint `" + command + "` report", ""]
        s = summary(findings)
        lines.append("**Summary:** " + ", ".join(f"{k}: {v}" for k, v in s.items()))
        lines.append("")
        if extra and "records" in extra:
            lines.append(f"Records scanned: {extra['records']}")
            lines.append("")
        if not findings:
            lines.append("No findings.")
        else:
            lines += ["| Severity | Rule | Location | Message |", "|---|---|---|---|"]
            for f in findings:
                loc = f.path + (f":{f.line}" if f.line else "")
                msg = f.message.replace("|", "\\|")
                lines.append(f"| {f.severity} | {f.rule_id} {f.title} | `{loc}` | {msg} |")
        return "\n".join(lines) + "\n"
    if fmt == "sarif":
        used = sorted({f.rule_id for f in findings})
        rules = [
            {
                "id": rid,
                "name": "".join(w.capitalize() for w in RULES[rid].title.replace('/', ' ').split()),
                "shortDescription": {"text": RULES[rid].title},
                "help": {"text": RULES[rid].help},
                "defaultConfiguration": {"level": _SARIF_LEVEL[RULES[rid].severity]},
                "properties": {"severity": RULES[rid].severity},
            }
            for rid in used
        ]
        results = []
        for f in findings:
            phys: dict[str, Any] = {"artifactLocation": {"uri": f.path.replace("\\", "/")}}
            if f.line:
                phys["region"] = {"startLine": f.line}
            results.append({
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.message or f.title},
                "locations": [{"physicalLocation": phys}],
                "properties": {"severity": f.severity, **({"field": f.field} if f.field else {})},
            })
        doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "remmap-telemetry-lint", "version": __version__, "informationUri": INFO_URI, "rules": rules}},
                "results": results,
            }],
        }
        return json.dumps(doc, indent=2) + "\n"
    lines = []
    for f in findings:
        loc = f.path + (f":{f.line}" if f.line else "")
        lines.append(f"{loc}: {f.severity.upper():8} {f.rule_id} {f.message}")
    s = summary(findings)
    lines.append(f"{len(findings)} finding(s) in {len(scanned)} file(s): " + ", ".join(f"{k}={v}" for k, v in s.items()))
    return "\n".join(lines) + "\n"
