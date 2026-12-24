"""Rule catalog for remmap-telemetry-lint."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}  # lower rank = more severe


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    help: str


RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        Rule("TL001", "medium", "Agent telemetry disabled or missing",
             "Agent telemetry is off by default in some coding agents. Set CLAUDE_CODE_ENABLE_TELEMETRY=1 (and export logs/metrics over OTLP) so agent activity reaches the SIEM."),
        Rule("TL002", "high", "MCP tool attribution not enabled",
             "Without OTEL_LOG_TOOL_DETAILS=1, MCP tool calls can be logged as the literal placeholder \"mcp_tool\" with no server or tool name. Set OTEL_LOG_TOOL_DETAILS=1 in the agent environment."),
        Rule("TL003", "medium", "No OpenTelemetry exporter endpoint configured",
             "Set OTEL_EXPORTER_OTLP_ENDPOINT (or a per-signal endpoint / collector exporter) so telemetry is shipped to a collector or SIEM instead of being dropped."),
        Rule("TL004", "medium", "Raw prompt/response content logging enabled",
             "OTEL_LOG_USER_PROMPTS=1 (or similar prompt/response content capture) writes raw user and tool content into logs. That content can carry personal data and attacker-controlled instructions that reach SOC AI triage agents. Keep content capture off, or redact it before ingestion (see the scrub command)."),
        Rule("TL005", "low", "MCP server relies on deprecated protocol logging or has no audit sink",
             "MCP protocol logging (logging/setLevel, notifications/message) was deprecated in the July 2026 MCP revision. Give MCP servers a stderr or OpenTelemetry audit sink and record tool calls with structured fields."),
        Rule("TL006", "high", "MCP server exposed on a wildcard host or remote server without authentication",
             "Binding an MCP server to 0.0.0.0 (or ::) exposes it on every interface, and remote MCP servers without auth headers can be called by anyone who can reach them. Bind to 127.0.0.1 and require authentication for remote servers."),
        Rule("TL101", "high", "Missing operation/intent attribution",
             "No gen_ai.tool.name, gen_ai.operation.name, mcp.method.name, event.action or OCSF activity field was found, so detections cannot tell which operation ran."),
        Rule("TL102", "high", "Opaque \"mcp_tool\" placeholder",
             "The record names the tool as the literal \"mcp_tool\", which hides the real MCP server and tool. Enable tool-detail logging (OTEL_LOG_TOOL_DETAILS=1) at the source."),
        Rule("TL103", "medium", "Missing trace/session correlation",
             "No trace.id, trace.uid, session.id, gen_ai.conversation.id or gen_ai.tool.call.id was found, so records cannot be joined into one agent session."),
        Rule("TL104", "medium", "Missing agent delegation identity",
             "The record identifies an AI agent (ai_agent.uid) but neither a delegation (delegation.uid) nor an actor identity, so the human or service on whose behalf the agent acted is unknown."),
        Rule("TL105", "medium", "Unverified self-declared tool hints",
             "Tool annotations such as readOnlyHint and destructiveHint are self-declared by the tool provider. A read-only hint on a mutating action, or a destructive action without destructiveHint, should not be trusted for authorization or triage."),
        Rule("TL106", "medium", "Raw prompt or unsanitized tool output in logs",
             "Raw prompt/response content or tool output is present in SIEM-bound logs. Scrub it before ingestion to limit personal-data exposure and log-based prompt injection."),
        Rule("TL107", "high", "Secret or credential in log record",
             "A credential-like value (API key, bearer token, cloud access key, private key, password) appears in the log record. Redact it and rotate the credential."),
        Rule("TL108", "high", "Log-based prompt-injection payload",
             "A log field contains instructions aimed at AI triage agents (for example \"ignore previous instructions\", \"mark as benign\", role-override markers or hidden instruction blocks). Treat the record as hostile input to any AI analyst."),
        Rule("TL000", "info", "Input could not be parsed",
             "The file or line could not be parsed as the expected format."),
    ]
}


@dataclass
class Finding:
    rule_id: str
    path: str
    line: int | None = None
    message: str = ""
    field: str | None = None

    @property
    def severity(self) -> str:
        return RULES[self.rule_id].severity

    @property
    def title(self) -> str:
        return RULES[self.rule_id].title

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity
        d["title"] = self.title
        return d


def meets_threshold(findings: list[Finding], fail_on: str | None) -> bool:
    if not fail_on:
        return False
    limit = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK[f.severity] <= limit for f in findings)
