"""Command-line interface for remmap-telemetry-lint."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .config_audit import audit_config_paths
from .logs_audit import audit_log_paths
from .report import render, summary
from .rules import SEVERITIES, Finding, meets_threshold
from .scrub import scrub_text

FORMATS = ["text", "json", "markdown", "sarif"]


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(1)


def _add_report_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=FORMATS, default="text", help="Output format (default: text).")
    p.add_argument("--output", metavar="FILE", help="Write the report to FILE instead of stdout.")
    p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        metavar="{critical,high,medium,low,info}",
        help="Exit with code 2 if any finding is at or above this severity.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(
        prog="remmap-telemetry-lint",
        description="SIEM telemetry readiness linter and pre-SIEM log-injection/secret scrubber for AI agents and MCP servers.",
    )
    parser.add_argument("--version", action="version", version=f"remmap-telemetry-lint {__version__}")
    sub = parser.add_subparsers(dest="command", parser_class=Parser)

    c = sub.add_parser("config", help="Audit agent, MCP and OpenTelemetry config/env files for SIEM blind spots (TL001-TL006).")
    c.add_argument("paths", nargs="+", metavar="path", help="Config files or directories.")
    _add_report_args(c)

    lg = sub.add_parser("logs", help="Audit JSON/JSONL/NDJSON agent and SIEM logs (TL101-TL108). Use - for stdin.")
    lg.add_argument("paths", nargs="+", metavar="path", help="Log files or directories, or - for stdin.")
    lg.add_argument("--schema", choices=["auto", "ecs", "ocsf", "otel"], default="auto", help="Target schema (default: auto-detect per record).")
    _add_report_args(lg)

    s = sub.add_parser("scrub", help="Redact secrets/PII and neutralize log-injection payloads before SIEM ingestion. Use - for stdin.")
    s.add_argument("path", metavar="path", help="Log file, or - for stdin.")
    s.add_argument("--normalize", choices=["none", "ocsf", "ecs"], default="none", help="Emit OCSF 1.9 or Elastic ECS JSONL records (default: none).")
    s.add_argument("--output", metavar="FILE", help="Write sanitized output to FILE instead of stdout.")
    s.add_argument("--report", action="store_true", help="Print a JSON summary of redactions to stderr.")

    sub.add_parser("mcp-server", help="Run the stdio JSON-RPC 2.0 MCP server.")
    return parser


def _write(text: str, path: str | None) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


def _emit(findings: list[Finding], args: argparse.Namespace, command: str, scanned: list[str], extra: dict | None = None) -> int:
    _write(render(findings, args.format, command, scanned, extra), args.output)
    return 2 if meets_threshold(findings, args.fail_on) else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 1
    try:
        if args.command == "config":
            findings, scanned = audit_config_paths(args.paths)
            return _emit(findings, args, "config", scanned)
        if args.command == "logs":
            findings, n, scanned = audit_log_paths(args.paths, args.schema)
            return _emit(findings, args, "logs", scanned, {"records": n, "schema": args.schema})
        if args.command == "scrub":
            if args.path == "-":
                text = sys.stdin.read()
            else:
                with open(args.path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            out, stats = scrub_text(text, args.normalize, args.path)
            _write(out, args.output)
            if args.report:
                sys.stderr.write(json.dumps(stats, sort_keys=True) + "\n")
            return 0
        if args.command == "mcp-server":
            from .mcp_server import serve_stdio

            return serve_stdio()
    except BrokenPipeError:
        return 0
    except FileNotFoundError as exc:
        sys.stderr.write(f"remmap-telemetry-lint: error: file not found: {exc.filename or ''}\n")
        return 1
    except OSError as exc:
        sys.stderr.write(f"remmap-telemetry-lint: error: {exc.strerror or exc}: {exc.filename or ''}\n")
        return 1
    return 1
