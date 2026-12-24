#!/usr/bin/env bash
# GitHub Action runner for remmap-telemetry-lint.
set -uo pipefail

mode="${TL_MODE:-config}"
path="${TL_PATH:-.}"
schema="${TL_SCHEMA:-auto}"
fail_on="${TL_FAIL_ON:-high}"
sarif="${TL_SARIF:-}"

case "$mode" in
  config|logs) ;;
  *) echo "remmap-telemetry-lint action: mode must be 'config' or 'logs'" >&2; exit 1 ;;
esac

args=("$mode" "$path")
if [ "$mode" = "logs" ]; then
  args+=(--schema "$schema")
fi
if [ -n "$fail_on" ] && [ "$fail_on" != "none" ]; then
  args+=(--fail-on "$fail_on")
fi

remmap-telemetry-lint "${args[@]}" --format markdown
code=$?

json_report="$(mktemp)"
remmap-telemetry-lint "${args[@]}" --format json --output "$json_report" >/dev/null 2>&1 || true

if [ -n "$sarif" ]; then
  remmap-telemetry-lint "${args[@]}" --format sarif --output "$sarif" >/dev/null 2>&1 || true
fi

set_out() { if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1=$2" >> "$GITHUB_OUTPUT"; fi; }
set_out exit-code "$code"
if [ -n "$sarif" ] && [ -s "$sarif" ]; then set_out sarif-file "$sarif"; else set_out sarif-file ""; fi

if [ -s "$json_report" ]; then
  python - "$json_report" "$mode" <<'PY'
import json, os, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    data = {"findings": []}
count = len(data.get("findings", []))
out = os.environ.get("GITHUB_OUTPUT")
if out:
    with open(out, "a", encoding="utf-8") as fh:
        fh.write(f"findings={count}\n")
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write(f"### remmap-telemetry-lint ({sys.argv[2]})\n\n")
        s = data.get("summary", {})
        fh.write(f"{count} finding(s): " + ", ".join(f"{k}: {v}" for k, v in s.items()) + "\n\n")
        for f in data.get("findings", [])[:50]:
            loc = f["path"] + (f":{f['line']}" if f.get("line") else "")
            fh.write(f"- **{f['severity']}** {f['rule_id']} `{loc}`: {f['message']}\n")
PY
fi
exit "$code"
