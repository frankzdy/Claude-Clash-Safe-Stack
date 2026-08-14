#!/usr/bin/env bash
# claude-bash-browser-guard.sh — Claude Code PreToolUse(Bash) hook.
# Parses the hook payload and delegates browser-launch detection to the
# deterministic Python detector. A match is a hard block (exit 2); malformed
# input also fails closed. The approved purpose-aware router remains allowed.
set -euo pipefail

DETECTOR="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-bash-browser-guard.py"

if [[ ! -x "$DETECTOR" ]]; then
  echo "claude-bash-browser-guard: detector missing or not executable." >&2
  exit 2
fi

command_text="$(
  /usr/bin/python3 -c '
import json
import sys

payload = json.load(sys.stdin)
command = payload.get("tool_input", {}).get("command")
if not isinstance(command, str) or not command.strip():
    raise SystemExit(2)
print(command)
' 2>/dev/null
)" || {
  echo "claude-bash-browser-guard: malformed or missing hook command; blocked." >&2
  exit 2
}

if ! /usr/bin/python3 "$DETECTOR" "$command_text"; then
  echo "claude-bash-browser-guard: blocked browser-launch vector. Browser access must go through the approved BROWSER router (ai-browser-open)." >&2
  exit 2
fi

exit 0
