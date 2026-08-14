#!/usr/bin/env bash
# claude-bash-browser-guard.sh — Claude Code PreToolUse(Bash) hook
# Blocks browser-launch vectors inside Bash commands so that browser access
# can only happen through the $BROWSER human-confirmation gate
# (claude-firefox-gate.sh -> dedicated Firefox profile).
#
# Blocked (exit 2):
#   - `open` / `/usr/bin/open` with an http(s) URL or -a/-b app/bundle flag
#   - `osascript ... open location ...`
#   - direct execution of a browser .app binary under /Applications
# Allowed: `open local-file` (no URL, no -a/-b), and text containing these
# strings inside quotes/heredocs (match is anchored at command boundaries).
#
# Input: PreToolUse hook JSON on stdin. Fail-open on unparseable input is
# deliberate only for malformed JSON; any matched dangerous pattern is a
# hard block.
set -euo pipefail

input="$(cat || true)"

cmd="$(printf '%s' "$input" | /usr/bin/python3 -c '
import sys, json
try:
    print(json.load(sys.stdin).get("tool_input", {}).get("command", ""))
except Exception:
    pass
' 2>/dev/null || true)"

[[ -z "${cmd//[[:space:]]/}" ]] && exit 0

block() {
  printf '%s\n' "claude-bash-browser-guard: blocked browser-launch vector ($1). Browser access must go through the BROWSER human gate (ccf -> claude-firefox-gate.sh)." >&2
  exit 2
}

# 1) open / /usr/bin/open with a URL or -a/-b flag, at a command boundary
if printf '%s' "$cmd" | grep -Eq '(^|[;&|]+)[[:space:]]*(/usr/bin/)?open[[:space:]]+([^;&|]*https?://|[[:space:]]*-[a-zA-Z]*[ab][[:space:]])'; then
  block "open with URL or -a/-b"
fi

# 2) osascript open location (AppleScript browser open)
if printf '%s' "$cmd" | grep -Eiq 'osascript[^;&|]*open[[:space:]]+location'; then
  block "osascript open location"
fi

# 3) direct browser .app binary execution
if printf '%s' "$cmd" | grep -Eiq '/Applications/[^;&|]*(Firefox|Safari|Chrome|Chromium|Edge|Arc|Brave|Tabbit)[^;&|]*\.app/Contents/MacOS/'; then
  block "direct browser binary"
fi

exit 0
