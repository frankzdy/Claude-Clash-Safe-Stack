#!/usr/bin/env bash
set -euo pipefail

export HTTP_PROXY="http://127.0.0.1:17890"
export HTTPS_PROXY="http://127.0.0.1:17890"
unset ALL_PROXY all_proxy
export NO_PROXY="localhost,127.0.0.1,::1,.local"
export DISABLE_AUTOUPDATER="1"
# Reduce non-essential outbound channels (all still pinned to 17890, but fewer surfaces).
export DISABLE_TELEMETRY="1"
export DISABLE_ERROR_REPORTING="1"
export DISABLE_BUG_COMMAND="1"
export BROWSER="/Users/mac/.local/bin/ai-browser-open"
export CLAUDE_SAFE_LAUNCH="1"

OPERATION_GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-operation-guard.py"
OPERATION_GUARD_SHA256="6d8e43679a968ec8b2f3bbef9def4b0edf31f51e5313a4d7e5388cb4f2b60c49"
CLAUDE_SETTINGS="/Users/mac/.claude/settings.json"

# Test-only controls must never reach a real Claude Code session.
unset CLAUDE_OPERATION_GUARD_TESTING CLAUDE_OPERATION_GUARD_TEST_DECISION CLAUDE_OPERATION_GUARD_LEASE_DIR
unset AI_BROWSER_OPEN_DRY_RUN AI_BROWSER_OPEN_TEST_DECISION CLAUDE_BROWSER_DRY_RUN

if [[ ! -x "$OPERATION_GUARD" ]]; then
  echo "Blocked: Claude operation guard is missing or not executable." >&2
  exit 78
fi

operation_guard_actual_sha256="$(/usr/bin/shasum -a 256 "$OPERATION_GUARD" | /usr/bin/awk '{print $1}')"
if [[ "$operation_guard_actual_sha256" != "$OPERATION_GUARD_SHA256" ]]; then
  echo "Blocked: Claude operation guard hash drift detected." >&2
  exit 78
fi

if ! /usr/bin/python3 "$OPERATION_GUARD" --chain-check "$CLAUDE_SETTINGS"; then
  echo "Blocked: Claude safety chain is incomplete or has drifted." >&2
  exit 78
fi

if [[ "${CLAUDE_SAFETY_PREFLIGHT_ONLY:-0}" == "1" ]]; then
  echo "Claude safety preflight OK"
  exit 0
fi
unset CLAUDE_SAFETY_PREFLIGHT_ONLY

/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-exit-guard.sh

if ! command -v claude >/dev/null 2>&1; then
  echo "Claude Code command not found: claude" >&2
  echo "Install or restore Claude Code first, then run: ccf" >&2
  exit 127
fi

exec claude "$@"
