#!/usr/bin/env bash
set -euo pipefail

CURSOR_BIN="/Applications/Cursor.app/Contents/MacOS/Cursor"
GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-exit-guard.sh"
OPERATION_GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-operation-guard.py"
OPERATION_GUARD_SHA256="6d8e43679a968ec8b2f3bbef9def4b0edf31f51e5313a4d7e5388cb4f2b60c49"
CLAUDE_SETTINGS="/Users/mac/.claude/settings.json"

notify_block() {
  local message="$1"
  /usr/bin/osascript -e 'display alert "Cursor Claude Safe 已阻止启动" message "'"${message//\"/\\\"}"'" as critical' >/dev/null 2>&1 || true
}

fail() {
  echo "Cursor Claude Safe blocked launch: $1" >&2
  notify_block "$1"
  exit 78
}

[[ -x "$CURSOR_BIN" ]] || fail "未找到 Cursor：/Applications/Cursor.app"

if pgrep -f "/Applications/Cursor.app/Contents/MacOS/Cursor|Cursor Helper" >/dev/null 2>&1; then
  fail "普通 Cursor 已经在运行。请先退出 Cursor，再用安全入口启动。"
fi

operation_guard_actual_sha256="$(/usr/bin/shasum -a 256 "$OPERATION_GUARD" | /usr/bin/awk '{print $1}')"
if [[ ! -x "$OPERATION_GUARD" || "$operation_guard_actual_sha256" != "$OPERATION_GUARD_SHA256" ]]; then
  fail "Claude safety chain drift detected."
fi

if ! /usr/bin/python3 "$OPERATION_GUARD" --chain-check "$CLAUDE_SETTINGS"; then
  fail "Claude safety chain is incomplete or has drifted."
fi

"$GUARD"

export HTTP_PROXY="http://127.0.0.1:17890"
export HTTPS_PROXY="http://127.0.0.1:17890"
unset ALL_PROXY all_proxy
export NO_PROXY="localhost,127.0.0.1,::1,.local"
export DISABLE_TELEMETRY="1"
export DISABLE_ERROR_REPORTING="1"
export DISABLE_BUG_COMMAND="1"
export BROWSER="/Users/mac/.local/bin/ai-browser-open"
export CLAUDE_SAFE_LAUNCH="1"

exec "$CURSOR_BIN" "$@"
