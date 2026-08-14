#!/usr/bin/env bash
set -euo pipefail

GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-exit-guard.sh"
CLAUDE_APP="${CLAUDE_DESKTOP_APP:-/Applications/Claude.app}"
CLAUDE_BIN="$CLAUDE_APP/Contents/MacOS/Claude"
OPERATION_GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-operation-guard.py"
OPERATION_GUARD_SHA256="6d8e43679a968ec8b2f3bbef9def4b0edf31f51e5313a4d7e5388cb4f2b60c49"
CLAUDE_SETTINGS="/Users/mac/.claude/settings.json"

notify_block() {
  local message="$1"
  /usr/bin/osascript -e 'display alert "Claude Desktop Safe 已阻止启动" message "'"${message//\"/\\\"}"'" as critical' >/dev/null 2>&1 || true
}

fail() {
  echo "Claude Desktop Safe blocked launch: $1" >&2
  notify_block "$1"
  exit 78
}

[[ -x "$CLAUDE_BIN" ]] || fail "未找到 Claude 桌面版。以后安装到 /Applications/Claude.app 后，此入口会自动生效。"

if pgrep -f "/Applications/Claude.app/Contents/MacOS/Claude|Claude Helper" >/dev/null 2>&1; then
  fail "普通 Claude 桌面版已经在运行。请先退出，再用安全入口启动。"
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
export BROWSER="/Users/mac/.local/bin/ai-browser-open"
export CLAUDE_SAFE_LAUNCH="1"

exec "$CLAUDE_BIN" "$@"
