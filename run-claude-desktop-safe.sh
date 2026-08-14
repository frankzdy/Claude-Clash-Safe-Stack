#!/usr/bin/env bash
set -euo pipefail

GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-exit-guard.sh"
CLAUDE_APP="${CLAUDE_DESKTOP_APP:-/Applications/Claude.app}"
CLAUDE_BIN="$CLAUDE_APP/Contents/MacOS/Claude"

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

"$GUARD"

export HTTP_PROXY="http://127.0.0.1:17890"
export HTTPS_PROXY="http://127.0.0.1:17890"
unset ALL_PROXY all_proxy
export NO_PROXY="localhost,127.0.0.1,::1,.local"
export BROWSER="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-firefox-gate.sh"
export CLAUDE_SAFE_LAUNCH="1"

exec "$CLAUDE_BIN" "$@"
