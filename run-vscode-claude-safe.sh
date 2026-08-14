#!/usr/bin/env bash
set -euo pipefail

GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-exit-guard.sh"

fail() {
  echo "VS Code Claude Safe blocked launch: $1" >&2
  exit 78
}

[[ $# -ge 1 ]] || fail "扩展未传入 Claude 私有 CLI 路径。"

CLAUDE_BIN="$1"
shift

[[ "$CLAUDE_BIN" = /* ]] || fail "Claude CLI 路径不是绝对路径。"
[[ -x "$CLAUDE_BIN" ]] || fail "Claude CLI 不可执行：$CLAUDE_BIN"

"$GUARD"

export HTTP_PROXY="http://127.0.0.1:17890"
export HTTPS_PROXY="http://127.0.0.1:17890"
unset ALL_PROXY all_proxy
export NO_PROXY="localhost,127.0.0.1,::1,.local"
export BROWSER="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-firefox-gate.sh"
export DISABLE_AUTOUPDATER="1"
export CLAUDE_SAFE_LAUNCH="1"

exec "$CLAUDE_BIN" "$@"
