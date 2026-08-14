#!/usr/bin/env bash
set -euo pipefail

GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-exit-guard.sh"
OPERATION_GUARD="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-operation-guard.py"
OPERATION_GUARD_SHA256="6d8e43679a968ec8b2f3bbef9def4b0edf31f51e5313a4d7e5388cb4f2b60c49"
CLAUDE_SETTINGS="/Users/mac/.claude/settings.json"

fail() {
  echo "VS Code Claude Safe blocked launch: $1" >&2
  exit 78
}

[[ $# -ge 1 ]] || fail "扩展未传入 Claude 私有 CLI 路径。"

CLAUDE_BIN="$1"
shift

[[ "$CLAUDE_BIN" = /* ]] || fail "Claude CLI 路径不是绝对路径。"
[[ -x "$CLAUDE_BIN" ]] || fail "Claude CLI 不可执行：$CLAUDE_BIN"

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
export DISABLE_AUTOUPDATER="1"
export CLAUDE_SAFE_LAUNCH="1"

exec "$CLAUDE_BIN" "$@"
