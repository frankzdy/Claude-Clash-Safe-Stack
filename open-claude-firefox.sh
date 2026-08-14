#!/usr/bin/env bash
set -euo pipefail

url="${1:-https://claude.ai/}"

/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-exit-guard.sh

if [[ "${CLAUDE_BROWSER_DRY_RUN:-0}" == "1" ]]; then
  echo "Claude Firefox dry run: dedicated profile route accepted"
  exit 0
fi

exec /Applications/Firefox.app/Contents/MacOS/firefox \
  -P Claude \
  -no-remote \
  "$url"
