#!/usr/bin/env bash
# claude-firefox-gate.sh — human-confirmation gate in front of open-claude-firefox.sh
# Only HTTP(S) URLs on whitelisted Claude-auth domains may reach the dedicated Firefox profile,
# and every open requires an explicit human click within 30 seconds.
# Non-whitelist URL / deny / cancel / timeout => exit 1, no browser launch.
set -euo pipefail

OPEN_FIREFOX="/Users/mac/Personal/70_Systems/Network/Clash/claude配置/open-claude-firefox.sh"

url="${1:-https://claude.ai/}"

# Parse the URL structurally. Reject non-HTTP(S), userinfo, malformed ports,
# control characters, and backslashes before applying the exact host policy.
host="$(/usr/bin/python3 - "$url" <<'PY'
import sys
from urllib.parse import urlsplit

url = sys.argv[1]
if any(ord(char) < 32 or ord(char) == 127 for char in url) or "\\" in url:
    raise SystemExit(1)

parsed = urlsplit(url)
if parsed.scheme.lower() not in {"http", "https"}:
    raise SystemExit(1)
if parsed.username is not None or parsed.password is not None:
    raise SystemExit(1)
if not parsed.hostname:
    raise SystemExit(1)
try:
    parsed.port
except ValueError:
    raise SystemExit(1)

print(parsed.hostname.lower())
PY
)" || {
  echo "claude-firefox-gate: blocked invalid or non-http(s) URL" >&2
  exit 1
}

allowed=0
case "$host" in
  claude.ai|*.claude.ai|claude.com|*.claude.com|claude.app|*.claude.app|clau.de|*.clau.de|anthropic.com|*.anthropic.com|anthropic.auth0.com|accounts.google.com)
    allowed=1 ;;
esac

if [[ "$allowed" != "1" ]]; then
  echo "claude-firefox-gate: blocked non-whitelist host '${host:-<empty>}'" >&2
  exit 1
fi

# Sanitize URL before embedding into AppleScript dialog text.
safe_url="$(printf '%s' "$url" | tr -d '\\"' | cut -c1-200)"

result="$(osascript -e "display dialog \"Claude Code 请求打开守护 Firefox：\n${safe_url}\n\n确认为本人操作才点「放行」（30 秒超时自动拒绝）。\" buttons {\"拒绝\", \"放行\"} default button \"拒绝\" cancel button \"拒绝\" with title \"Claude Firefox Gate\" giving up after 30" 2>/dev/null)" || {
  echo "claude-firefox-gate: denied or cancelled for host '$host'" >&2
  exit 1
}

if [[ "$result" != *"button returned:放行"* || "$result" != *"gave up:false"* ]]; then
  echo "claude-firefox-gate: timeout or unexpected response for host '$host'" >&2
  exit 1
fi

exec "$OPEN_FIREFOX" "$url"
