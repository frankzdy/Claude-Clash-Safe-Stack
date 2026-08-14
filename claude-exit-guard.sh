#!/usr/bin/env bash
set -euo pipefail

EXPECTED_IP="${CLAUDE_EXPECTED_EXIT_IP:-REDACTED_EXIT_IP}"
EXPECTED_GROUP="${CLAUDE_EXPECTED_GROUP:-VM2-Claude-NY}"
EXPECTED_NODE="${CLAUDE_EXPECTED_NODE:-VM2-Claude-NY-VLESS-REDACTED_EXIT_IP}"
SOCKET="${MIHOMO_SOCKET:-/tmp/verge/verge-mihomo.sock}"
PROXY="${CLAUDE_GUARD_PROXY:-http://127.0.0.1:17890}"
EXIT_CHECK_URL="${CLAUDE_EXIT_CHECK_URL:-https://api.ipify.org}"
ACTIVE_CLAUDE_TRACE="${CLAUDE_GUARD_ACTIVE_TRACE:-0}"
TRACE_URL="${CLAUDE_TRACE_URL:-https://claude.ai/cdn-cgi/trace}"
LOG_DIR="/Users/mac/Personal/70_Systems/Network/Clash/clash-config/monitoring"
LOG_FILE="$LOG_DIR/claude-exit-guard.jsonl"

notify_block() {
  local message="$1"
  /usr/bin/osascript -e 'display alert "Claude 出口保护已阻止打开" message "'"${message//\"/\\\"}"'" as critical' >/dev/null 2>&1 || true
}

log_event() {
  local status="$1"
  local reason="$2"
  mkdir -p "$LOG_DIR"
  ruby -rjson -rtime -e 'puts({ts: Time.now.iso8601, status: ARGV[0], reason: ARGV[1], expected_ip: ARGV[2]}.to_json)' \
    "$status" "$reason" "$EXPECTED_IP" >> "$LOG_FILE" 2>/dev/null || true
}

fail() {
  local message="$1"
  log_event "blocked" "$message"
  echo "Claude exit guard blocked launch: $message" >&2
  notify_block "$message"
  exit 78
}

command -v curl >/dev/null 2>&1 || fail "curl 不可用，无法验证出口"
command -v ruby >/dev/null 2>&1 || fail "ruby 不可用，无法解析 Mihomo 状态"
[[ -S "$SOCKET" ]] || fail "Mihomo socket 不存在：$SOCKET"

CONFIG_JSON="$(curl --silent --show-error --max-time 3 --unix-socket "$SOCKET" http://unix/configs)" \
  || fail "无法读取 Mihomo /configs"

CONFIG_CHECK="$(printf '%s' "$CONFIG_JSON" | ruby -rjson -e '
  j = JSON.parse(STDIN.read)
  problems = []
  problems << "mode=#{j["mode"]}" unless j["mode"] == "rule"
  problems << "tun=false" unless j.dig("tun", "enable") == true
  problems << "strict-route=false" unless j.dig("tun", "strict-route") == true
  problems << "ipv6=true" unless j["ipv6"] == false
  problems << "sniffing=false" unless j["sniffing"] == true
  puts problems.join(",")
')" || fail "无法解析 Mihomo /configs"
[[ -z "$CONFIG_CHECK" ]] || fail "Mihomo 运行态异常：$CONFIG_CHECK"

PROXIES_JSON="$(curl --silent --show-error --max-time 3 --unix-socket "$SOCKET" http://unix/proxies)" \
  || fail "无法读取 Mihomo /proxies"

PROXY_CHECK="$(printf '%s' "$PROXIES_JSON" | ruby -rjson -e '
  expected_group, expected_node = ARGV
  proxies = JSON.parse(STDIN.read).fetch("proxies")
  group = proxies[expected_group]
  node = proxies[expected_node]
  problems = []
  problems << "missing_group=#{expected_group}" unless group
  problems << "missing_node=#{expected_node}" unless node
  if group
    problems << "#{expected_group}.alive=false" unless group["alive"] == true
    problems << "#{expected_group}.now=#{group["now"]}" unless group["now"] == expected_node
    problems << "#{expected_group}.members=#{Array(group["all"]).join("|")}" unless group["all"] == [expected_node]
  end
  problems << "#{expected_node}.alive=false" if node && node["alive"] != true
  puts problems.join(",")
' "$EXPECTED_GROUP" "$EXPECTED_NODE")" || fail "无法解析 Mihomo /proxies"
[[ -z "$PROXY_CHECK" ]] || fail "Claude 节点选择异常：$PROXY_CHECK"

RULES_JSON="$(curl --silent --show-error --max-time 3 --unix-socket "$SOCKET" http://unix/rules)" \
  || fail "无法读取 Mihomo /rules"

RULE_CHECK="$(printf '%s' "$RULES_JSON" | ruby -rjson -e '
  expected_group = ARGV[0]
  rules = JSON.parse(STDIN.read).fetch("rules")
  hosts = %w[claude.ai anthropic.com challenges.cloudflare.com hcaptcha.com accounts.google.com oauth2.googleapis.com]
  problems = []
  hosts.each do |host|
    rule = rules.find do |r|
      type = r["type"]
      payload = r["payload"].to_s
      (type == "Domain" && payload == host) ||
        (type == "DomainSuffix" && (host == payload || host.end_with?("." + payload)))
    end
    problems << "#{host}=NO_MATCH" unless rule
    problems << "#{host}->#{rule["proxy"]}" if rule && rule["proxy"] != expected_group
  end
  puts problems.join(",")
' "$EXPECTED_GROUP")" || fail "无法解析 Mihomo /rules"
[[ -z "$RULE_CHECK" ]] || fail "Claude 关键规则异常：$RULE_CHECK"

if [[ "$ACTIVE_CLAUDE_TRACE" == "1" ]]; then
  TRACE="$(curl --silent --show-error --max-time 8 --proxy "$PROXY" "$TRACE_URL")" \
    || fail "无法通过 Clash 访问 Claude trace"
  OBSERVED_IP="$(printf '%s\n' "$TRACE" | awk -F= '$1=="ip"{print $2; exit}')"
  OBSERVED_LOC="$(printf '%s\n' "$TRACE" | awk -F= '$1=="loc"{print $2; exit}')"
  OBSERVED_COLO="$(printf '%s\n' "$TRACE" | awk -F= '$1=="colo"{print $2; exit}')"
else
  OBSERVED_IP="$(curl --silent --show-error --max-time 8 --proxy "$PROXY" "$EXIT_CHECK_URL" | tr -d '[:space:]')" \
    || fail "无法通过 Clash 检测代理出口"
  OBSERVED_LOC="proxy-check"
  OBSERVED_COLO="non-claude"
fi

[[ "$OBSERVED_IP" == "$EXPECTED_IP" ]] || fail "当前 Claude 出口是 ${OBSERVED_IP:-未知}，不是 $EXPECTED_IP"

log_event "ok" "ip=$OBSERVED_IP loc=${OBSERVED_LOC:-unknown} colo=${OBSERVED_COLO:-unknown}"
echo "Claude exit guard OK: $OBSERVED_IP ${OBSERVED_LOC:-} ${OBSERVED_COLO:-}"
