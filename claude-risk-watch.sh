#!/usr/bin/env bash
set -euo pipefail

export LANG="${LANG:-en_US.UTF-8}"
export LC_ALL="${LC_ALL:-en_US.UTF-8}"

EXPECTED_IP="${CLAUDE_EXPECTED_EXIT_IP:-REDACTED_EXIT_IP}"
EXPECTED_GROUP="${CLAUDE_EXPECTED_GROUP:-VM2-Claude-NY}"
SOCKET="${MIHOMO_SOCKET:-/tmp/verge/verge-mihomo.sock}"
PROXY="${CLAUDE_GUARD_PROXY:-http://127.0.0.1:17890}"
EXIT_CHECK_URL="${CLAUDE_EXIT_CHECK_URL:-https://api.ipify.org}"
ACTIVE_CLAUDE_TRACE="${CLAUDE_WATCH_ACTIVE_TRACE:-0}"
ACTIVE_EXIT_CHECK="${CLAUDE_WATCH_EXIT_CHECK:-0}"
INTERVAL="${1:-10}"
LOG_DIR="/Users/mac/Personal/70_Systems/Network/Clash/clash-config/monitoring"
EVENTS="$LOG_DIR/claude-risk-watch-events.jsonl"

mkdir -p "$LOG_DIR"

notify_risk() {
  local message="$1"
  /usr/bin/osascript -e 'display notification "'"${message//\"/\\\"}"'" with title "Claude 风险监控"' >/dev/null 2>&1 || true
}

while true; do
  ruby -rjson -rtime -ropen3 -e '
	    socket, proxy, expected_ip, expected_group, events, exit_check_url, active_claude_trace, active_exit_check = ARGV

    def curl_json(socket, path)
      raw, err, status = Open3.capture3("curl", "--silent", "--show-error", "--max-time", "3", "--unix-socket", socket, "http://unix#{path}")
      raise "curl #{path} failed: #{err}" unless status.success?
      JSON.parse(raw)
    end

    now = Time.now.iso8601
    records = []
    notify = []

    begin
      configs = curl_json(socket, "/configs")
      problems = []
      problems << "mode=#{configs["mode"]}" unless configs["mode"] == "rule"
      problems << "tun=false" unless configs.dig("tun", "enable") == true
      problems << "strict-route=false" unless configs.dig("tun", "strict-route") == true
      problems << "ipv6=true" unless configs["ipv6"] == false
      problems << "sniffing=false" unless configs["sniffing"] == true
      records << {
        ts: now,
        level: problems.empty? ? "snapshot" : "risk",
        code: problems.empty? ? "runtime_ok" : "runtime_guard_failed",
        problems: problems,
        mode: configs["mode"],
        ipv6: configs["ipv6"],
        tun: configs.dig("tun", "enable"),
        strict_route: configs.dig("tun", "strict-route")
      }
      notify << "Mihomo运行态异常: #{problems.join(",")}" unless problems.empty?
    rescue => e
      records << { ts: now, level: "risk", code: "runtime_unreadable", error: e.message }
      notify << "无法读取Mihomo运行态"
    end

	    if active_exit_check == "1" || active_claude_trace == "1"
	      begin
	        if active_claude_trace == "1"
	          trace, err, status = Open3.capture3("curl", "--silent", "--show-error", "--max-time", "8", "--proxy", proxy, "https://claude.ai/cdn-cgi/trace")
	          ip = trace.lines.find { |line| line.start_with?("ip=") }&.split("=", 2)&.last&.strip
	          loc = trace.lines.find { |line| line.start_with?("loc=") }&.split("=", 2)&.last&.strip
	          colo = trace.lines.find { |line| line.start_with?("colo=") }&.split("=", 2)&.last&.strip
	          check_code = "claude_trace_exit_ok"
	        else
	          body, err, status = Open3.capture3("curl", "--silent", "--show-error", "--max-time", "8", "--proxy", proxy, exit_check_url)
	          ip = body.strip
	          loc = "proxy-check"
	          colo = "non-claude"
	          check_code = "proxy_exit_ok"
	        end
	        ok = (status.success? && ip == expected_ip)
	        records << {
	          ts: now,
	          level: ok ? "snapshot" : "risk",
	          code: ok ? check_code : "exit_mismatch",
	          expected_ip: expected_ip,
	          observed_ip: ip,
	          loc: loc,
	          colo: colo
	        }
	        notify << "代理出口异常: #{ip || "unknown"} != #{expected_ip}" unless ok
	      rescue => e
	        records << { ts: now, level: "risk", code: "exit_check_failed", error: e.message, expected_ip: expected_ip }
	        notify << "代理出口检测失败"
	      end
	    else
	      records << { ts: now, level: "snapshot", code: "active_exit_check_disabled" }
	    end

    begin
      connections = curl_json(socket, "/connections").fetch("connections") || []
      patterns = [
        /(^|\.)claude\.ai\z/i, /(^|\.)claude\.com\z/i, /(^|\.)clau\.de\z/i,
        /(^|\.)anthropic\.com\z/i, /(^|\.)anthropicusercontent\.com\z/i,
        /(^|\.)claudeusercontent\.com\z/i, /(^|\.)challenges\.cloudflare\.com\z/i,
        /(^|\.)hcaptcha\.com\z/i, /(^|\.)auth0\.com\z/i,
        /(^|\.)accounts\.google\.com\z/i, /(^|\.)oauth2\.googleapis\.com\z/i,
        /(^|\.)oauth\.googleusercontent\.com\z/i
      ]
      connections.each do |conn|
        metadata = conn["metadata"] || {}
        host = [metadata["host"], metadata["sniffHost"]].find { |v| v.to_s != "" }.to_s.downcase
        next if host.empty?
        next unless patterns.any? { |pattern| host.match?(pattern) }
        chains = conn["chains"] || []
        ok = chains.include?(expected_group)
        record = {
          ts: now,
          level: ok ? "info" : "risk",
          code: ok ? "claude_related_on_expected_group" : "claude_related_wrong_group",
          host: host,
          rule: conn["rule"],
          rule_payload: conn["rulePayload"],
          chains: chains,
          network: metadata["network"],
          type: metadata["type"]
        }
        records << record
        notify << "#{host} 未走 #{expected_group}" unless ok
      end
    rescue => e
      records << { ts: now, level: "risk", code: "connections_unreadable", error: e.message }
      notify << "无法读取Mihomo连接"
    end

    File.open(events, "a") { |file| records.each { |record| file.puts(JSON.generate(record)) } }
    puts "sample=#{now} records=#{records.size} risks=#{records.count { |r| r[:level] == "risk" || r["level"] == "risk" }} out=#{events}"
    warn notify.uniq.join("\n") unless notify.empty?
	  ' "$SOCKET" "$PROXY" "$EXPECTED_IP" "$EXPECTED_GROUP" "$EVENTS" "$EXIT_CHECK_URL" "$ACTIVE_CLAUDE_TRACE" "$ACTIVE_EXIT_CHECK" 2> >(while IFS= read -r line; do [[ -n "$line" ]] && notify_risk "$line"; echo "$line" >&2; done)

  if [[ "${CLAUDE_WATCH_ONCE:-0}" == "1" ]]; then
    break
  fi
  sleep "$INTERVAL"
done
