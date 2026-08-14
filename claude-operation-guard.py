#!/usr/bin/env python3
"""Lightweight PreToolUse guard for Claude Code running through Safe Cursor."""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple


GUARD_ROOT = Path("/Users/mac/Personal/70_Systems/Network/Clash/claude配置")
SETTINGS = Path("/Users/mac/.claude/settings.json")
HOOK_EVENT = "PreToolUse"

FIGMA_WRITE_TOOLS = {
    "add_code_connect_map",
    "create_new_file",
    "generate_diagram",
    "generate_figma_design",
    "send_code_connect_mappings",
    "upload_assets",
    "use_figma",
}

PROTECTED_PATHS = (
    Path("/Users/mac/.claude"),
    Path("/Users/mac/.local/bin/ccf"),
    Path("/Users/mac/.local/bin/claude"),
    GUARD_ROOT,
    Path("/Users/mac/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"),
    Path("/Library"),
    Path("/etc"),
    Path("/opt/homebrew"),
    Path("/usr"),
)


def emit_deny(reason: str) -> None:
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": HOOK_EVENT,
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            },
            ensure_ascii=False,
        )
    )


def fail_closed(reason: str) -> int:
    print(f"claude-operation-guard: {reason}", file=sys.stderr)
    return 2


def resolved(path_value: str, cwd: Path) -> Path:
    path = Path(os.path.expanduser(path_value))
    if not path.is_absolute():
        path = cwd / path
    return path.resolve(strict=False)


def is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def protected_path(path: Path) -> bool:
    text = path.name.lower()
    if text == ".env" or text.startswith(".env."):
        return True
    return any(path == item or is_within(path, item) for item in PROTECTED_PATHS)


def redact_target(value: str) -> str:
    value = re.sub(r"(https?://)[^/@\s]+@", r"\1<redacted>@", value)
    value = re.sub(
        r"(?i)(token|key|secret|password|authorization)=([^\s&]+)",
        r"\1=<redacted>",
        value,
    )
    return " ".join(value.split())[:240]


def lease_directory() -> Path:
    configured = os.environ.get("CLAUDE_OPERATION_GUARD_LEASE_DIR")
    path = Path(configured) if configured else Path(f"/tmp/claude-operation-guard-{os.getuid()}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def lease_key(session_id: str, cwd: Path, action: str, target: str) -> str:
    raw = json.dumps(
        {
            "session": session_id,
            "cwd": str(cwd),
            "action": action,
            "target": target,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def lease_exists(key: str) -> bool:
    path = lease_directory() / key
    try:
        return path.is_file() and path.read_text(encoding="utf-8").strip() == key
    except OSError:
        return False


def save_lease(key: str) -> None:
    path = lease_directory() / key
    temporary = lease_directory() / f".{key}.{os.getpid()}"
    temporary.write_text(f"{key}\n", encoding="utf-8")
    temporary.chmod(0o600)
    temporary.replace(path)


def human_decision(action: str, target: str) -> bool:
    if os.environ.get("CLAUDE_OPERATION_GUARD_TESTING") == "1":
        return os.environ.get("CLAUDE_OPERATION_GUARD_TEST_DECISION") == "allow"

    message = (
        "Claude Code 请求任务级授权：\n\n"
        f"操作：{action}\n目标：{redact_target(target)}\n\n"
        "放行后，仅当前 Claude 会话、当前项目和同一目标持续有效。"
    )
    script = """
on run argv
  set promptText to item 1 of argv
  set answer to display dialog promptText buttons {"拒绝", "本任务放行"} default button "拒绝" cancel button "拒绝" with title "Claude 轻量操作门卫" giving up after 45
  if gave up of answer is true then return "DENY"
  if button returned of answer is "本任务放行" then return "ALLOW"
  return "DENY"
end run
"""
    try:
        result = subprocess.run(
            ["/usr/bin/osascript", "-e", script, message],
            text=True,
            capture_output=True,
            timeout=50,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and result.stdout.strip() == "ALLOW"


def authorize_once(payload: Dict[str, Any], action: str, target: str) -> bool:
    session_id = str(payload.get("session_id") or "")
    cwd_text = str(payload.get("cwd") or "")
    if not session_id or not cwd_text:
        return False
    cwd = resolved(cwd_text, Path("/"))
    key = lease_key(session_id, cwd, action, redact_target(target))
    if lease_exists(key):
        return True
    if not human_decision(action, target):
        return False
    save_lease(key)
    return True


def write_like_command(command: str) -> bool:
    return bool(
        re.search(
            r"(?i)(^|[;&|]\s*)(rm|mv|cp|chmod|chown|install|tee)\b|"
            r"\bsed\s+-[^\n]*i\b|\bperl\s+-[^\n]*p?i\b|(^|[^<])>{1,2}",
            command,
        )
    )


def classify_bash(command: str) -> Tuple[str, str, str]:
    compact = " ".join(command.split())
    lower = compact.lower()

    red_lines = (
        (r"(^|\s)sudo(\s|$)", "sudo 操作已阻止"),
        (r"git\s+push\b[^\n]*(--force-with-lease|--force|-f)(\s|$)", "强制推送已阻止"),
        (r"git\s+push\b[^\n]*--delete\b|git\s+push\b[^\n]*:\S+", "远程分支删除已阻止"),
        (r"\bvercel\b[^\n]*(--prod|--production)\b|\bnetlify\s+deploy\b[^\n]*--prod\b", "生产部署已阻止"),
        (r"\bsecurity\s+(find-|dump-keychain|export)|\b(cat|head|tail|less|more)\s+[^\n]*(\.ssh/|id_rsa|id_ed25519|login data|cookies)", "凭据访问已阻止"),
        (r"\b(curl|wget)\b[^\n]*\|\s*(ba)?sh\b", "来源不明的远程脚本管道已阻止"),
        (r"\b(rm|find)\b[^\n]*(--delete|-rf|-fr)\b[^\n]*(/\s*$|~|\$home|/users/mac(?:/|\s|$))", "未限定目标的递归删除已阻止"),
        (r"(^|[;&|]\s*)(/opt/homebrew/bin/)?claude(\s|$)", "绕过 ccf 的 Claude 启动已阻止"),
    )
    for pattern, reason in red_lines:
        if re.search(pattern, lower, re.IGNORECASE):
            return "deny", reason, compact

    protected_markers = (
        "/users/mac/.claude",
        "/users/mac/.local/bin/ccf",
        "/users/mac/.local/bin/claude",
        "/users/mac/personal/70_systems/network/clash/claude配置",
        "clash-verge-rev.clash-verge-rev",
    )
    if write_like_command(compact) and any(marker in lower for marker in protected_markers):
        return "deny", "Claude、Cursor 或 Clash 安全配置变更已阻止", compact

    yellow = (
        (r"\bgit\s+push\b", "Git 推送"),
        (r"\bgit\s+(pull|merge|rebase)\b", "Git 合并或拉取"),
        (r"\b(vercel|netlify\s+deploy)\b", "Preview 部署"),
        (r"\bbrew\s+install\b|\b(npm|pnpm|yarn)\b[^\n]*\s(-g|--global)\b|\bpipx\s+install\b", "全局工具安装"),
        (r"\bdocker\s+compose\s+down\b[^\n]*(-v|--volumes)\b|\bdocker\s+(volume|system)\s+prune\b", "本地容器数据删除"),
    )
    for pattern, action in yellow:
        if re.search(pattern, lower, re.IGNORECASE):
            return "authorize", action, compact

    return "allow", "", compact


def classify_file(payload: Dict[str, Any]) -> Tuple[str, str, str]:
    tool_input = payload.get("tool_input") or {}
    raw_path = str(
        tool_input.get("file_path")
        or tool_input.get("path")
        or tool_input.get("notebook_path")
        or ""
    )
    cwd_text = str(payload.get("cwd") or "")
    if not raw_path or not cwd_text:
        return "deny", "文件目标无法解析，已失败关闭", raw_path or "<empty>"
    cwd = resolved(cwd_text, Path("/"))
    target = resolved(raw_path, cwd)
    if protected_path(target):
        return "deny", "凭据或安全配置文件修改已阻止", str(target)
    if is_within(target, cwd):
        return "allow", "", str(target)
    return "authorize", "项目外文件写入", str(target)


def figma_tool_leaf(tool_name: str) -> Optional[str]:
    if "figma" not in tool_name.lower() or not tool_name.startswith("mcp__"):
        return None
    return tool_name.rsplit("__", 1)[-1]


def classify_figma(payload: Dict[str, Any]) -> Tuple[str, str, str]:
    tool_name = str(payload.get("tool_name") or "")
    leaf = figma_tool_leaf(tool_name)
    if leaf is None:
        return "allow", "", ""
    if leaf not in FIGMA_WRITE_TOOLS:
        return "allow", "", leaf
    tool_input = payload.get("tool_input") or {}
    file_key = str(tool_input.get("fileKey") or tool_input.get("file_key") or "unspecified-file")
    node_id = str(tool_input.get("nodeId") or tool_input.get("node_id") or "whole-file")
    return "authorize", "Figma 写入", f"{file_key} / {node_id} / {leaf}"


def handle(payload: Dict[str, Any]) -> int:
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input")
    if not tool_name or not isinstance(tool_input, dict):
        return fail_closed("工具名称或参数缺失，已失败关闭")

    if tool_name == "Bash":
        command = tool_input.get("command")
        if not isinstance(command, str) or not command.strip():
            return fail_closed("Bash 命令无法解析，已失败关闭")
        decision, reason, target = classify_bash(command)
    elif tool_name in {"Edit", "Write", "NotebookEdit", "MultiEdit"}:
        decision, reason, target = classify_file(payload)
    elif figma_tool_leaf(tool_name) is not None:
        decision, reason, target = classify_figma(payload)
    else:
        return 0

    if decision == "allow":
        return 0
    if decision == "deny":
        emit_deny(reason)
        return 0
    if authorize_once(payload, reason, target):
        return 0
    emit_deny(f"{reason}未获授权；操作未执行")
    return 0


def self_check(settings_path: Path) -> int:
    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        hooks = settings.get("hooks", {}).get("PreToolUse", [])
        commands = [
            hook.get("command")
            for group in hooks
            for hook in group.get("hooks", [])
            if isinstance(hook, dict)
        ]
        if str(Path(__file__).resolve()) not in commands:
            raise ValueError("operation guard hook is not registered")
        if settings.get("skipDangerousModePermissionPrompt") is not True:
            raise ValueError("dangerously preference changed")
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
        print(f"claude-operation-guard self-check failed: {error}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--self-check":
        return self_check(Path(sys.argv[2]))
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError, TypeError):
        return fail_closed("无法解析 Hook 输入，已失败关闭")
    if not isinstance(payload, dict):
        return fail_closed("无法解析 Hook 输入，已失败关闭")
    return handle(payload)


if __name__ == "__main__":
    raise SystemExit(main())
