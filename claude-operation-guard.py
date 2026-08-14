#!/usr/bin/env python3
"""Lightweight PreToolUse guard for Claude Code running through Safe Cursor."""

import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple


GUARD_ROOT = Path("/Users/mac/Personal/70_Systems/Network/Clash/claude配置")
SETTINGS = Path("/Users/mac/.claude/settings.json")
USER_HOME = Path("/Users/mac")
BROWSER_ROUTER = Path("/Users/mac/.local/bin/ai-browser-open")
BROWSER_GUARD = GUARD_ROOT / "claude-bash-browser-guard.sh"
BROWSER_DETECTOR = GUARD_ROOT / "claude-bash-browser-guard.py"
FIREFOX_GATE = GUARD_ROOT / "claude-firefox-gate.sh"
FIREFOX_OPEN = GUARD_ROOT / "open-claude-firefox.sh"
EXIT_GUARD = GUARD_ROOT / "claude-exit-guard.sh"
HOOK_EVENT = "PreToolUse"

CHAIN_FILE_HASHES = {
    BROWSER_GUARD: "0ab18ec7f61c12002547e11158750f049c0351864cb28f56381ce0603150be37",
    BROWSER_DETECTOR: "0c1b30f6ed58b9df916ccfd56dcd21b1eb148b1995d1e4b1d83c7f4f53f799ce",
    BROWSER_ROUTER: "9475d455d3a1f4827bbd3368b22873e666f2ff742170e60031c84c9270406032",
    FIREFOX_GATE: "8b432147b8cac3bbf9e4b29be0ab9a68111d3823d3725dea54a71975ee7a9856",
    FIREFOX_OPEN: "fec25e46e727500b3ea55a72c04466e8e5159552f829dc8e87dcba55e8dd709d",
    EXIT_GUARD: "e5dbef93f2cc3f6857a8c658993c6c86bf7a43b2f6c9c6b0b0412f73dd9c1991",
}

EXPECTED_SETTINGS_ENV = {
    "HTTP_PROXY": "http://127.0.0.1:17890",
    "HTTPS_PROXY": "http://127.0.0.1:17890",
    "NO_PROXY": "localhost,127.0.0.1,::1,.local",
    "BROWSER": str(BROWSER_ROUTER),
    "DISABLE_AUTOUPDATER": "1",
}

EXPECTED_HOOKS = {
    "Bash": str(BROWSER_GUARD),
    r"^(Bash|Edit|Write|NotebookEdit|MultiEdit|mcp__.*figma.*__.*)$": str(
        GUARD_ROOT / "claude-operation-guard.py"
    ),
}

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
    BROWSER_ROUTER,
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
    path = (
        Path(configured)
        if configured
        else Path.home() / ".local" / "state" / "claude-operation-guard"
    )
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def lease_secret() -> bytes:
    directory = lease_directory()
    secret_file = directory / "secret"
    try:
        secret = secret_file.read_bytes()
    except OSError:
        secret = b""
    if len(secret) >= 32:
        return secret
    secret = secrets.token_bytes(32)
    temporary = directory / f".secret.{os.getpid()}"
    temporary.write_bytes(secret)
    temporary.chmod(0o600)
    try:
        temporary.replace(secret_file)
    except OSError:
        try:
            existing = secret_file.read_bytes()
            if len(existing) >= 32:
                return existing
        except OSError:
            pass
        raise
    secret_file.chmod(0o600)
    return secret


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
    return hmac.new(lease_secret(), raw.encode("utf-8"), hashlib.sha256).hexdigest()


def lease_exists(key: str) -> bool:
    path = lease_directory() / key
    try:
        return (
            path.is_file()
            and hmac.compare_digest(
                path.read_text(encoding="utf-8").strip(),
                key,
            )
        )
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
            r"(?i)(^|[;&|\s]\s*)(rm|mv|cp|chmod|chown|install|tee)\b|"
            r"\bsed\s+-[^\n]*i\b|\bperl\s+-[^\n]*p?i\b|(^|[^<])>{1,2}",
            command,
        )
        or re.search(
            r"(?i)\bopen\s*\([^)]*,\s*[\"'][wax+]|"
            r"\.(?:write_text|write_bytes)\s*\(|"
            r"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)\s*\(|"
            r"\bFile\.(?:write|open)\s*\(",
            command,
        )
    )


def normalize_command_paths(command: str) -> str:
    normalized = command.replace("${HOME}", str(USER_HOME)).replace(
        "$HOME", str(USER_HOME)
    )
    return re.sub(r"(?<![A-Za-z0-9_])~(?=/)", str(USER_HOME), normalized)


def git_operation(command: str) -> Optional[str]:
    pattern = re.compile(
        r"(?:^|[;&|]\s*)"
        r"(?:env(?:\s+-\S+|\s+[A-Za-z_][A-Za-z0-9_]*=\S+)*\s+)?"
        r"(?:command\s+(?:--\s+)?)?"
        r"git"
        r"(?:\s+(?:-C(?:=[^=\s]+|\s+\S+)|-c(?:=[^=\s]+|\s+\S+)|"
        r"-[Cc]\S+|"
        r"--git-dir(?:=\S+|\s+\S+)|--work-tree(?:=\S+|\s+\S+)))*"
        r"\s+(push|pull|merge|rebase)\b",
        re.IGNORECASE,
    )
    match = pattern.search(command)
    return match.group(1).lower() if match else None


def subprocess_scripts(command: str) -> list:
    patterns = (
        r"\b(?:bash|sh|zsh)\s+-c\s+([\"'])(.*?)\1",
        r"\b(?:python[0-9.]*)\s+-c\s+([\"'])(.*?)\1",
        r"\bnode\s+-e\s+([\"'])(.*?)\1",
        r"\bruby\s+-e\s+([\"'])(.*?)\1",
        r"\bosascript\s+-e\s+([\"'])(.*?)\1",
        r"\bos\.system\s*\(\s*([\"'])(.*?)\1\s*\)",
    )
    scripts = []
    for pattern in patterns:
        for match in re.finditer(pattern, command, re.IGNORECASE):
            scripts.append(match.group(2))
    return scripts


def has_write_to_protected_path(command: str) -> bool:
    normalized = normalize_command_paths(command)
    protected_markers = tuple(
        str(path).lower() for path in PROTECTED_PATHS if str(path)
    )
    if any(marker in normalized.lower() for marker in protected_markers):
        if write_like_command(normalized):
            return True
        for script in subprocess_scripts(normalized):
            if script and has_write_to_protected_path(script):
                return True
    return False


def classify_bash(command: str) -> Tuple[str, str, str]:
    compact = " ".join(command.split())
    normalized = normalize_command_paths(compact)
    lower = normalized.lower()
    git_action = git_operation(normalized)

    if git_action == "push":
        if re.search(
            r"(?:^|\s)(?:--force(?:-with-lease)?|-f)(?:\s|=|$)",
            lower,
            re.IGNORECASE,
        ):
            return "deny", "强制推送已阻止", compact
        if re.search(r"(?:^|\s)--delete(?:\s|$)|\s:\S+", lower, re.IGNORECASE):
            return "deny", "远程分支删除已阻止", compact

    red_lines = (
        (r"(^|\s)sudo(\s|$)", "sudo 操作已阻止"),
        (r"\bvercel\b[^\n]*(--prod|--production)\b|\bnetlify\s+deploy\b[^\n]*--prod\b", "生产部署已阻止"),
        (r"\bsecurity\s+(find-|dump-keychain|export)|\b(cat|head|tail|less|more)\s+[^\n]*(\.ssh/|id_rsa|id_ed25519|login data|cookies)", "凭据访问已阻止"),
        (r"\b(curl|wget)\b[^\n]*\|\s*(ba)?sh\b", "来源不明的远程脚本管道已阻止"),
        (r"\b(rm|find)\b[^\n]*(--delete|-rf|-fr)\b[^\n]*(/\s*$|~|\$home|/users/mac(?:/|\s|$))", "未限定目标的递归删除已阻止"),
        (r"(^|[;&|]\s*)(/opt/homebrew/bin/)?claude(\s|$)", "绕过 ccf 的 Claude 启动已阻止"),
    )
    for pattern, reason in red_lines:
        if re.search(pattern, lower, re.IGNORECASE):
            return "deny", reason, compact

    if has_write_to_protected_path(compact):
        return "deny", "Claude、Cursor 或 Clash 安全配置变更已阻止", compact

    if git_action == "push":
        return "authorize", "Git 推送", compact
    if git_action in {"pull", "merge", "rebase"}:
        return "authorize", "Git 合并或拉取", compact

    yellow = (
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


def validate_settings(settings_path: Path) -> list:
    errors = []
    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, json.JSONDecodeError) as error:
        return [f"settings unreadable or invalid: {error}"]

    env = settings.get("env")
    if not isinstance(env, dict):
        errors.append("settings env is missing")
        env = {}
    for key, expected in EXPECTED_SETTINGS_ENV.items():
        if env.get(key) != expected:
            errors.append(f"settings env drift: {key}")
    for forbidden in ("ALL_PROXY", "all_proxy"):
        if forbidden in env:
            errors.append(f"forbidden proxy setting present: {forbidden}")

    hooks = settings.get("hooks", {}).get("PreToolUse", [])
    registrations = set()
    if isinstance(hooks, list):
        for group in hooks:
            if not isinstance(group, dict):
                continue
            matcher = group.get("matcher")
            for hook in group.get("hooks", []):
                if isinstance(hook, dict) and hook.get("type") == "command":
                    registrations.add((matcher, hook.get("command")))
    for matcher, command in EXPECTED_HOOKS.items():
        if (matcher, command) not in registrations:
            errors.append(f"required PreToolUse hook missing: {matcher}")

    if settings.get("skipDangerousModePermissionPrompt") is not True:
        errors.append("dangerously preference changed")
    return errors


def verify_file_hashes(expected_files: Dict[Path, str]) -> list:
    errors = []
    for path, expected_hash in expected_files.items():
        try:
            if not path.is_file():
                errors.append(f"guard file missing: {path}")
                continue
            if not os.access(path, os.X_OK):
                errors.append(f"guard file is not executable: {path}")
                continue
            actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as error:
            errors.append(f"guard file unreadable: {path}: {error}")
            continue
        if actual_hash != expected_hash:
            errors.append(f"guard hash drift: {path}")
    return errors


def report_check_errors(label: str, errors: list) -> int:
    if errors:
        for error in errors:
            print(f"claude-operation-guard {label} failed: {error}", file=sys.stderr)
        return 1
    return 0


def self_check(settings_path: Path) -> int:
    return report_check_errors("self-check", validate_settings(settings_path))


def chain_check(settings_path: Path) -> int:
    errors = validate_settings(settings_path)
    errors.extend(verify_file_hashes(CHAIN_FILE_HASHES))
    return report_check_errors("chain-check", errors)


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--self-check":
        return self_check(Path(sys.argv[2]))
    if len(sys.argv) == 3 and sys.argv[1] == "--chain-check":
        return chain_check(Path(sys.argv[2]))
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError, TypeError):
        return fail_closed("无法解析 Hook 输入，已失败关闭")
    if not isinstance(payload, dict):
        return fail_closed("无法解析 Hook 输入，已失败关闭")
    return handle(payload)


if __name__ == "__main__":
    raise SystemExit(main())
