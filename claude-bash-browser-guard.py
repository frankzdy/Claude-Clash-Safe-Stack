#!/usr/bin/env python3
"""Deterministic browser-launch detector for the Claude Code Bash hook."""

import re
import sys


def _has_url(text: str) -> bool:
    return bool(re.search(r"https?://", text, re.IGNORECASE))


def _open_pattern() -> re.Pattern:
    return re.compile(
        r"(?:^|[;&|]\s*)"
        r"(?:(?:[^\s;&|]+/)?env(?:\s+[^\s;&|]+)*\s+)?"
        r"(?:command\s+(?:--\s+)?)?"
        r"(?:/usr/bin/)?open\b"
        r"[^;&|]*https?://|"
        r"(?:^|[;&|]\s*)"
        r"(?:(?:[^\s;&|]+/)?env(?:\s+[^\s;&|]+)*\s+)?"
        r"(?:command\s+(?:--\s+)?)?"
        r"(?:/usr/bin/)?open\s+-[a-zA-Z]*[ab]\b",
        re.IGNORECASE,
    )


def _script_patterns() -> tuple:
    return (
        re.compile(r"\b(?:bash|sh|zsh)\s+-c\s+([\"'])(.*?)\1", re.IGNORECASE),
        re.compile(r"\bpython[0-9.]*\s+-c\s+([\"'])(.*?)\1", re.IGNORECASE),
        re.compile(r"\bnode\s+-e\s+([\"'])(.*?)\1", re.IGNORECASE),
        re.compile(r"\bosascript\s+-e\s+([\"'])(.*?)\1", re.IGNORECASE),
        re.compile(r"\bos\.system\s*\(\s*([\"'])(.*?)\1\s*\)", re.IGNORECASE),
    )


def _direct_api_patterns() -> tuple:
    return (
        re.compile(
            r"\bwebbrowser\s*\.\s*open\b|\bpython[0-9.]*\s+-m\s+webbrowser\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:subprocess|os)\s*\.\s*(?:run|call|Popen|system)\s*\([^)]*"
            r"(?:open|\"open\"|'open')"
            r"[^)]*https?://",
            re.IGNORECASE,
        ),
        re.compile(
            r"\bchild_process\b[^;]*\b(?:exec|execFile|spawn)\s*\([^)]*"
            r"(?:open|\"open\"|'open')"
            r"[^)]*https?://",
            re.IGNORECASE,
        ),
    )


def _nested_open_patterns() -> tuple:
    return (
        re.compile(r"\bdo\s+shell\s+script\s+([\"'])(.*?)\1", re.IGNORECASE),
    )


def _is_browser_launch(text: str) -> bool:
    if _open_pattern().search(text):
        return True
    if re.search(
        r"/Applications/[^;&|]*(?:Firefox|Safari|Chrome|Chromium|Edge|Arc|Brave|Tabbit)"
        r"[^;&|]*\.app/Contents/MacOS/",
        text,
        re.IGNORECASE,
    ):
        return True
    if re.search(
        r"/Users/mac/Personal/70_Systems/Network/Clash/claude配置/"
        r"(?:open-claude-firefox|claude-firefox-gate)\.sh",
        text,
    ):
        return True
    for pattern in _direct_api_patterns():
        if pattern.search(text):
            return True
    for pattern in _nested_open_patterns():
        for match in pattern.finditer(text):
            inner = match.group(2)
            if "open" in inner.lower() and _has_url(inner):
                return True
    for pattern in _script_patterns():
        for match in pattern.finditer(text):
            if _is_browser_launch(match.group(2)):
                return True
    return False


def main() -> int:
    if len(sys.argv) != 2:
        return 2
    return 1 if _is_browser_launch(sys.argv[1]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
