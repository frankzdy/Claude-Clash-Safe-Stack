#!/usr/bin/env python3
import hashlib
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "claude-operation-guard.py"
LAUNCHER = ROOT / "run-claude-code-with-firefox.sh"
SETTINGS = Path("/Users/mac/.claude/settings.json")


class OperationGuardIntegrationTest(unittest.TestCase):
    def test_settings_registers_operation_guard_without_disabling_dangerously(self):
        settings = json.loads(SETTINGS.read_text(encoding="utf-8"))
        self.assertIs(settings.get("skipDangerousModePermissionPrompt"), True)
        groups = settings.get("hooks", {}).get("PreToolUse", [])
        commands = [
            hook.get("command")
            for group in groups
            for hook in group.get("hooks", [])
            if isinstance(hook, dict)
        ]
        self.assertIn(str(GUARD), commands)
        self.assertIn(str(ROOT / "claude-bash-browser-guard.sh"), commands)

    def test_launcher_fails_closed_on_guard_drift(self):
        launcher = LAUNCHER.read_text(encoding="utf-8")
        digest = hashlib.sha256(GUARD.read_bytes()).hexdigest()
        self.assertIn(str(GUARD), launcher)
        self.assertIn(digest, launcher)
        self.assertIn("--self-check", launcher)
        self.assertIn("unset CLAUDE_OPERATION_GUARD_TESTING", launcher)
        self.assertIn("exit 78", launcher)


if __name__ == "__main__":
    unittest.main()
