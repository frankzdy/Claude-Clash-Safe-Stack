#!/usr/bin/env python3
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "claude-operation-guard.py"
LAUNCHER = ROOT / "run-claude-code-with-firefox.sh"
SETTINGS = Path("/Users/mac/.claude/settings.json")
ROUTER = Path("/Users/mac/.local/bin/ai-browser-open")
EXPECTED_BROWSER = str(ROUTER)
EXPECTED_ENV = {
    "HTTP_PROXY": "http://127.0.0.1:17890",
    "HTTPS_PROXY": "http://127.0.0.1:17890",
    "NO_PROXY": "localhost,127.0.0.1,::1,.local",
    "BROWSER": EXPECTED_BROWSER,
    "DISABLE_AUTOUPDATER": "1",
}


class OperationGuardIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.temp_dir = Path(self.temp.name)

    def prospective_settings(self):
        settings = json.loads(SETTINGS.read_text(encoding="utf-8"))
        settings.setdefault("env", {})["BROWSER"] = EXPECTED_BROWSER
        return settings

    def run_self_check(self, settings):
        fixture = self.temp_dir / "settings.json"
        fixture.write_text(json.dumps(settings), encoding="utf-8")
        return subprocess.run(
            [str(GUARD), "--self-check", str(fixture)],
            text=True,
            capture_output=True,
            check=False,
        )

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

    def test_structural_self_check_accepts_security_fields_and_user_preferences(self):
        settings = self.prospective_settings()
        settings["model"] = "user-selected-model"
        settings["theme"] = "user-selected-theme"
        result = self.run_self_check(settings)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_structural_self_check_rejects_security_drift(self):
        mutations = {
            "wrong browser": lambda value: value["env"].update(
                {"BROWSER": "/usr/bin/open"}
            ),
            "wrong proxy": lambda value: value["env"].update(
                {"HTTPS_PROXY": "http://127.0.0.1:7890"}
            ),
            "all proxy present": lambda value: value["env"].update(
                {"ALL_PROXY": "socks5://127.0.0.1:7890"}
            ),
            "browser hook missing": lambda value: value["hooks"]["PreToolUse"].pop(
                0
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                settings = self.prospective_settings()
                mutate(settings)
                result = self.run_self_check(settings)
                self.assertNotEqual(result.returncode, 0)

    def test_hash_verifier_detects_file_drift(self):
        spec = importlib.util.spec_from_file_location("operation_guard", GUARD)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(
            hasattr(module, "verify_file_hashes"),
            "operation guard must expose the real chain hash verifier",
        )

        protected = self.temp_dir / "protected.sh"
        protected.write_text("original\n", encoding="utf-8")
        protected.chmod(0o755)
        digest = hashlib.sha256(protected.read_bytes()).hexdigest()
        expected = {protected: digest}
        self.assertEqual(module.verify_file_hashes(expected), [])

        protected.write_text("drifted\n", encoding="utf-8")
        self.assertTrue(module.verify_file_hashes(expected))

    def test_all_safe_launchers_use_the_purpose_aware_router(self):
        launchers = [
            ROOT / "run-claude-code-with-firefox.sh",
            ROOT / "run-cursor-claude-safe.sh",
            ROOT / "run-claude-desktop-safe.sh",
            ROOT / "run-vscode-claude-safe.sh",
        ]
        for launcher in launchers:
            with self.subTest(launcher=launcher.name):
                self.assertIn(
                    f'BROWSER="{EXPECTED_BROWSER}"',
                    launcher.read_text(encoding="utf-8"),
                )

    def test_all_safe_launchers_run_the_full_chain_check(self):
        launchers = [
            ROOT / "run-claude-code-with-firefox.sh",
            ROOT / "run-cursor-claude-safe.sh",
            ROOT / "run-claude-desktop-safe.sh",
            ROOT / "run-vscode-claude-safe.sh",
        ]
        for launcher in launchers:
            with self.subTest(launcher=launcher.name):
                text = launcher.read_text(encoding="utf-8")
                self.assertIn(str(GUARD), text)
                self.assertIn("--chain-check", text)
                self.assertIn("exit 78", text)

    def test_launcher_fails_closed_on_guard_drift(self):
        launcher = LAUNCHER.read_text(encoding="utf-8")
        digest = hashlib.sha256(GUARD.read_bytes()).hexdigest()
        self.assertIn(str(GUARD), launcher)
        self.assertIn(digest, launcher)
        self.assertIn("--chain-check", launcher)
        self.assertIn("unset CLAUDE_OPERATION_GUARD_TESTING", launcher)
        self.assertIn("exit 78", launcher)

    def test_launcher_preflight_only_checks_live_chain_without_starting_claude(self):
        launcher = LAUNCHER.read_text(encoding="utf-8")
        self.assertIn("CLAUDE_SAFETY_PREFLIGHT_ONLY", launcher)

        env = os.environ.copy()
        env["CLAUDE_SAFETY_PREFLIGHT_ONLY"] = "1"
        result = subprocess.run(
            [str(LAUNCHER)],
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Claude safety preflight OK", result.stdout)

    def test_prewritten_lease_without_guard_secret_does_not_skip_authorization(self):
        spec = importlib.util.spec_from_file_location("operation_guard", GUARD)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        lease_dir = self.temp_dir / "leases"
        lease_dir.mkdir(mode=0o700)
        secret_file = lease_dir / "secret"
        secret = b"test-guard-secret"
        secret_file.write_bytes(secret)
        secret_file.chmod(0o600)

        payload = {
            "session_id": "forged-session",
            "cwd": "/Users/mac/project",
        }
        raw = json.dumps(
            {
                "session": "forged-session",
                "cwd": "/Users/mac/project",
                "action": "Git 推送",
                "target": "git push origin main",
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        legacy_key = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        forged = lease_dir / legacy_key
        forged.write_text(f"{legacy_key}\n", encoding="utf-8")
        forged.chmod(0o600)

        os.environ["CLAUDE_OPERATION_GUARD_LEASE_DIR"] = str(lease_dir)
        os.environ["CLAUDE_OPERATION_GUARD_TESTING"] = "1"
        os.environ["CLAUDE_OPERATION_GUARD_TEST_DECISION"] = "deny"
        try:
            authorized = module.authorize_once(payload, "Git 推送", "git push origin main")
        finally:
            os.environ.pop("CLAUDE_OPERATION_GUARD_LEASE_DIR", None)
            os.environ.pop("CLAUDE_OPERATION_GUARD_TESTING", None)
            os.environ.pop("CLAUDE_OPERATION_GUARD_TEST_DECISION", None)
        self.assertFalse(authorized)


if __name__ == "__main__":
    unittest.main()
