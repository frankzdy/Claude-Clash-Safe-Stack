#!/usr/bin/env python3
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ROUTER = ROOT / "ai-browser-open"
BROWSER_GUARD = ROOT / "claude-bash-browser-guard.sh"


class BrowserRouterTest(unittest.TestCase):
    def run_router(self, url, decision=None):
        self.assertTrue(ROUTER.exists(), "canonical ai-browser-open router is missing")
        env = os.environ.copy()
        env["AI_BROWSER_OPEN_DRY_RUN"] = "1"
        if decision is not None:
            env["AI_BROWSER_OPEN_TEST_DECISION"] = decision
        else:
            env.pop("AI_BROWSER_OPEN_TEST_DECISION", None)
        return subprocess.run(
            [str(ROUTER), url],
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )

    def assert_route(self, url, expected, decision=None):
        result = self.run_router(url, decision)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"ROUTE={expected}")

    def test_ordinary_gmx_google_and_figma_urls_route_to_tabbit(self):
        urls = [
            "https://example.com/reference",
            "https://www.gmx.com/mail/",
            "https://accounts.google.com/signin",
            "https://www.figma.com/oauth?token=must-not-be-printed",
            "https://mcp.figma.com/mcp",
        ]
        for url in urls:
            with self.subTest(url=url):
                self.assert_route(url, "tabbit")

    def test_ambiguous_claude_url_uses_explicit_local_decision(self):
        url = "https://docs.anthropic.com/en/docs/claude-code"
        self.assert_route(url, "tabbit", decision="tabbit")
        self.assert_route(url, "safe-firefox", decision="firefox")

        denied = self.run_router(url, decision="deny")
        self.assertNotEqual(denied.returncode, 0)
        self.assertEqual(denied.stdout, "")

    def test_exact_anthropic_auth0_routes_to_safe_firefox(self):
        self.assert_route(
            "https://anthropic.auth0.com/authorize?state=must-not-be-printed",
            "safe-firefox",
        )

    def test_invalid_and_claude_lookalike_urls_are_rejected(self):
        urls = [
            "javascript:alert(1)",
            "https://user:password@example.com/",
            "https://example.com:bad/",
            "https://example.com\\@evil.test/",
            "https://claude.ai.evil.test/login",
        ]
        for url in urls:
            with self.subTest(url=url):
                result = self.run_router(url)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_dry_run_never_invokes_the_local_dialog(self):
        url = "https://claude.ai/login"
        bin_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, bin_dir, ignore_errors=True)
        stub = bin_dir / "osascript"
        stub.write_text(
            "#!/bin/sh\nprintf 'stub-osascript-was-called\\n' >&2\nexit 99\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["AI_BROWSER_OPEN_DRY_RUN"] = "1"
        env.pop("AI_BROWSER_OPEN_TEST_DECISION", None)
        result = subprocess.run(
            [str(ROUTER), url],
            text=True,
            capture_output=True,
            env=env,
            check=False,
            timeout=5,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("stub-osascript-was-called", result.stderr)
        self.assertNotIn("ROUTE=", result.stdout)


class BashBrowserGuardTest(unittest.TestCase):
    def run_guard(self, command, extra_env=None):
        payload = {"tool_input": {"command": command}}
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [str(BROWSER_GUARD)],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )

    def test_blocks_common_indirect_browser_launches(self):
        commands = [
            "env open https://example.com",
            "command open https://example.com",
            "python3 -m webbrowser https://example.com",
            'python3 -c \'import webbrowser; webbrowser.open("https://example.com")\'',
            "/Applications/Firefox.app/Contents/MacOS/firefox https://example.com",
        ]
        for command in commands:
            with self.subTest(command=command):
                result = self.run_guard(command)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_allows_the_approved_browser_router(self):
        commands = [
            '"$BROWSER" "https://example.com"',
            "/Users/mac/.local/bin/ai-browser-open https://example.com",
        ]
        for command in commands:
            with self.subTest(command=command):
                result = self.run_guard(command)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_blocks_nested_and_interpreter_browser_launches(self):
        commands = [
            "bash -c 'open https://example.com'",
            "sh -c 'open https://example.com'",
            "/usr/bin/env open https://example.com",
            "env -i open https://example.com",
            "command -- open https://example.com",
            "osascript -e 'do shell script \"open https://example.com\"'",
            'python3 -c \'import subprocess; subprocess.run(["open", "https://example.com"])\'',
            'node -e \'require("child_process").exec("open https://example.com")\'',
        ]
        for command in commands:
            with self.subTest(command=command):
                result = self.run_guard(command)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_blocks_direct_firefox_gate_and_opener_invocation(self):
        commands = [
            "/Users/mac/Personal/70_Systems/Network/Clash/claude配置/open-claude-firefox.sh https://claude.ai/",
            "/Users/mac/Personal/70_Systems/Network/Clash/claude配置/claude-firefox-gate.sh https://claude.ai/",
        ]
        for command in commands:
            with self.subTest(command=command):
                result = self.run_guard(command)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_malformed_hook_input_fails_closed(self):
        result = subprocess.run(
            [str(BROWSER_GUARD)],
            input="not-json",
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
