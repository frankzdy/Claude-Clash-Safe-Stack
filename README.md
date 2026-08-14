# Claude Clash Safe Stack

Local macOS guard chain for using Claude Code, Safe Firefox, and Claude Desktop through a single fixed Clash exit, with purpose-aware browser routing and a lightweight operation guard.

> Security note: this public copy has been sanitized. The real exit IP, node name, and Clash profile UID are redacted. Set `CLAUDE_EXPECTED_EXIT_IP`, `CLAUDE_EXPECTED_NODE`, `CLAUDE_EXPECTED_GROUP`, and the Clash profile yourself, then recompute the SHA-256 chain in `claude-operation-guard.py` and the safe launchers. Do not commit your real exit IP or proxy credentials.

## History

- Commit 1 (first version): original guard scripts before optimization.
- Commit 2 (optimized version): purpose-aware `ai-browser-open` router, Python browser-launch detector, git/shell normalization in the operation guard, HMAC-backed task leases, and full chain verification in all four safe launchers.
