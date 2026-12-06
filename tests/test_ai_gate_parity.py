"""Client-server parity tests between guard.py and references/ai-gate.py (Step 2 TDD)."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from sshaccess_lib import guard  # noqa: E402


def _load_ai_gate():
    spec = importlib.util.spec_from_file_location("ai_gate", str(ROOT / "references" / "ai-gate.py"))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAiGateParity(unittest.TestCase):
    def setUp(self) -> None:
        self.ai_gate = _load_ai_gate()
        corpus_path = ROOT / "tests" / "bypass_corpus.json"
        self.corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        self.read_roots = self.corpus["read_roots"]
        self.policy = guard.export_policy_spec(self.read_roots)

    def test_parity_with_guard_on_bypass_corpus(self) -> None:
        """Every corpus command must yield identical allow/block decisions in guard.py (prod) and ai-gate.py."""
        for case in self.corpus["cases"]:
            cmd = case["command"]
            name = case["name"]
            client_res = guard.classify_command(
                cmd, env="prod", mode="readonly", read_roots=self.read_roots
            )
            try:
                self.ai_gate.validate_command(cmd, self.policy, check_realpath=False)
                server_decision = "allowed"
            except self.ai_gate.GateDenied:
                server_decision = "blocked"

            self.assertEqual(
                server_decision,
                client_res.decision,
                f"Parity mismatch on {name!r}: client={client_res.decision}, server={server_decision}",
            )

    def test_symlink_escape_blocked_on_server(self) -> None:
        """A symlink inside read_roots pointing outside must be blocked by os.path.realpath() in ai-gate.py."""
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp) / "logs"
            root_dir.mkdir()
            secret_file = Path(tmp) / "secret.txt"
            secret_file.write_text("top-secret", encoding="utf-8")
            escape_link = root_dir / "app.log"
            escape_link.symlink_to(secret_file)

            policy = guard.export_policy_spec([str(root_dir)])
            with self.assertRaises(self.ai_gate.GateDenied) as ctx:
                self.ai_gate.validate_command(f"cat {escape_link}", policy, check_realpath=True)
            self.assertEqual(ctx.exception.rule, "spec:symlink_outside_read_roots")

            # Normal file inside read_roots succeeds
            ok_file = root_dir / "ok.log"
            ok_file.write_text("hello", encoding="utf-8")
            argv, paths = self.ai_gate.validate_command(f"cat {ok_file}", policy, check_realpath=True)
            self.assertEqual(argv[0], "cat")
            self.assertEqual(paths, [str(ok_file)])

    def test_server_run_with_caps_truncates_and_kills(self) -> None:
        """run_with_caps must bound output bytes and kill runaway child processes."""
        rc, out, _, truncated, timed_out = self.ai_gate.run_with_caps(
            [sys.executable, "-c", "print('A' * 50000)"],
            timeout=5,
            max_bytes=1024,
        )
        self.assertTrue(truncated)
        self.assertFalse(timed_out)
        self.assertLessEqual(len(out), 1024)

    def test_server_run_with_caps_timeout(self) -> None:
        rc, _, _, _, timed_out = self.ai_gate.run_with_caps(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout=1,
            max_bytes=4096,
        )
        self.assertTrue(timed_out)


if __name__ == "__main__":
    unittest.main()
