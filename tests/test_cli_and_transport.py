"""Unit tests for transport.py, ssh_ctl.py JSON contract, and ssh_admin.py (Step 4 TDD)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from sshaccess_lib import EXIT_INVALID_ARGS, EXIT_TRUST_ERROR  # noqa: E402
from sshaccess_lib import transport  # noqa: E402


class TestTransport(unittest.TestCase):
    def test_hardened_ssh_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp)
            args = transport.build_ssh_base_args(base_dir, use_control_master=True)
            joined = " ".join(args)
            for required in (
                "BatchMode=yes",
                "StrictHostKeyChecking=yes",
                "IdentitiesOnly=yes",
                "ForwardAgent=no",
                "ForwardX11=no",
                "ClearAllForwardings=yes",
                "PermitLocalCommand=no",
                "ControlMaster=auto",
                "%C",
            ):
                self.assertIn(required, joined)

    def test_popen_bounded_truncates_and_times_out(self) -> None:
        rc, out, _, truncated, timed_out, _ = transport.run_popen_bounded(
            [sys.executable, "-c", "print('X' * 100000)"],
            timeout=5,
            max_output_bytes=2048,
        )
        self.assertTrue(truncated)
        self.assertFalse(timed_out)
        self.assertLessEqual(len(out), 2048)

        _, _, _, _, timed_out2, _ = transport.run_popen_bounded(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout=1,
            max_output_bytes=4096,
        )
        self.assertTrue(timed_out2)

    def test_logs_command_builder(self) -> None:
        # Gated host uses native ai-gate-logs verb
        cmd_gated = transport.build_logs_command(
            gated=True, read_roots=["/var/log"], service="nginx.service", lines=50
        )
        self.assertEqual(cmd_gated, "ai-gate-logs --lines 50 --service nginx.service")

        # Ungated host uses grep -F -e <pat> --
        cmd_ungated = transport.build_logs_command(
            gated=False, read_roots=["/var/log"], file_path="/var/log/app.log", lines=20, grep="-v"
        )
        self.assertIn("grep -F -e -v --", cmd_ungated)

        # Outside read_roots rejected
        with self.assertRaises(PermissionError):
            transport.build_logs_command(gated=True, read_roots=["/var/log"], file_path="/etc/passwd")

        # Traversal rejected
        with self.assertRaises(PermissionError):
            transport.build_logs_command(gated=True, read_roots=["/var/log"], file_path="/var/log/../../etc/shadow")

        # Invalid unit name rejected
        with self.assertRaises(ValueError):
            transport.build_logs_command(gated=True, read_roots=["/var/log"], service="nginx;id")


class TestCliJsonContract(unittest.TestCase):
    def test_argparse_error_returns_json_and_exit_75(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, SSHACCESS_CONFIG_DIR=tmp)
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "ssh_ctl.py"), "unknown-subcmd"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, EXIT_INVALID_ARGS)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["status"], "invalid_args")
            self.assertEqual(payload["wrapper_exit_code"], EXIT_INVALID_ARGS)
            self.assertIsNone(payload["remote_exit_code"])

    def test_missing_trust_root_fails_closed_json_exit_79(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, SSHACCESS_CONFIG_DIR=tmp)
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "ssh_ctl.py"), "hosts"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, EXIT_TRUST_ERROR)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["status"], "trust_error")
            self.assertEqual(payload["wrapper_exit_code"], EXIT_TRUST_ERROR)

    def test_doctor_emits_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, SSHACCESS_CONFIG_DIR=tmp)
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "ssh_ctl.py"), "doctor"],
                capture_output=True,
                text=True,
                env=env,
            )
            # Without root-owned /etc/sshaccess/allowed_signers, doctor fails closed with 79
            self.assertIn(res.returncode, (0, EXIT_TRUST_ERROR))
            payload = json.loads(res.stdout)
            self.assertIn("trusted_binaries", payload["data"])
            self.assertIn("control_path", payload["data"])
            self.assertIn("sealed_install", payload["data"])

    def test_admin_cli_refuses_non_tty_for_interactive_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, SSHACCESS_CONFIG_DIR=tmp)
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "ssh_admin.py"), "unlock"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("TTY", res.stderr)


if __name__ == "__main__":
    unittest.main()
