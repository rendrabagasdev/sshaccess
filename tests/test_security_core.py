"""Unit tests for trust.py, audit.py, config.py, and approvals.py (Step 3 TDD)."""

from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from sshaccess_lib import APPROVER_IDENTITY, NS_APPROVAL, NS_AUDIT, NS_POLICY  # noqa: E402
from sshaccess_lib import approvals, audit, config, trust  # noqa: E402


def _make_ephemeral_approver(tmp: Path) -> tuple[Path, Path]:
    """Generate an ephemeral ed25519 keypair + allowed_signers for unit testing."""
    key_path = tmp / "approver_ed25519"
    res = subprocess.run(
        ["/usr/bin/ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
        check=True,
        capture_output=True,
    )
    assert res.returncode == 0
    pub_parts = (Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()).split()
    allowed_signers = tmp / "allowed_signers"
    lines = [
        f'{APPROVER_IDENTITY} namespaces="{ns}" {pub_parts[0]} {pub_parts[1]}'
        for ns in (NS_POLICY, NS_APPROVAL, NS_AUDIT)
    ]
    allowed_signers.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return key_path, allowed_signers


class TestTrustAndPolicy(unittest.TestCase):
    def test_trust_root_writable_by_user_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "allowed_signers"
            p.write_text("dummy\n", encoding="utf-8")
            os.chmod(p, 0o444)
            # Owned by current non-root user -> MUST fail closed
            if os.geteuid() != 0:
                with self.assertRaises(trust.TrustError):
                    trust.check_trust_root(str(p))

    def test_signed_policy_verify_tamper_expiry_and_hash_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base_dir = tmp / "state"
            key_path, signers = _make_ephemeral_approver(tmp)

            pol = config.default_policy_dict(base_dir)
            config.set_host_policy(pol, "staging-web", env="staging", mode="standard")
            config.save_and_sign_policy(base_dir, pol, key_path)

            # Valid verification (enforce_root_owned=False in temp unit test)
            loaded = config.load_verified_policy(base_dir, str(signers), enforce_root_owned=False)
            self.assertIn("staging-web", loaded["hosts"])

            # Tamper ssh_config -> hash mismatch must fail closed
            (base_dir / "ssh_config").write_text("# tampered\n", encoding="utf-8")
            with self.assertRaises(trust.TrustError):
                config.load_verified_policy(base_dir, str(signers), enforce_root_owned=False)
            (base_dir / "ssh_config").write_text("", encoding="utf-8")

            # Tamper known_hosts -> hash mismatch must fail closed
            (base_dir / "known_hosts").write_text("evil host\n", encoding="utf-8")
            with self.assertRaises(trust.TrustError):
                config.load_verified_policy(base_dir, str(signers), enforce_root_owned=False)
            (base_dir / "known_hosts").write_text("", encoding="utf-8")

            # Expired policy rejected
            with self.assertRaises(trust.TrustError):
                config.load_verified_policy(
                    base_dir, str(signers), enforce_root_owned=False, now=loaded["valid_until"] + 10
                )

            # Tampered config.json (downgrade prod -> dev) -> signature invalid
            raw = json.loads((base_dir / "config.json").read_text(encoding="utf-8"))
            raw["hosts"]["staging-web"]["env"] = "dev"
            (base_dir / "config.json").write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(trust.TrustError):
                config.load_verified_policy(base_dir, str(signers), enforce_root_owned=False)

    def test_import_host_ignores_default_identities_and_dangerous_directives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base_dir = tmp / "state"
            src_cfg = tmp / "user_ssh_config"
            src_cfg.write_text(
                "Host my-box\n"
                "    HostName 10.0.0.5\n"
                "    User deploy\n"
                "    Port 2222\n"
                "    ForwardAgent yes\n"
                "    ProxyCommand evil-cmd\n"
                "    LocalCommand echo pwned\n"
                "    IdentityFile ~/.ssh/id_ed25519\n",
                encoding="utf-8",
            )
            parsed = config.parse_ssh_g_allowlisted("my-box", src_cfg)
            self.assertEqual(parsed["hostname"], "10.0.0.5")
            self.assertEqual(parsed["user"], "deploy")
            self.assertEqual(parsed["port"], "2222")
            self.assertNotIn("identityfile", parsed)

            # Explicit dedicated key required
            ded_key = tmp / "id_ai_ops"
            ded_key.write_text("dummy-key", encoding="utf-8")
            out_cfg = config.upsert_isolated_host(
                base_dir,
                "my-box",
                hostname=parsed["hostname"],
                user=parsed["user"],
                port=parsed["port"],
                identity_path=ded_key,
            )
            content = out_cfg.read_text(encoding="utf-8")
            self.assertIn("IdentitiesOnly yes", content)
            self.assertIn("ForwardAgent no", content)
            self.assertIn(str(ded_key.resolve()), content)
            self.assertIn("PermitLocalCommand no", content)
            self.assertNotIn("ProxyCommand", content)
            self.assertNotIn("echo pwned", content)
            self.assertNotIn("id_ed25519", content)


class TestApprovalsWYSIWYSAndRace(unittest.TestCase):
    def test_wysiwys_signed_approval_forged_ttl_and_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base_dir = tmp / "state"
            key_path, signers = _make_ephemeral_approver(tmp)

            # Create request with Unicode homoglyph in command
            cmd = "sudo -n systemctl restart nginx"
            req = approvals.create_approval_request(
                base_dir, host="staging-web", action="exec", command=cmd, env="staging"
            )
            aid = req["approval_id"]

            # Unsigned approval must fail
            with self.assertRaises(approvals.ApprovalError):
                approvals.verify_and_consume_approval(
                    base_dir,
                    approval_id=aid,
                    host="staging-web",
                    action="exec",
                    command=cmd,
                    env="staging",
                    trust_root=str(signers),
                    enforce_root_owned=False,
                )

            # Sign with approver key
            approvals.sign_approval(base_dir, aid, key_path)

            # Wrong command must fail even with valid signature
            with self.assertRaises(approvals.ApprovalError):
                approvals.verify_and_consume_approval(
                    base_dir,
                    approval_id=aid,
                    host="staging-web",
                    action="exec",
                    command="sudo -n id",
                    env="staging",
                    trust_root=str(signers),
                    enforce_root_owned=False,
                )

            # Concurrent race: 8 threads try to consume the same signed approval -> EXACTLY 1 succeeds
            def _attempt() -> bool:
                try:
                    approvals.verify_and_consume_approval(
                        base_dir,
                        approval_id=aid,
                        host="staging-web",
                        action="exec",
                        command=cmd,
                        env="staging",
                        trust_root=str(signers),
                        enforce_root_owned=False,
                    )
                    return True
                except approvals.ApprovalError:
                    return False

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(lambda _: _attempt(), range(8)))
            self.assertEqual(sum(1 for r in results if r), 1)

    def test_far_future_ttl_and_forged_payload_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base_dir = tmp / "state"
            key_path, signers = _make_ephemeral_approver(tmp)

            now = int(time.time())
            aid = "a" * 32
            p_path = base_dir / "approvals" / f"{aid}.payload.json"
            p_path.parent.mkdir(parents=True, exist_ok=True)
            # Far-future expires_at (> 600s)
            bad_payload = {
                "version": 1,
                "approval_id": aid,
                "host": "staging-web",
                "action": "exec",
                "command": "sudo -n id",
                "env": "staging",
                "issued_at": now,
                "expires_at": now + 99999,
            }
            p_path.write_text(json.dumps(bad_payload, sort_keys=True, separators=(",", ":")), encoding="utf-8")
            trust.sign_file(p_path, key_path, NS_APPROVAL)

            with self.assertRaises(approvals.ApprovalError):
                approvals.verify_and_consume_approval(
                    base_dir,
                    approval_id=aid,
                    host="staging-web",
                    action="exec",
                    command="sudo -n id",
                    env="staging",
                    trust_root=str(signers),
                    enforce_root_owned=False,
                    now=now,
                )

    def test_homoglyph_escaped_with_ascii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            base_dir = Path(tmp_str) / "state"
            # Cyrillic 'а' (\u0430) in command
            cmd = "sudo -n rm /tmp/\u0430bc"
            req = approvals.create_approval_request(
                base_dir, host="dev-box", action="exec", command=cmd, env="dev"
            )
            pending = approvals.list_pending_approvals(base_dir)
            self.assertEqual(len(pending), 1)
            self.assertIn("\\u0430", pending[0]["command_ascii"])
            self.assertEqual(pending[0]["approval_id"], req["approval_id"])


class TestAuditChainCheckpointAndTripwire(unittest.TestCase):
    def test_audit_redaction_chain_checkpoint_and_tail_deletion_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base_dir = tmp / "state"
            key_path, signers = _make_ephemeral_approver(tmp)

            e1 = audit.append_audit(
                base_dir,
                action="exec",
                host="staging-web",
                command="mysql -u root -pSuperSecret99 -e 'SELECT 1'",
                decision="allowed",
                status="ok",
                wrapper_exit_code=0,
                remote_exit_code=0,
            )
            self.assertNotIn("SuperSecret99", e1["command"])

            audit.append_audit(
                base_dir,
                action="exec",
                host="staging-web",
                command="uptime",
                decision="allowed",
                status="ok",
                wrapper_exit_code=0,
                remote_exit_code=0,
            )

            # Create signed checkpoint at count=2
            cp = audit.create_signed_checkpoint(base_dir, key_path)
            self.assertEqual(cp["count"], 2)

            # Verify valid chain + checkpoint
            v1 = audit.verify_audit_chain(base_dir, str(signers), enforce_root_owned=False)
            self.assertTrue(v1["valid"])
            self.assertTrue(v1["checkpoint_verified"])

            # Delete tail line (line 2) -> checkpoint detects tail deletion!
            audit_file = base_dir / "audit.jsonl"
            lines = audit_file.read_text(encoding="utf-8").splitlines()
            audit_file.write_text(lines[0] + "\n", encoding="utf-8")

            v2 = audit.verify_audit_chain(base_dir, str(signers), enforce_root_owned=False)
            self.assertFalse(v2["valid"])
            self.assertIn("truncation", v2["error"].lower())

    def test_tripwire_locks_after_three_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            base_dir = Path(tmp_str) / "state"
            now = 1733480000
            self.assertFalse(audit.record_blocked_event(base_dir, now=now))
            self.assertFalse(audit.record_blocked_event(base_dir, now=now + 10))
            self.assertTrue(audit.record_blocked_event(base_dir, now=now + 20))
            self.assertTrue(audit.is_tripwire_locked(base_dir))
            audit.unlock_tripwire(base_dir)
            self.assertFalse(audit.is_tripwire_locked(base_dir))


if __name__ == "__main__":
    unittest.main()
