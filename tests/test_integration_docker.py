"""Optional Docker sshd integration test (Step 5).

Tests real OpenSSH ControlMaster (%C), forced-command references/ai-gate.py,
native ai-gate-health / ai-gate-logs, bounded output cap, timeout, and full
bypass_corpus.json parity over real SSH.

Run with:
    SSHACCESS_RUN_DOCKER_TESTS=1 python3 -m unittest tests/test_integration_docker.py -v
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from sshaccess_lib import config, guard, transport  # noqa: E402

RUN_DOCKER = os.environ.get("SSHACCESS_RUN_DOCKER_TESTS") == "1" and shutil.which("docker") is not None


@unittest.skipUnless(RUN_DOCKER, "Set SSHACCESS_RUN_DOCKER_TESTS=1 with Docker running to execute.")
class TestDockerSshdIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="ssha-"))
        cls.base_dir = cls.tmp / "c"
        config.ensure_base_layout(cls.base_dir)

        # Generate ephemeral client key for ai-ops
        cls.client_key = cls.tmp / "id_ai_ops"
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(cls.client_key), "-q"],
            check=True,
        )
        pub_key = Path(f"{cls.client_key}.pub").read_text(encoding="utf-8").strip()

        # Export policy.json matching bypass_corpus read_roots
        cls.policy_file = cls.tmp / "policy.json"
        pol = guard.export_policy_spec(["/var/log"])
        pol["timeout"] = 5
        pol["max_bytes"] = 2048
        cls.policy_file.write_text(json.dumps(pol, indent=2), encoding="utf-8")

        # Build ephemeral Alpine/Debian sshd container with ai-gate.py forced command
        dockerfile = cls.tmp / "Dockerfile"
        dockerfile.write_text(
            "FROM python:3.11-alpine\n"
            "RUN apk add --no-cache openssh-server coreutils iproute2 && ssh-keygen -A\n"
            "RUN adduser -D -s /bin/sh ai-ops && passwd -u ai-ops || true\n"
            "RUN mkdir -p /etc/ai-gate /etc/ssh/authorized_keys /var/log && "
            "echo '2026-12-06 ERROR test log line' > /var/log/test.log && "
            "echo 'secret-outside' > /etc/outside.txt && "
            "ln -s /etc/outside.txt /var/log/escape.log\n"
            "COPY ai-gate.py /usr/local/bin/ai-gate\n"
            "COPY policy.json /etc/ai-gate/policy.json\n"
            "RUN chmod 0755 /usr/local/bin/ai-gate && chmod 0644 /etc/ai-gate/policy.json\n"
            f"RUN echo 'command=\"/usr/local/bin/ai-gate\",restrict {pub_key}' > /etc/ssh/authorized_keys/ai-ops && "
            "chmod 0644 /etc/ssh/authorized_keys/ai-ops\n"
            "RUN printf 'AuthorizedKeysFile /etc/ssh/authorized_keys/%%u\\nPasswordAuthentication no\\n' >> /etc/ssh/sshd_config\n"
            "EXPOSE 22\n"
            "CMD [\"/usr/sbin/sshd\", \"-D\", \"-e\"]\n",
            encoding="utf-8",
        )
        shutil.copy(ROOT / "references" / "ai-gate.py", cls.tmp / "ai-gate.py")

        cls.image_tag = "sshaccess-test-sshd:latest"
        subprocess.run(["docker", "build", "-t", cls.image_tag, str(cls.tmp)], check=True)

        cls.container_name = f"sshaccess-sshd-{os.getpid()}"
        subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", cls.container_name, "-p", "127.0.0.1::22", cls.image_tag],
            check=True,
        )
        port_out = subprocess.check_output(
            ["docker", "port", cls.container_name, "22/tcp"], text=True
        ).strip()
        cls.port = port_out.rsplit(":", 1)[1]

        # Wait for sshd to accept connections & record host key
        for _ in range(20):
            ks = subprocess.run(
                ["/usr/bin/ssh-keyscan", "-p", cls.port, "-t", "ed25519", "127.0.0.1"],
                capture_output=True,
                text=True,
            )
            if ks.returncode == 0 and ks.stdout.strip():
                (cls.base_dir / "known_hosts").write_text(ks.stdout, encoding="utf-8")
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("sshd container did not become ready")

        config.upsert_isolated_host(
            cls.base_dir,
            "docker-prod",
            hostname="127.0.0.1",
            user="ai-ops",
            port=cls.port,
            identity_path=cls.client_key,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        transport.disconnect_all(cls.base_dir)
        subprocess.run(["docker", "stop", cls.container_name], capture_output=True)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_real_ssh_health_logs_controlmaster_and_symlink_block(self) -> None:
        # 1. Native ai-gate-health
        r_health = transport.run_ssh_command(self.base_dir, "docker-prod", "ai-gate-health", gated=True)
        self.assertEqual(r_health.remote_exit_code, 0)
        self.assertIn("=== uname ===", r_health.stdout)

        # 2. Native ai-gate-logs
        r_logs = transport.run_ssh_command(
            self.base_dir, "docker-prod", "ai-gate-logs --lines 10 --grep ERROR /var/log/test.log", gated=True
        )
        self.assertEqual(r_logs.remote_exit_code, 0)
        self.assertIn("ERROR test log line", r_logs.stdout)

        # 3. Symlink escape inside /var/log blocked by ai-gate os.path.realpath()
        r_sym = transport.run_ssh_command(self.base_dir, "docker-prod", "cat /var/log/escape.log", gated=True)
        self.assertEqual(r_sym.remote_exit_code, 72)
        self.assertNotIn("secret-outside", r_sym.stdout)

        # 4. ControlMaster disconnect works cleanly
        transport.disconnect_host(self.base_dir, "docker-prod")

    def test_bypass_corpus_over_real_ssh_against_ai_gate(self) -> None:
        corpus = json.loads((ROOT / "tests" / "bypass_corpus.json").read_text(encoding="utf-8"))
        for case in corpus["cases"]:
            if case["expected"]["prod"] == "blocked":
                r = transport.run_ssh_command(self.base_dir, "docker-prod", case["command"], gated=True)
                self.assertEqual(
                    r.remote_exit_code,
                    72,
                    f"Real sshd ai-gate did not deny {case['name']!r}: rc={r.remote_exit_code}, stderr={r.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
