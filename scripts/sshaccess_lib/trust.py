"""Cryptographic trust root checks, trusted binary runner (R1), and ssh-keygen -Y helpers."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import APPROVER_IDENTITY, DEFAULT_TRUST_ROOT

TRUSTED_BINS: Dict[str, str] = {
    "ssh": "/usr/bin/ssh",
    "ssh-keygen": "/usr/bin/ssh-keygen",
}


class TrustError(Exception):
    """Raised when trust root, trusted binary, or signature verification fails (fail-closed)."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    if not path.is_file():
        return sha256_bytes(b"")
    return sha256_bytes(path.read_bytes())


def check_trusted_binary(name: str) -> str:
    if name not in TRUSTED_BINS:
        raise TrustError(f"Unknown trusted binary: {name}")
    path = TRUSTED_BINS[name]
    try:
        st = os.stat(path)
    except OSError as exc:
        raise TrustError(f"Trusted binary missing: {path} ({exc})") from exc
    if st.st_uid != 0 or (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise TrustError(f"{path} must be root-owned and not group/other-writable")
    if not stat.S_ISREG(st.st_mode) or not os.access(path, os.X_OK):
        raise TrustError(f"{path} is not an executable regular file")
    return path


def clean_env() -> Dict[str, str]:
    """Minimal environment stripped of SSH_ASKPASS, SSH_AUTH_SOCK, LD_*, DYLD_*."""
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "HOME": os.path.expanduser("~"),
    }


def run_trusted(name: str, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    """Run a root-owned system OpenSSH binary with a clean environment (R1)."""
    bin_path = check_trusted_binary(name)
    env = kwargs.pop("env", None)
    if env is None:
        env = clean_env()
    return subprocess.run([bin_path, *args], env=env, shell=False, **kwargs)


def check_trust_root(path: str = DEFAULT_TRUST_ROOT) -> str:
    """Verify trust root file and EVERY ancestor up to '/' are root-owned and non-writable by group/other."""
    if not os.path.isfile(path):
        raise TrustError(f"Trust root does not exist: {path}")
    cur = os.path.realpath(path)
    euid = os.geteuid()
    while True:
        try:
            st = os.stat(cur)
        except OSError as exc:
            raise TrustError(f"Cannot stat trust root ancestor {cur}: {exc}") from exc
        if st.st_uid != 0 or (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            raise TrustError(
                f"Trust root path {cur} must be root-owned and not group/other-writable"
            )
        if euid != 0 and os.access(cur, os.W_OK):
            raise TrustError(f"Trust root path {cur} is writable by current user (uid={euid})")
        if cur == "/":
            break
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return os.path.realpath(path)


def verify_signature(
    payload_bytes: bytes,
    sig_path: Path,
    namespace: str,
    trust_root: str = DEFAULT_TRUST_ROOT,
    *,
    identity: str = APPROVER_IDENTITY,
    enforce_root_owned: bool = True,
) -> None:
    """Verify an ssh-keygen -Y signature against allowed_signers. Raises TrustError on failure."""
    if enforce_root_owned:
        resolved_trust = check_trust_root(trust_root)
    else:
        if not os.path.isfile(trust_root):
            raise TrustError(f"Trust root does not exist: {trust_root}")
        resolved_trust = os.path.realpath(trust_root)

    if not sig_path.is_file():
        raise TrustError(f"Missing signature file: {sig_path}")

    res = run_trusted(
        "ssh-keygen",
        [
            "-Y",
            "verify",
            "-f",
            resolved_trust,
            "-I",
            identity,
            "-n",
            namespace,
            "-s",
            str(sig_path),
        ],
        input=payload_bytes,
        capture_output=True,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise TrustError(f"Signature verification failed ({namespace}): {err or 'invalid signature'}")


def sign_file(
    file_path: Path,
    approver_key: Path,
    namespace: str,
    *,
    ssh_keygen_bin: Optional[str] = None,
) -> Path:
    """Sign file_path using ssh-keygen -Y sign. Creates <file_path>.sig.

    Note: Interactive signing by human may optionally use a custom ssh-keygen binary
    (e.g., Homebrew OpenSSH for FIDO -sk keys on macOS). Verification ALWAYS uses
    root-owned /usr/bin/ssh-keygen.
    """
    if not file_path.is_file():
        raise TrustError(f"Cannot sign missing file: {file_path}")
    if not approver_key.is_file():
        raise TrustError(f"Approver private key not found: {approver_key}")

    args = ["-Y", "sign", "-f", str(approver_key), "-n", namespace, str(file_path)]
    if ssh_keygen_bin:
        res = subprocess.run([ssh_keygen_bin, *args], shell=False)
    else:
        # Preserve TTY for interactive passphrase prompt; scrub dangerous vars
        env = clean_env()
        if "TERM" in os.environ:
            env["TERM"] = os.environ["TERM"]
        bin_path = check_trusted_binary("ssh-keygen")
        res = subprocess.run([bin_path, *args], env=env, shell=False)

    if res.returncode != 0:
        raise TrustError(f"ssh-keygen -Y sign failed with exit code {res.returncode}")

    sig_path = Path(f"{file_path}.sig")
    if not sig_path.is_file():
        raise TrustError(f"Expected signature file not created: {sig_path}")
    try:
        os.chmod(sig_path, 0o600)
    except OSError:
        pass
    return sig_path
