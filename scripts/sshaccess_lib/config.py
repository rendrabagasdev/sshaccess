"""Signed policy management (config.json + config.json.sig) and isolated ssh_config template import."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import (
    DEFAULT_BASE_DIR,
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_READ_ROOTS,
    DEFAULT_TIMEOUT,
    DEFAULT_TRUST_ROOT,
    MAX_POLICY_VALIDITY_SECONDS,
    NS_POLICY,
)
from .guard import is_valid_alias
from .trust import TrustError, run_trusted, sha256_file, sign_file, verify_signature


def get_base_dir() -> Path:
    raw = os.environ.get("SSHACCESS_CONFIG_DIR", DEFAULT_BASE_DIR)
    return Path(os.path.expanduser(raw))


def get_trust_root() -> str:
    return DEFAULT_TRUST_ROOT


def ensure_base_layout(base_dir: Path) -> None:
    for d in (base_dir, base_dir / "s", base_dir / "approvals"):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    for f in (base_dir / "ssh_config", base_dir / "known_hosts"):
        if not f.exists():
            f.write_text("", encoding="utf-8")
            try:
                os.chmod(f, 0o600)
            except OSError:
                pass


def _canonical_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def default_policy_dict(base_dir: Path) -> Dict[str, Any]:
    ensure_base_layout(base_dir)
    now = int(time.time())
    return {
        "version": 1,
        "serial": 1,
        "issued_at": now,
        "valid_until": now + MAX_POLICY_VALIDITY_SECONDS,
        "ssh_config_sha256": sha256_file(base_dir / "ssh_config"),
        "known_hosts_sha256": sha256_file(base_dir / "known_hosts"),
        "default_timeout": DEFAULT_TIMEOUT,
        "max_output_bytes": DEFAULT_MAX_OUTPUT_BYTES,
        "connect_timeout": DEFAULT_CONNECT_TIMEOUT,
        "extra_blocked_patterns": [],
        "hosts": {},
    }


def load_raw_policy(base_dir: Path) -> Dict[str, Any]:
    cfg_path = base_dir / "config.json"
    if not cfg_path.is_file():
        return default_policy_dict(base_dir)
    return json.loads(cfg_path.read_text(encoding="utf-8"))


def save_and_sign_policy(
    base_dir: Path,
    policy: Dict[str, Any],
    approver_key: Path,
    *,
    validity_days: int = 30,
    ssh_keygen_bin: Optional[str] = None,
) -> Dict[str, Any]:
    """Increment serial, bind ssh_config & known_hosts hashes, write config.json, and sign it."""
    ensure_base_layout(base_dir)
    now = int(time.time())
    validity_sec = min(max(1, validity_days) * 24 * 3600, MAX_POLICY_VALIDITY_SECONDS)
    policy["version"] = 1
    policy["serial"] = int(policy.get("serial", 0)) + 1
    policy["issued_at"] = now
    policy["valid_until"] = now + validity_sec
    policy["ssh_config_sha256"] = sha256_file(base_dir / "ssh_config")
    policy["known_hosts_sha256"] = sha256_file(base_dir / "known_hosts")

    cfg_path = base_dir / "config.json"
    cfg_path.write_bytes(_canonical_bytes(policy))
    try:
        os.chmod(cfg_path, 0o600)
    except OSError:
        pass

    sign_file(cfg_path, approver_key, NS_POLICY, ssh_keygen_bin=ssh_keygen_bin)
    _record_last_serial(base_dir, policy["serial"])
    return policy


def _record_last_serial(base_dir: Path, serial: int) -> None:
    path = base_dir / "last_serial.json"
    try:
        cur = json.loads(path.read_text(encoding="utf-8")).get("serial", 0) if path.is_file() else 0
        if serial > cur:
            path.write_text(json.dumps({"serial": serial}), encoding="utf-8")
            os.chmod(path, 0o600)
    except OSError:
        pass


def load_verified_policy(
    base_dir: Path,
    trust_root: str = DEFAULT_TRUST_ROOT,
    *,
    enforce_root_owned: bool = True,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Load config.json ONLY after verifying signature, TTL bounds, and ssh_config/known_hosts hashes."""
    cfg_path = base_dir / "config.json"
    sig_path = base_dir / "config.json.sig"
    if not cfg_path.is_file():
        raise TrustError(f"Missing signed policy file: {cfg_path}")

    raw_bytes = cfg_path.read_bytes()
    verify_signature(
        raw_bytes,
        sig_path,
        NS_POLICY,
        trust_root=trust_root,
        enforce_root_owned=enforce_root_owned,
    )

    try:
        policy = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise TrustError(f"Invalid policy JSON: {exc}") from exc

    ts = int(now if now is not None else time.time())
    issued_at = int(policy.get("issued_at", 0))
    valid_until = int(policy.get("valid_until", 0))
    if issued_at <= 0 or valid_until <= issued_at:
        raise TrustError("Policy has invalid issued_at/valid_until timestamps")
    if issued_at > ts + 30:
        raise TrustError("Policy issued_at is in the future")
    if valid_until - issued_at > MAX_POLICY_VALIDITY_SECONDS:
        raise TrustError("Policy validity window exceeds maximum 30 days")
    if ts > valid_until:
        raise TrustError("Signed policy has expired; human must re-sign via ssh_admin.py")

    # Verify ssh_config and known_hosts integrity
    actual_ssh_cfg = sha256_file(base_dir / "ssh_config")
    actual_known_hosts = sha256_file(base_dir / "known_hosts")
    if policy.get("ssh_config_sha256") != actual_ssh_cfg:
        raise TrustError("Isolated ssh_config hash mismatch against signed policy")
    if policy.get("known_hosts_sha256") != actual_known_hosts:
        raise TrustError("Isolated known_hosts hash mismatch against signed policy")

    # Best-effort monotonic serial check
    serial = int(policy.get("serial", 0))
    serial_file = base_dir / "last_serial.json"
    if serial_file.is_file():
        try:
            prev_serial = int(json.loads(serial_file.read_text(encoding="utf-8")).get("serial", 0))
            if serial < prev_serial:
                raise TrustError(f"Policy rollback detected: serial {serial} < last seen {prev_serial}")
        except (json.JSONDecodeError, ValueError):
            pass
    _record_last_serial(base_dir, serial)

    return policy


def parse_ssh_g_allowlisted(
    alias: str,
    source_ssh_config: Path,
) -> Dict[str, str]:
    """Run `ssh -G` on source_ssh_config and extract ONLY HostName, User, Port.

    Deliberately ignores IdentityFile, ProxyCommand, ProxyJump, Match exec,
    LocalCommand, ForwardAgent, Include, PKCS11Provider, etc.
    """
    if not is_valid_alias(alias):
        raise ValueError(f"Invalid host alias: {alias!r}")

    args = ["-G"]
    if source_ssh_config.is_file():
        args.extend(["-F", str(source_ssh_config)])
    else:
        args.extend(["-F", "/dev/null"])
    args.extend(["--", alias])

    res = run_trusted("ssh", args, capture_output=True)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"ssh -G failed for {alias!r}: {err}")

    out: Dict[str, str] = {}
    for line in res.stdout.decode("utf-8", errors="replace").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        k, v = parts[0].lower(), parts[1].strip()
        if k in ("hostname", "user", "port") and k not in out:
            out[k] = v
    return out


def render_isolated_host_block(
    alias: str,
    hostname: str,
    user: str,
    port: str,
    identity_path: Path,
    known_hosts_path: Path,
) -> str:
    """Render a strictly allowlisted Host block for ~/.sshaccess/ssh_config."""
    return (
        f"# BEGIN sshaccess host {alias}\n"
        f"Host {alias}\n"
        f"    HostName {hostname}\n"
        f"    User {user}\n"
        f"    Port {port}\n"
        f"    IdentityFile {identity_path}\n"
        f"    IdentitiesOnly yes\n"
        f"    UserKnownHostsFile {known_hosts_path}\n"
        f"    StrictHostKeyChecking yes\n"
        f"    BatchMode yes\n"
        f"    ForwardAgent no\n"
        f"    ForwardX11 no\n"
        f"    ClearAllForwardings yes\n"
        f"    PermitLocalCommand no\n"
        f"# END sshaccess host {alias}\n"
    )


def upsert_isolated_host(
    base_dir: Path,
    alias: str,
    *,
    hostname: str,
    user: str,
    port: str,
    identity_path: Path,
) -> Path:
    """Write or replace an allowlisted Host block in <base_dir>/ssh_config.

    Requires an explicit dedicated identity_path; never copies default ssh -G keys.
    """
    if not is_valid_alias(alias):
        raise ValueError(f"Invalid host alias: {alias!r}")
    resolved_id = Path(os.path.expanduser(str(identity_path))).resolve()
    if not resolved_id.is_file():
        raise FileNotFoundError(f"Explicit --identity key file not found: {resolved_id}")

    ensure_base_layout(base_dir)
    cfg_path = base_dir / "ssh_config"
    known_hosts_path = base_dir / "known_hosts"

    existing = cfg_path.read_text(encoding="utf-8") if cfg_path.is_file() else ""
    begin_marker = f"# BEGIN sshaccess host {alias}\n"
    end_marker = f"# END sshaccess host {alias}\n"

    if begin_marker in existing and end_marker in existing:
        start = existing.index(begin_marker)
        end = existing.index(end_marker) + len(end_marker)
        existing = existing[:start] + existing[end:]

    block = render_isolated_host_block(
        alias=alias,
        hostname=hostname,
        user=user,
        port=str(port),
        identity_path=resolved_id,
        known_hosts_path=known_hosts_path,
    )
    new_content = (existing.rstrip() + "\n\n" + block) if existing.strip() else block
    cfg_path.write_text(new_content, encoding="utf-8")
    try:
        os.chmod(cfg_path, 0o600)
    except OSError:
        pass
    return cfg_path


def remove_isolated_host(base_dir: Path, alias: str) -> None:
    cfg_path = base_dir / "ssh_config"
    if not cfg_path.is_file():
        return
    existing = cfg_path.read_text(encoding="utf-8")
    begin_marker = f"# BEGIN sshaccess host {alias}\n"
    end_marker = f"# END sshaccess host {alias}\n"
    if begin_marker in existing and end_marker in existing:
        start = existing.index(begin_marker)
        end = existing.index(end_marker) + len(end_marker)
        updated = (existing[:start] + existing[end:]).strip()
        cfg_path.write_text((updated + "\n") if updated else "", encoding="utf-8")


def set_host_policy(
    policy: Dict[str, Any],
    alias: str,
    *,
    env: str = "prod",
    mode: str = "readonly",
    read_roots: Optional[Sequence[str]] = None,
    tags: Optional[Sequence[str]] = None,
    description: str = "",
    gated: bool = True,
) -> Dict[str, Any]:
    if not is_valid_alias(alias):
        raise ValueError(f"Invalid host alias: {alias!r}")
    if env not in ("dev", "staging", "prod"):
        raise ValueError(f"Invalid env: {env!r}")
    if mode not in ("standard", "readonly"):
        raise ValueError(f"Invalid mode: {mode!r}")
    hosts = policy.setdefault("hosts", {})
    hosts[alias] = {
        "env": env,
        "mode": mode,
        "read_roots": list(read_roots) if read_roots is not None else list(DEFAULT_READ_ROOTS),
        "tags": sorted(set(tags or [])),
        "description": description,
        "gated": bool(gated),
    }
    return policy


def remove_host_policy(policy: Dict[str, Any], alias: str) -> bool:
    hosts = policy.get("hosts", {})
    if alias in hosts:
        del hosts[alias]
        return True
    return False
