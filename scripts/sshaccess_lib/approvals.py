"""WYSIWYS cryptographic out-of-band approval workflow via ssh-keygen -Y sign/verify."""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import (
    DEFAULT_APPROVAL_TTL_SECONDS,
    DEFAULT_TRUST_ROOT,
    MAX_APPROVAL_TTL_SECONDS,
    NS_APPROVAL,
)
from .guard import is_valid_approval_id
from .trust import TrustError, sha256_bytes, sign_file, verify_signature


class ApprovalError(Exception):
    """Raised when an approval request is missing, malformed, expired, replayed, or invalid."""


def _canonical_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _approvals_dir(base_dir: Path) -> Path:
    d = base_dir / "approvals"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _payload_path(base_dir: Path, approval_id: str) -> Path:
    if not is_valid_approval_id(approval_id):
        raise ApprovalError(f"Invalid approval_id format: {approval_id!r}")
    return _approvals_dir(base_dir) / f"{approval_id}.payload.json"


def command_confirm_code(command: str) -> str:
    """First 6 hex chars of SHA-256(command) typed by human to prevent approval fatigue."""
    return sha256_bytes(command.encode("utf-8"))[:6]


def create_approval_request(
    base_dir: Path,
    *,
    host: str,
    action: str,
    command: str,
    env: str,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a pending WYSIWYS approval payload containing the full command string."""
    ttl = min(max(30, int(ttl_seconds)), MAX_APPROVAL_TTL_SECONDS)
    ts = int(now if now is not None else time.time())
    approval_id = secrets.token_hex(16)  # 32 lowercase hex chars

    payload: Dict[str, Any] = {
        "version": 1,
        "approval_id": approval_id,
        "host": host,
        "action": action,
        "command": command,
        "env": env,
        "issued_at": ts,
        "expires_at": ts + ttl,
    }

    p_path = _payload_path(base_dir, approval_id)
    p_path.write_bytes(_canonical_bytes(payload))
    try:
        os.chmod(p_path, 0o600)
    except OSError:
        pass
    return payload


def load_approval_payload(
    base_dir: Path,
    approval_id: str,
    *,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Load and validate structural + TTL bounds directly from the signed payload file (WYSIWYS)."""
    p_path = _payload_path(base_dir, approval_id)
    if not p_path.is_file():
        raise ApprovalError(f"Approval request not found: {approval_id}")

    try:
        payload = json.loads(p_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ApprovalError(f"Malformed approval payload: {exc}") from exc

    if payload.get("approval_id") != approval_id:
        raise ApprovalError("Payload approval_id does not match filename")

    ts = int(now if now is not None else time.time())
    issued_at = int(payload.get("issued_at", 0))
    expires_at = int(payload.get("expires_at", 0))
    if issued_at <= 0 or expires_at <= issued_at:
        raise ApprovalError("Invalid issued_at/expires_at timestamps")
    if issued_at > ts + 30:
        raise ApprovalError("Approval issued_at is in the future")
    if expires_at - issued_at > MAX_APPROVAL_TTL_SECONDS:
        raise ApprovalError(f"Approval TTL exceeds maximum {MAX_APPROVAL_TTL_SECONDS}s")
    if ts > expires_at:
        raise ApprovalError("Approval request has expired")

    return payload


def list_pending_approvals(base_dir: Path, *, now: Optional[int] = None) -> List[Dict[str, Any]]:
    d = _approvals_dir(base_dir)
    ts = int(now if now is not None else time.time())
    consumed = _read_consumed_set(base_dir)
    items: List[Dict[str, Any]] = []
    for p in sorted(d.glob("*.payload.json")):
        aid = p.name[: -len(".payload.json")]
        if not is_valid_approval_id(aid) or aid in consumed:
            continue
        try:
            payload = load_approval_payload(base_dir, aid, now=ts)
        except ApprovalError:
            continue
        sig_exists = Path(f"{p}.sig").is_file()
        items.append(
            {
                "approval_id": aid,
                "host": payload["host"],
                "env": payload["env"],
                "action": payload["action"],
                "command_ascii": ascii(payload["command"]),
                "confirm_code": command_confirm_code(payload["command"]),
                "expires_in_sec": max(0, int(payload["expires_at"]) - ts),
                "signed": sig_exists,
            }
        )
    return items


def sign_approval(
    base_dir: Path,
    approval_id: str,
    approver_key: Path,
    *,
    ssh_keygen_bin: Optional[str] = None,
    now: Optional[int] = None,
) -> Path:
    """Sign the canonical payload file using ssh-keygen -Y sign."""
    load_approval_payload(base_dir, approval_id, now=now)
    p_path = _payload_path(base_dir, approval_id)
    return sign_file(p_path, approver_key, NS_APPROVAL, ssh_keygen_bin=ssh_keygen_bin)


def deny_approval(base_dir: Path, approval_id: str) -> bool:
    p_path = _payload_path(base_dir, approval_id)
    sig_path = Path(f"{p_path}.sig")
    removed = False
    for f in (p_path, sig_path):
        if f.is_file():
            f.unlink()
            removed = True
    return removed


def _read_consumed_set(base_dir: Path) -> set[str]:
    c_path = base_dir / "consumed_approvals.json"
    if not c_path.is_file():
        return set()
    try:
        data = json.loads(c_path.read_text(encoding="utf-8"))
        return set(data.get("consumed", []))
    except (json.JSONDecodeError, OSError):
        return set()


def verify_and_consume_approval(
    base_dir: Path,
    *,
    approval_id: str,
    host: str,
    action: str,
    command: str,
    env: str,
    trust_root: str = DEFAULT_TRUST_ROOT,
    enforce_root_owned: bool = True,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify cryptographic signature, exact payload match, TTL, and consume atomically under flock."""
    p_path = _payload_path(base_dir, approval_id)
    sig_path = Path(f"{p_path}.sig")
    lock_path = base_dir / "approvals.lock"
    c_path = base_dir / "consumed_approvals.json"

    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            consumed = _read_consumed_set(base_dir)
            if approval_id in consumed:
                raise ApprovalError("Approval ID has already been used (single-use)")

            payload = load_approval_payload(base_dir, approval_id, now=now)
            if (
                payload.get("host") != host
                or payload.get("action") != action
                or payload.get("command") != command
                or payload.get("env") != env
            ):
                raise ApprovalError("Approval payload does not match requested host/action/command/env")

            raw_bytes = p_path.read_bytes()
            try:
                verify_signature(
                    raw_bytes,
                    sig_path,
                    NS_APPROVAL,
                    trust_root=trust_root,
                    enforce_root_owned=enforce_root_owned,
                )
            except TrustError as exc:
                raise ApprovalError(str(exc)) from exc

            # Mark consumed BEFORE releasing lock (prevents concurrent double-use race)
            consumed.add(approval_id)
            c_path.write_text(json.dumps({"consumed": sorted(consumed)}), encoding="utf-8")
            try:
                os.chmod(c_path, 0o600)
            except OSError:
                pass
            return payload
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
