"""Hash-chained, flock-serialized audit log, signed checkpoints, and best-effort tripwire."""

from __future__ import annotations

import fcntl
import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import NS_AUDIT, DEFAULT_TRUST_ROOT
from .guard import redact_secrets
from .trust import TrustError, sha256_bytes, sign_file, verify_signature

GENESIS_HASH = "0" * 64
TRIPWIRE_WINDOW_SECONDS = 600
TRIPWIRE_THRESHOLD = 3


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _canonical_json(obj: Dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_entry_hash(prev_hash: str, entry_without_hash: Dict[str, Any]) -> str:
    payload = f"{prev_hash}:{_canonical_json(entry_without_hash)}".encode("utf-8")
    return sha256_bytes(payload)


def _read_last_hash_and_count(audit_path: Path) -> Tuple[str, int]:
    if not audit_path.is_file():
        return GENESIS_HASH, 0
    last_hash = GENESIS_HASH
    count = 0
    with audit_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            last_hash = rec.get("entry_hash", GENESIS_HASH)
            count += 1
    return last_hash, count


def append_audit(
    base_dir: Path,
    *,
    action: str,
    host: str,
    command: str,
    decision: str,
    status: str,
    wrapper_exit_code: int,
    remote_exit_code: Optional[int] = None,
    duration_ms: int = 0,
    truncated: bool = False,
    rule: str = "",
    approval_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Append a redacted, hash-chained audit record under an exclusive flock."""
    _ensure_private_dir(base_dir)
    lock_path = base_dir / "audit.lock"
    audit_path = base_dir / "audit.jsonl"

    redacted_cmd, redactions = redact_secrets(command)

    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            prev_hash, seq = _read_last_hash_and_count(audit_path)
            entry: Dict[str, Any] = {
                "seq": seq + 1,
                "ts": int(time.time()),
                "action": action,
                "host": host,
                "command": redacted_cmd,
                "command_redactions": redactions,
                "decision": decision,
                "status": status,
                "wrapper_exit_code": wrapper_exit_code,
                "remote_exit_code": remote_exit_code,
                "duration_ms": duration_ms,
                "truncated": truncated,
                "rule": rule,
                "approval_id": approval_id,
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(prev_hash, entry)
            entry["entry_hash"] = entry_hash

            with audit_path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical_json(entry) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chmod(audit_path, 0o600)
            except OSError:
                pass
            return entry
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def create_signed_checkpoint(
    base_dir: Path,
    approver_key: Path,
    *,
    ssh_keygen_bin: Optional[str] = None,
) -> Dict[str, Any]:
    """Create and sign an audit checkpoint (sshaccess-audit-v1) over current count + head_hash."""
    _ensure_private_dir(base_dir)
    lock_path = base_dir / "audit.lock"
    audit_path = base_dir / "audit.jsonl"
    cp_path = base_dir / "audit.checkpoint.json"

    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            head_hash, count = _read_last_hash_and_count(audit_path)
            cp = {
                "version": 1,
                "count": count,
                "head_hash": head_hash,
                "issued_at": int(time.time()),
            }
            cp_bytes = _canonical_json(cp).encode("utf-8")
            cp_path.write_bytes(cp_bytes)
            try:
                os.chmod(cp_path, 0o600)
            except OSError:
                pass
            sign_file(cp_path, approver_key, NS_AUDIT, ssh_keygen_bin=ssh_keygen_bin)
            return cp
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def verify_audit_chain(
    base_dir: Path,
    trust_root: str = DEFAULT_TRUST_ROOT,
    *,
    enforce_root_owned: bool = True,
    expected_anchor: Optional[str] = None,
    expected_min_count: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify hash-chain continuity, signed checkpoint extension, and optional external anchor."""
    audit_path = base_dir / "audit.jsonl"
    cp_path = base_dir / "audit.checkpoint.json"
    cp_sig = Path(f"{cp_path}.sig")

    entries: List[Dict[str, Any]] = []
    prev = GENESIS_HASH
    if audit_path.is_file():
        with audit_path.open("r", encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError as exc:
                    return {"valid": False, "error": f"Corrupt JSON at line {line_no}: {exc}", "count": len(entries)}
                recorded_hash = rec.get("entry_hash")
                if rec.get("prev_hash") != prev:
                    return {
                        "valid": False,
                        "error": f"Hash chain broken at line {line_no}: prev_hash mismatch",
                        "count": len(entries),
                    }
                without_hash = {k: v for k, v in rec.items() if k != "entry_hash"}
                expected = _compute_entry_hash(prev, without_hash)
                if recorded_hash != expected:
                    return {
                        "valid": False,
                        "error": f"Tampered entry at line {line_no}: entry_hash mismatch",
                        "count": len(entries),
                    }
                prev = expected
                entries.append(rec)

    count = len(entries)
    head_hash = prev

    # Check signed checkpoint if present
    checkpoint_verified = False
    if cp_path.is_file():
        try:
            cp_bytes = cp_path.read_bytes()
            verify_signature(
                cp_bytes,
                cp_sig,
                NS_AUDIT,
                trust_root=trust_root,
                enforce_root_owned=enforce_root_owned,
            )
            cp = json.loads(cp_bytes.decode("utf-8"))
        except (TrustError, json.JSONDecodeError, OSError) as exc:
            return {"valid": False, "error": f"Checkpoint verification failed: {exc}", "count": count}

        cp_count = int(cp.get("count", 0))
        cp_head = str(cp.get("head_hash", ""))
        if count < cp_count:
            return {
                "valid": False,
                "error": f"Audit tail truncation detected: current count {count} < checkpoint count {cp_count}",
                "count": count,
            }
        if cp_count > 0:
            at_cp = entries[cp_count - 1].get("entry_hash")
            if at_cp != cp_head:
                return {
                    "valid": False,
                    "error": f"Audit history diverges from signed checkpoint at seq {cp_count}",
                    "count": count,
                }
        checkpoint_verified = True

    # Optional external anchor verification (e.g., stored off-host / printed previously)
    if expected_anchor is not None:
        if expected_min_count is not None and count < expected_min_count:
            return {
                "valid": False,
                "error": f"Tail deletion detected: count {count} < anchored count {expected_min_count}",
                "count": count,
            }
        hashes = [e["entry_hash"] for e in entries]
        if expected_anchor != GENESIS_HASH and expected_anchor not in hashes:
            return {
                "valid": False,
                "error": "External anchor hash not found in audit chain (tail deletion or rewrite)",
                "count": count,
            }

    return {
        "valid": True,
        "count": count,
        "head_hash": head_hash,
        "checkpoint_verified": checkpoint_verified,
    }


def query_audit(
    base_dir: Path,
    *,
    limit: int = 20,
    host: Optional[str] = None,
    decision: Optional[str] = None,
    action: Optional[str] = None,
    stats: bool = False,
) -> Dict[str, Any]:
    audit_path = base_dir / "audit.jsonl"
    records: List[Dict[str, Any]] = []
    if audit_path.is_file():
        with audit_path.open("r", encoding="utf-8") as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if host and rec.get("host") != host:
                    continue
                if decision and rec.get("decision") != decision:
                    continue
                if action and rec.get("action") != action:
                    continue
                records.append(rec)

    if stats:
        by_decision: Dict[str, int] = {}
        by_host: Dict[str, int] = {}
        by_action: Dict[str, int] = {}
        for r in records:
            d = str(r.get("decision", "unknown"))
            h = str(r.get("host", "unknown"))
            a = str(r.get("action", "unknown"))
            by_decision[d] = by_decision.get(d, 0) + 1
            by_host[h] = by_host.get(h, 0) + 1
            by_action[a] = by_action.get(a, 0) + 1
        return {
            "total": len(records),
            "by_decision": by_decision,
            "by_host": by_host,
            "by_action": by_action,
        }

    tail = records[-limit:] if limit > 0 else records
    return {"total_matched": len(records), "entries": tail}


# Best-effort client-side tripwire (real boundary is server ai-gate + short TTL)
def _load_tripwire_locked(tw_path: Path) -> Dict[str, Any]:
    if not tw_path.is_file():
        return {"locked": False, "blocked_timestamps": []}
    try:
        return json.loads(tw_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"locked": False, "blocked_timestamps": []}


def is_tripwire_locked(base_dir: Path) -> bool:
    tw_path = base_dir / "tripwire.json"
    if not tw_path.is_file():
        return False
    return bool(_load_tripwire_locked(tw_path).get("locked", False))


def record_blocked_event(base_dir: Path, *, now: Optional[int] = None) -> bool:
    """Record a blocked attempt; returns True if tripwire is now locked."""
    _ensure_private_dir(base_dir)
    lock_path = base_dir / "tripwire.lock"
    tw_path = base_dir / "tripwire.json"
    ts = int(now if now is not None else time.time())

    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            data = _load_tripwire_locked(tw_path)
            cutoff = ts - TRIPWIRE_WINDOW_SECONDS
            recent = [t for t in data.get("blocked_timestamps", []) if t >= cutoff]
            recent.append(ts)
            locked = bool(data.get("locked", False)) or (len(recent) >= TRIPWIRE_THRESHOLD)
            new_data = {"locked": locked, "blocked_timestamps": recent}
            tw_path.write_text(_canonical_json(new_data), encoding="utf-8")
            try:
                os.chmod(tw_path, 0o600)
            except OSError:
                pass
            return locked
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def unlock_tripwire(base_dir: Path) -> None:
    _ensure_private_dir(base_dir)
    lock_path = base_dir / "tripwire.lock"
    tw_path = base_dir / "tripwire.json"
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            tw_path.write_text(_canonical_json({"locked": False, "blocked_timestamps": []}), encoding="utf-8")
            try:
                os.chmod(tw_path, 0o600)
            except OSError:
                pass
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
