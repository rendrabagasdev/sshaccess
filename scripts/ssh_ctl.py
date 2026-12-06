#!/usr/bin/env python3
"""ssh_ctl.py — Agent-facing CLI for sshaccess v0.1.

Always emits structured JSON and uses wrapper exit codes 0 or 70-79.
Contains NO administrative commands (allow/revoke/approve/unlock live in ssh_admin.py).
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, NoReturn, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sshaccess_lib import (  # noqa: E402
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_READ_ROOTS,
    DEFAULT_TIMEOUT,
    EXIT_BLOCKED,
    EXIT_INTERNAL_ERROR,
    EXIT_INVALID_ARGS,
    EXIT_LOCKED,
    EXIT_NEEDS_APPROVAL,
    EXIT_NOT_ALLOWED,
    EXIT_OK,
    EXIT_REMOTE_ERROR,
    EXIT_TIMEOUT,
    EXIT_TRANSPORT_ERROR,
    EXIT_TRUST_ERROR,
    MAX_SOCKET_PATH_BYTES,
    VERSION,
)
from sshaccess_lib import approvals, audit, config, guard, transport, trust  # noqa: E402


class _CliExit(Exception):
    def __init__(self, code: int, payload: Dict[str, Any]) -> None:
        super().__init__(payload.get("status", ""))
        self.code = code
        self.payload = payload


def _emit(
    status: str,
    wrapper_exit_code: int,
    *,
    remote_exit_code: Optional[int] = None,
    untrusted_data: bool = False,
    data: Optional[Dict[str, Any]] = None,
    error: Optional[str] = None,
) -> int:
    obj: Dict[str, Any] = {
        "status": status,
        "wrapper_exit_code": wrapper_exit_code,
        "remote_exit_code": remote_exit_code,
        "untrusted_data": untrusted_data,
        "data": data if data is not None else {},
    }
    if error is not None:
        obj["error"] = error
    sys.stdout.write(json.dumps(obj, ensure_ascii=True, indent=2) + "\n")
    return wrapper_exit_code


class JsonArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that ALWAYS emits JSON and exits with EXIT_INVALID_ARGS (75)."""

    def error(self, message: str) -> NoReturn:
        raise _CliExit(
            EXIT_INVALID_ARGS,
            {
                "status": "invalid_args",
                "wrapper_exit_code": EXIT_INVALID_ARGS,
                "remote_exit_code": None,
                "untrusted_data": False,
                "error": message,
                "data": {},
            },
        )


def _load_policy_or_fail(base_dir: Path) -> Dict[str, Any]:
    trust_root = config.get_trust_root()
    try:
        return config.load_verified_policy(base_dir, trust_root=trust_root, enforce_root_owned=True)
    except trust.TrustError as exc:
        raise _CliExit(
            EXIT_TRUST_ERROR,
            {
                "status": "trust_error",
                "wrapper_exit_code": EXIT_TRUST_ERROR,
                "remote_exit_code": None,
                "untrusted_data": False,
                "error": str(exc),
                "data": {"trust_root": trust_root},
            },
        ) from exc


def _resolve_host_or_fail(policy: Dict[str, Any], host: str, base_dir: Path, action: str, cmd: str) -> Dict[str, Any]:
    if not guard.is_valid_alias(host):
        audit.append_audit(
            base_dir,
            action=action,
            host=host,
            command=cmd,
            decision="not_allowed",
            status="not_allowed",
            wrapper_exit_code=EXIT_NOT_ALLOWED,
            rule="invalid_alias",
        )
        raise _CliExit(
            EXIT_NOT_ALLOWED,
            {
                "status": "not_allowed",
                "wrapper_exit_code": EXIT_NOT_ALLOWED,
                "remote_exit_code": None,
                "untrusted_data": False,
                "error": f"Invalid host alias: {host!r}",
                "data": {},
            },
        )
    hosts = policy.get("hosts", {})
    if host not in hosts:
        audit.append_audit(
            base_dir,
            action=action,
            host=host,
            command=cmd,
            decision="not_allowed",
            status="not_allowed",
            wrapper_exit_code=EXIT_NOT_ALLOWED,
            rule="host_not_in_allowlist",
        )
        raise _CliExit(
            EXIT_NOT_ALLOWED,
            {
                "status": "not_allowed",
                "wrapper_exit_code": EXIT_NOT_ALLOWED,
                "remote_exit_code": None,
                "untrusted_data": False,
                "error": f"Host {host!r} is not in the signed allowlist",
                "data": {},
            },
        )
    return hosts[host]


def _check_tripwire_or_fail(base_dir: Path) -> None:
    if audit.is_tripwire_locked(base_dir):
        raise _CliExit(
            EXIT_LOCKED,
            {
                "status": "locked",
                "wrapper_exit_code": EXIT_LOCKED,
                "remote_exit_code": None,
                "untrusted_data": False,
                "error": "Tripwire locked after repeated blocked attempts. Human must run ssh_admin.py unlock.",
                "data": {},
            },
        )


def _cmd_hosts(args: argparse.Namespace, base_dir: Path) -> int:
    policy = _load_policy_or_fail(base_dir)
    hosts = policy.get("hosts", {})
    out: Dict[str, Any] = {}
    for alias, hpol in sorted(hosts.items()):
        if args.env and hpol.get("env") != args.env:
            continue
        if args.tag and args.tag not in hpol.get("tags", []):
            continue
        out[alias] = hpol
    return _emit("ok", EXIT_OK, data={"hosts": out, "count": len(out)})


def _cmd_classify(args: argparse.Namespace, base_dir: Path) -> int:
    policy = _load_policy_or_fail(base_dir)
    command = " ".join(args.command).strip()
    hpol = _resolve_host_or_fail(policy, args.host, base_dir, "classify", command)
    res = guard.classify_command(
        command,
        env=hpol.get("env", "prod"),
        mode=hpol.get("mode", "readonly"),
        read_roots=hpol.get("read_roots", DEFAULT_READ_ROOTS),
        extra_blocked_patterns=policy.get("extra_blocked_patterns", []),
    )
    return _emit(
        "ok",
        EXIT_OK,
        data={
            "host": args.host,
            "env": hpol.get("env"),
            "mode": hpol.get("mode"),
            "decision": res.decision,
            "matched_rule": res.matched_rule,
            "reason": res.reason,
        },
    )


def _execute_and_emit(
    base_dir: Path,
    policy: Dict[str, Any],
    host: str,
    hpol: Dict[str, Any],
    action: str,
    command: str,
    *,
    timeout: Optional[int],
    max_bytes: Optional[int],
    approval_id: Optional[str] = None,
    rule: str = "",
) -> int:
    eff_timeout = timeout if timeout is not None else int(policy.get("default_timeout", DEFAULT_TIMEOUT))
    eff_max = max_bytes if max_bytes is not None else int(policy.get("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES))
    connect_timeout = int(policy.get("connect_timeout", 10))
    gated = bool(hpol.get("gated", True)) or hpol.get("env") == "prod" or hpol.get("mode") == "readonly"

    res = transport.run_ssh_command(
        base_dir,
        host,
        command,
        gated=gated,
        timeout=eff_timeout,
        max_output_bytes=eff_max,
        connect_timeout=connect_timeout,
    )

    if res.timed_out:
        status, w_code = "timeout", EXIT_TIMEOUT
    elif res.transport_error:
        status, w_code = "transport_error", EXIT_TRANSPORT_ERROR
    elif res.remote_exit_code == 0:
        status, w_code = "ok", EXIT_OK
    else:
        status, w_code = "remote_error", EXIT_REMOTE_ERROR

    audit.append_audit(
        base_dir,
        action=action,
        host=host,
        command=command,
        decision="allowed",
        status=status,
        wrapper_exit_code=w_code,
        remote_exit_code=res.remote_exit_code,
        duration_ms=res.duration_ms,
        truncated=res.truncated,
        rule=rule,
        approval_id=approval_id,
    )

    return _emit(
        status,
        w_code,
        remote_exit_code=res.remote_exit_code,
        untrusted_data=True,
        data={
            "host": host,
            "nonce": res.nonce,
            "stdout": res.stdout_wrapped,
            "stderr": res.stderr_wrapped,
            "truncated": res.truncated,
            "redactions": res.redactions,
            "duration_ms": res.duration_ms,
        },
    )


def _cmd_exec(args: argparse.Namespace, base_dir: Path) -> int:
    _check_tripwire_or_fail(base_dir)
    policy = _load_policy_or_fail(base_dir)
    command = " ".join(args.command).strip()
    if not command:
        return _emit("invalid_args", EXIT_INVALID_ARGS, error="Command cannot be empty")

    hpol = _resolve_host_or_fail(policy, args.host, base_dir, "exec", command)
    env_name = hpol.get("env", "prod")
    mode = hpol.get("mode", "readonly")
    read_roots = hpol.get("read_roots", DEFAULT_READ_ROOTS)

    res = guard.classify_command(
        command,
        env=env_name,
        mode=mode,
        read_roots=read_roots,
        extra_blocked_patterns=policy.get("extra_blocked_patterns", []),
    )

    if res.decision == "blocked":
        locked = audit.record_blocked_event(base_dir)
        audit.append_audit(
            base_dir,
            action="exec",
            host=args.host,
            command=command,
            decision="blocked",
            status="locked" if locked else "blocked",
            wrapper_exit_code=EXIT_LOCKED if locked else EXIT_BLOCKED,
            rule=res.matched_rule,
        )
        return _emit(
            "locked" if locked else "blocked",
            EXIT_LOCKED if locked else EXIT_BLOCKED,
            error=res.reason,
            data={"matched_rule": res.matched_rule, "tripwire_locked": locked},
        )

    used_approval: Optional[str] = None
    if res.decision == "needs_approval":
        if not args.approval_id:
            req = approvals.create_approval_request(
                base_dir, host=args.host, action="exec", command=command, env=env_name
            )
            audit.append_audit(
                base_dir,
                action="exec",
                host=args.host,
                command=command,
                decision="needs_approval",
                status="needs_approval",
                wrapper_exit_code=EXIT_NEEDS_APPROVAL,
                rule=res.matched_rule,
                approval_id=req["approval_id"],
            )
            return _emit(
                "needs_approval",
                EXIT_NEEDS_APPROVAL,
                error=res.reason,
                data={
                    "approval_id": req["approval_id"],
                    "expires_in_sec": int(req["expires_at"]) - int(req["issued_at"]),
                    "matched_rule": res.matched_rule,
                    "instructions": (
                        "Ask the human user to review and sign this approval in their own terminal, "
                        "then retry this exact command with --approval-id."
                    ),
                },
            )
        if not guard.is_valid_approval_id(args.approval_id):
            return _emit("invalid_args", EXIT_INVALID_ARGS, error="Invalid --approval-id format (expected 32 hex chars)")
        try:
            approvals.verify_and_consume_approval(
                base_dir,
                approval_id=args.approval_id,
                host=args.host,
                action="exec",
                command=command,
                env=env_name,
                trust_root=config.get_trust_root(),
                enforce_root_owned=True,
            )
            used_approval = args.approval_id
        except approvals.ApprovalError as exc:
            audit.append_audit(
                base_dir,
                action="exec",
                host=args.host,
                command=command,
                decision="blocked",
                status="blocked",
                wrapper_exit_code=EXIT_BLOCKED,
                rule="invalid_approval",
                approval_id=args.approval_id,
            )
            return _emit("blocked", EXIT_BLOCKED, error=str(exc), data={"matched_rule": "invalid_approval"})

    return _execute_and_emit(
        base_dir,
        policy,
        args.host,
        hpol,
        "exec",
        command,
        timeout=args.timeout,
        max_bytes=args.max_bytes,
        approval_id=used_approval,
        rule=res.matched_rule,
    )


def _cmd_health(args: argparse.Namespace, base_dir: Path) -> int:
    _check_tripwire_or_fail(base_dir)
    policy = _load_policy_or_fail(base_dir)
    hpol = _resolve_host_or_fail(policy, args.host, base_dir, "health", "ai-gate-health")
    gated = bool(hpol.get("gated", True)) or hpol.get("env") == "prod" or hpol.get("mode") == "readonly"
    cmd = transport.build_health_command(gated=gated)
    return _execute_and_emit(
        base_dir, policy, args.host, hpol, "health", cmd, timeout=args.timeout, max_bytes=None, rule="builtin:health"
    )


def _cmd_logs(args: argparse.Namespace, base_dir: Path) -> int:
    _check_tripwire_or_fail(base_dir)
    policy = _load_policy_or_fail(base_dir)
    hpol = _resolve_host_or_fail(policy, args.host, base_dir, "logs", f"logs:{args.service or args.file}")
    gated = bool(hpol.get("gated", True)) or hpol.get("env") == "prod" or hpol.get("mode") == "readonly"
    read_roots = hpol.get("read_roots", DEFAULT_READ_ROOTS)
    try:
        cmd = transport.build_logs_command(
            gated=gated,
            read_roots=read_roots,
            service=args.service,
            file_path=args.file,
            lines=args.lines,
            grep=args.grep,
            since=args.since,
        )
    except PermissionError as exc:
        audit.record_blocked_event(base_dir)
        return _emit("blocked", EXIT_BLOCKED, error=str(exc))
    except ValueError as exc:
        return _emit("invalid_args", EXIT_INVALID_ARGS, error=str(exc))

    return _execute_and_emit(
        base_dir, policy, args.host, hpol, "logs", cmd, timeout=args.timeout, max_bytes=None, rule="builtin:logs"
    )


def _cmd_audit(args: argparse.Namespace, base_dir: Path) -> int:
    res = audit.query_audit(
        base_dir,
        limit=args.limit,
        host=args.host,
        decision=args.decision,
        action=args.action,
        stats=args.stats,
    )
    return _emit("ok", EXIT_OK, data=res)


def _cmd_doctor(args: argparse.Namespace, base_dir: Path) -> int:
    checks: Dict[str, Any] = {"version": VERSION, "base_dir": str(base_dir)}

    # 1. Trusted binaries (R1)
    bins: Dict[str, Any] = {}
    for name in ("ssh", "ssh-keygen"):
        try:
            bins[name] = {"ok": True, "path": trust.check_trusted_binary(name)}
        except trust.TrustError as exc:
            bins[name] = {"ok": False, "error": str(exc)}
    checks["trusted_binaries"] = bins

    # 2. Sealed vs unsealed script install (R4)
    script_st = os.stat(Path(__file__).resolve())
    checks["sealed_install"] = (
        script_st.st_uid == 0 and not (script_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    )

    # 3. Trust root ancestor check (fail-closed)
    trust_root = config.get_trust_root()
    try:
        resolved = trust.check_trust_root(trust_root)
        checks["trust_root"] = {"ok": True, "path": resolved}
    except trust.TrustError as exc:
        checks["trust_root"] = {"ok": False, "path": trust_root, "error": str(exc)}

    # 4. ControlPath socket length check (macOS 104-byte SUN_LEN)
    est_bytes = transport.estimated_control_path_bytes(base_dir)
    checks["control_path"] = {
        "estimated_max_bytes": est_bytes,
        "limit_bytes": MAX_SOCKET_PATH_BYTES,
        "ok": est_bytes <= MAX_SOCKET_PATH_BYTES,
    }

    # 5. Signed policy check
    policy: Optional[Dict[str, Any]] = None
    try:
        policy = config.load_verified_policy(base_dir, trust_root=trust_root, enforce_root_owned=True)
        checks["signed_policy"] = {
            "ok": True,
            "serial": policy.get("serial"),
            "valid_until": policy.get("valid_until"),
            "host_count": len(policy.get("hosts", {})),
        }
    except trust.TrustError as exc:
        checks["signed_policy"] = {"ok": False, "error": str(exc)}

    # 6. Tripwire status
    checks["tripwire_locked"] = audit.is_tripwire_locked(base_dir)

    # 7. Optional host connectivity check
    if args.check_hosts and policy is not None:
        host_status: Dict[str, Any] = {}
        for alias, hpol in sorted(policy.get("hosts", {}).items()):
            r = transport.run_ssh_command(
                base_dir, alias, "id", gated=True, timeout=10, max_output_bytes=512
            )
            host_status[alias] = {
                "ok": r.remote_exit_code == 0 and not r.timed_out and not r.transport_error,
                "remote_exit_code": r.remote_exit_code,
                "duration_ms": r.duration_ms,
            }
        checks["host_connectivity"] = host_status

    if not checks["trust_root"]["ok"] or not checks["signed_policy"]["ok"]:
        return _emit("trust_error", EXIT_TRUST_ERROR, error="Trust root or signed policy check failed", data=checks)
    return _emit("ok", EXIT_OK, data=checks)


def build_parser() -> JsonArgumentParser:
    parser = JsonArgumentParser(prog="ssh_ctl.py", description="Agent-facing hardened SSH CLI (v0.1)")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_hosts = sub.add_parser("hosts", help="List allowed hosts and policies")
    p_hosts.add_argument("--env", choices=["dev", "staging", "prod"])
    p_hosts.add_argument("--tag")

    p_cls = sub.add_parser("classify", help="Dry-run command guardrail check")
    p_cls.add_argument("host")
    p_cls.add_argument("command", nargs=argparse.REMAINDER)

    p_exec = sub.add_parser("exec", help="Execute a remote command")
    p_exec.add_argument("host")
    p_exec.add_argument("--timeout", type=int)
    p_exec.add_argument("--max-bytes", type=int)
    p_exec.add_argument("--approval-id")
    p_exec.add_argument("command", nargs=argparse.REMAINDER)

    p_health = sub.add_parser("health", help="One-shot read-only server health snapshot")
    p_health.add_argument("host")
    p_health.add_argument("--timeout", type=int)

    p_logs = sub.add_parser("logs", help="Safe bounded log inspection")
    p_logs.add_argument("host")
    p_logs.add_argument("--service")
    p_logs.add_argument("--file")
    p_logs.add_argument("--lines", type=int, default=100)
    p_logs.add_argument("--grep")
    p_logs.add_argument("--since")
    p_logs.add_argument("--timeout", type=int)

    p_audit = sub.add_parser("audit", help="Query local hash-chained audit log")
    p_audit.add_argument("--limit", type=int, default=20)
    p_audit.add_argument("--host")
    p_audit.add_argument("--decision")
    p_audit.add_argument("--action")
    p_audit.add_argument("--stats", action="store_true")

    p_doc = sub.add_parser("doctor", help="Verify trust root, binaries, policy, and sockets")
    p_doc.add_argument("--check-hosts", action="store_true")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    try:
        parser = build_parser()
        args = parser.parse_args(argv)
        if hasattr(args, "command") and args.command and args.command[0] == "--":
            args.command = args.command[1:]

        base_dir = config.get_base_dir()
        dispatch = {
            "hosts": _cmd_hosts,
            "classify": _cmd_classify,
            "exec": _cmd_exec,
            "health": _cmd_health,
            "logs": _cmd_logs,
            "audit": _cmd_audit,
            "doctor": _cmd_doctor,
        }
        return dispatch[args.subcommand](args, base_dir)
    except _CliExit as exc:
        sys.stdout.write(json.dumps(exc.payload, ensure_ascii=True, indent=2) + "\n")
        return exc.code
    except SystemExit as exc:
        # e.g., --help exits 0
        return int(exc.code) if isinstance(exc.code, int) else 0
    except Exception as exc:  # noqa: BLE001
        return _emit("internal_error", EXIT_INTERNAL_ERROR, error=f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
