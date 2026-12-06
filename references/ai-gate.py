#!/usr/bin/env python3
"""ai-gate.py — Server-side forced-command gate for sshaccess.

Deploy as root-owned /usr/local/bin/ai-gate (chmod 0755) and configure in
/etc/ssh/authorized_keys/ai-ops (root-owned):

    command="/usr/local/bin/ai-gate",restrict ssh-ed25519 AAAA... ai-ops

Policy is loaded from /etc/ai-gate/policy.json (root-owned, exported from
sshaccess_lib.guard.export_policy_spec()).

Security properties:
- Never invokes a shell (shell=False, no eval, no sh -c).
- Enforces strict ASCII literal-space whitelist + declarative R5 tool specs.
- Resolves symlinks with os.path.realpath() and re-checks read_roots on server.
- Resolves binaries from an explicit absolute path table (never PATH lookup).
- Scrubs environment variables before spawning child processes.
- Enforces server-side timeout and output byte cap via start_new_session + os.killpg.
- Provides server-owned native verbs: ai-gate-health, ai-gate-logs.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

DEFAULT_POLICY_PATH = "/etc/ai-gate/policy.json"
DEFAULT_TIMEOUT = 30
DEFAULT_MAX_BYTES = 16384

STRICT_CHAR_WHITELIST = re.compile(r"[A-Za-z0-9_./:=,@+\- ]+", re.ASCII)

VALUE_PATTERNS: Dict[str, re.Pattern[str]] = {
    "UINT": re.compile(r"[0-9]+", re.ASCII),
    "UNIT": re.compile(r"[A-Za-z0-9@._:-]+", re.ASCII),
    "TIME": re.compile(r"[A-Za-z0-9:._+-]+", re.ASCII),
    "PRIORITY": re.compile(r"[0-7]|emerg|alert|crit|err|warning|notice|info|debug", re.ASCII),
    "CONTAINER": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII),
}

# Explicit absolute binary candidates (never resolved via user PATH)
BIN_CANDIDATES: Dict[str, Tuple[str, ...]] = {
    "ls": ("/usr/bin/ls", "/bin/ls"),
    "cat": ("/usr/bin/cat", "/bin/cat"),
    "head": ("/usr/bin/head", "/bin/head"),
    "tail": ("/usr/bin/tail", "/bin/tail"),
    "stat": ("/usr/bin/stat", "/bin/stat"),
    "wc": ("/usr/bin/wc", "/bin/wc"),
    "du": ("/usr/bin/du", "/bin/du"),
    "df": ("/usr/bin/df", "/bin/df"),
    "free": ("/usr/bin/free", "/bin/free"),
    "uptime": ("/usr/bin/uptime", "/bin/uptime"),
    "uname": ("/usr/bin/uname", "/bin/uname"),
    "ps": ("/usr/bin/ps", "/bin/ps"),
    "id": ("/usr/bin/id", "/bin/id"),
    "whoami": ("/usr/bin/whoami", "/bin/whoami"),
    "pwd": ("/usr/bin/pwd", "/bin/pwd"),
    "date": ("/usr/bin/date", "/bin/date"),
    "hostname": ("/usr/bin/hostname", "/bin/hostname"),
    "ss": ("/usr/sbin/ss", "/sbin/ss", "/usr/bin/ss", "/bin/ss"),
    "ip": ("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"),
    "journalctl": ("/usr/bin/journalctl", "/bin/journalctl"),
    "systemctl": ("/usr/bin/systemctl", "/bin/systemctl"),
    "docker": ("/usr/bin/docker", "/usr/local/bin/docker"),
}

SCRUBBED_ENV = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
}


class GateDenied(Exception):
    def __init__(self, rule: str, reason: str) -> None:
        super().__init__(reason)
        self.rule = rule
        self.reason = reason


def resolve_binary(name: str) -> Optional[str]:
    for cand in BIN_CANDIDATES.get(name, ()):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def is_sensitive_path(raw_path: str, policy: Dict[str, Any]) -> Optional[str]:
    if not raw_path:
        return None
    norm = posixpath.normpath(raw_path)
    lower = norm.lower()

    for prefix in policy.get("sensitive_path_prefixes", []):
        if lower == prefix.rstrip("/") or lower.startswith(prefix):
            return f"sensitive_prefix:{prefix}"

    parts = [p for p in norm.split("/") if p and p != "."]
    seg_set = set(policy.get("sensitive_dir_segments", []))
    for seg in parts:
        if seg in seg_set:
            return f"sensitive_dir:{seg}"

    base_lower = posixpath.basename(norm).lower()
    if base_lower in set(policy.get("sensitive_basename_exact", [])):
        return f"sensitive_file:{base_lower}"
    for pref in policy.get("sensitive_basename_prefixes", []):
        if base_lower == pref or base_lower.startswith(pref):
            return f"sensitive_file_prefix:{pref}"
    for suf in policy.get("sensitive_basename_suffixes", []):
        if base_lower.endswith(suf):
            return f"sensitive_file_suffix:{suf}"
    if "credentials" in base_lower:
        return "sensitive_file_keyword:credentials"
    return None


def is_under_read_roots(raw_path: str, read_roots: Sequence[str]) -> bool:
    if not raw_path or not raw_path.startswith("/"):
        return False
    norm = posixpath.normpath(raw_path)
    for root in read_roots:
        norm_root = posixpath.normpath(root)
        if norm_root == "/":
            return True
        if norm == norm_root or norm.startswith(norm_root + "/"):
            return True
    return False


def _validate_value(validator: Any, value: str) -> bool:
    if isinstance(validator, list):
        return value in validator
    pat = VALUE_PATTERNS.get(str(validator))
    if pat is None:
        return False
    return bool(pat.fullmatch(value))


def validate_command(
    cmd: str,
    policy: Dict[str, Any],
    *,
    check_realpath: bool = True,
) -> Tuple[List[str], List[str]]:
    """Validate cmd against exported R5 policy dict.

    Returns (argv, path_args) if allowed, or raises GateDenied.
    """
    if not cmd or not cmd.strip():
        raise GateDenied("empty_command", "Empty command")

    if not STRICT_CHAR_WHITELIST.fullmatch(cmd):
        raise GateDenied("strict:charset_whitelist", "Command contains disallowed characters")

    try:
        argv = shlex.split(cmd)
    except ValueError as exc:
        raise GateDenied("strict:parse_error", f"Failed to parse command: {exc}") from exc

    if not argv:
        raise GateDenied("empty_command", "Empty command")

    cmd_name = argv[0]
    if "/" in cmd_name:
        raise GateDenied("strict:non_bare_argv0", f"Bare command name required: {cmd_name!r}")

    tools = policy.get("tools", {})
    if cmd_name not in tools:
        raise GateDenied(f"strict:not_in_allowlist:{cmd_name}", f"Command {cmd_name!r} not allowed")

    read_roots = policy.get("read_roots", ["/var/log"])
    path_args = _check_spec_node(argv, tools[cmd_name], read_roots, policy, idx=1)

    if check_realpath and path_args:
        real_roots = [os.path.realpath(r) for r in read_roots]
        for p in path_args:
            rp = os.path.realpath(p)
            sens = is_sensitive_path(rp, policy)
            if sens:
                raise GateDenied(sens, f"Resolved symlink path is sensitive: {p}")
            if not is_under_read_roots(rp, real_roots):
                raise GateDenied("spec:symlink_outside_read_roots", f"Resolved path escapes read_roots: {p}")

    return argv, path_args


def _check_spec_node(
    argv: List[str],
    node: Dict[str, Any],
    read_roots: Sequence[str],
    policy: Dict[str, Any],
    idx: int,
) -> List[str]:
    if node.get("type") == "sub":
        if idx >= len(argv):
            raise GateDenied("spec:missing_subcommand", f"Missing subcommand for {argv[0]}")
        sub = argv[idx]
        subcommands = node.get("subcommands", {})
        if sub not in subcommands:
            raise GateDenied(f"spec:disallowed_subcommand:{argv[0]}:{sub}", f"Subcommand {sub!r} not allowed")
        return _check_spec_node(argv, subcommands[sub], read_roots, policy, idx + 1)

    flags = set(node.get("flags", []))
    value_flags = node.get("value_flags", {})
    paths_cfg = node.get("paths")
    positional_validator = node.get("positional")
    max_positional = int(node.get("max_positional", 0))

    paths: List[str] = []
    positionals: List[str] = []
    i = idx
    n = len(argv)

    while i < n:
        tok = argv[i]
        if tok == "--":
            i += 1
            while i < n:
                paths.append(argv[i])
                i += 1
            break

        if tok.startswith("--") and len(tok) > 2:
            if "=" in tok:
                opt, val = tok.split("=", 1)
                if opt not in value_flags:
                    raise GateDenied(f"spec:disallowed_flag:{argv[0]}:{opt}", f"Flag {opt!r} not allowed")
                if not _validate_value(value_flags[opt], val):
                    raise GateDenied(f"spec:invalid_flag_value:{argv[0]}:{opt}", f"Invalid value for {opt}")
                i += 1
                continue
            if tok in flags:
                i += 1
                continue
            if tok in value_flags:
                if i + 1 >= n:
                    raise GateDenied(f"spec:missing_flag_value:{argv[0]}:{tok}", f"Missing value for {tok}")
                val = argv[i + 1]
                if not _validate_value(value_flags[tok], val):
                    raise GateDenied(f"spec:invalid_flag_value:{argv[0]}:{tok}", f"Invalid value for {tok}")
                i += 2
                continue
            raise GateDenied(f"spec:disallowed_flag:{argv[0]}:{tok}", f"Flag {tok!r} not allowed")

        if tok.startswith("-") and len(tok) > 1:
            if tok in flags:
                i += 1
                continue
            if tok in value_flags:
                if i + 1 >= n:
                    raise GateDenied(f"spec:missing_flag_value:{argv[0]}:{tok}", f"Missing value for {tok}")
                val = argv[i + 1]
                if not _validate_value(value_flags[tok], val):
                    raise GateDenied(f"spec:invalid_flag_value:{argv[0]}:{tok}", f"Invalid value for {tok}")
                i += 2
                continue
            if len(tok) > 2:
                for ch in tok[1:]:
                    single = f"-{ch}"
                    if single not in flags:
                        raise GateDenied(f"spec:disallowed_flag:{argv[0]}:{single}", f"Flag {single!r} not allowed")
                i += 1
                continue
            raise GateDenied(f"spec:disallowed_flag:{argv[0]}:{tok}", f"Flag {tok!r} not allowed")

        if paths_cfg is not None:
            paths.append(tok)
        elif positional_validator is not None:
            positionals.append(tok)
        else:
            raise GateDenied(f"spec:unexpected_arg:{argv[0]}", f"Unexpected argument {tok!r}")
        i += 1

    if paths_cfg is not None:
        min_p = int(paths_cfg.get("min", 0))
        max_p = paths_cfg.get("max")
        if len(paths) < min_p:
            raise GateDenied(f"spec:missing_path:{argv[0]}", f"{argv[0]} requires at least {min_p} path(s)")
        if max_p is not None and len(paths) > int(max_p):
            raise GateDenied(f"spec:too_many_paths:{argv[0]}", f"{argv[0]} accepts at most {max_p} path(s)")
        for p in paths:
            sens = is_sensitive_path(p, policy)
            if sens:
                raise GateDenied(sens, f"Sensitive path blocked: {p}")
            if not is_under_read_roots(p, read_roots):
                raise GateDenied("spec:outside_read_roots", f"Path {p!r} outside read_roots")

    if positional_validator is not None:
        if len(positionals) > max_positional:
            raise GateDenied(f"spec:too_many_args:{argv[0]}", f"Too many arguments for {argv[0]}")
        for pos in positionals:
            if not _validate_value(positional_validator, pos):
                raise GateDenied(f"spec:invalid_arg:{argv[0]}", f"Invalid argument {pos!r}")

    return paths


def run_with_caps(
    argv: List[str],
    *,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> Tuple[int, bytes, bytes, bool, bool]:
    """Run argv with scrubbed env, start_new_session, killpg on timeout or byte cap."""
    proc = subprocess.Popen(
        argv,
        env=SCRUBBED_ENV,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )

    out_chunks: List[bytes] = []
    err_chunks: List[bytes] = []
    state = {"bytes": 0, "truncated": False, "lock": threading.Lock()}

    def _kill_group() -> None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass

    def _reader(stream: Any, target: List[bytes]) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                with state["lock"]:
                    remaining = max_bytes - state["bytes"]
                    if remaining <= 0:
                        state["truncated"] = True
                        _kill_group()
                        break
                    if len(chunk) > remaining:
                        target.append(chunk[:remaining])
                        state["bytes"] += remaining
                        state["truncated"] = True
                        _kill_group()
                        break
                    target.append(chunk)
                    state["bytes"] += len(chunk)
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_reader, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_reader, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    deadline = time.monotonic() + timeout
    while proc.poll() is None:
        if time.monotonic() >= deadline:
            timed_out = True
            _kill_group()
            break
        time.sleep(0.05)

    t_out.join(timeout=2)
    t_err.join(timeout=2)
    rc = proc.wait() if proc.poll() is None else proc.returncode
    return rc, b"".join(out_chunks), b"".join(err_chunks), state["truncated"], timed_out


def _run_native_health(timeout: int, max_bytes: int) -> int:
    probes: List[Tuple[str, List[str]]] = [
        ("uname", ["uname", "-a"]),
        ("uptime", ["uptime"]),
        ("memory", ["free", "-h"]),
        ("disk", ["df", "-h"]),
        ("ports", ["ss", "-tuln"]),
        ("failed_units", ["systemctl", "list-units", "--failed", "--no-pager"]),
        ("docker", ["docker", "ps"]),
    ]
    sections: List[str] = []
    per_probe_timeout = max(3, min(10, timeout // 3))
    for label, cmd_argv in probes:
        bin_path = resolve_binary(cmd_argv[0])
        if not bin_path:
            continue
        rc, out, err, _, timed_out = run_with_caps(
            [bin_path, *cmd_argv[1:]], timeout=per_probe_timeout, max_bytes=max_bytes // 2
        )
        body = out.decode("utf-8", errors="replace").strip()
        if timed_out:
            body = f"[timeout after {per_probe_timeout}s]"
        elif rc != 0 and not body:
            body = err.decode("utf-8", errors="replace").strip() or f"[exit {rc}]"
        sections.append(f"=== {label} ===\n{body}")
    output = "\n\n".join(sections).encode("utf-8")[:max_bytes]
    sys.stdout.buffer.write(output + b"\n")
    return 0


def _run_native_logs(argv: List[str], timeout: int, max_bytes: int) -> int:
    service: Optional[str] = None
    lines = "100"
    since: Optional[str] = None
    grep_pat: Optional[str] = None
    file_path: Optional[str] = None

    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok == "--service" and i + 1 < len(argv):
            service = argv[i + 1]
            i += 2
        elif tok.startswith("--service="):
            service = tok.split("=", 1)[1]
            i += 1
        elif tok == "--lines" and i + 1 < len(argv):
            lines = argv[i + 1]
            i += 2
        elif tok.startswith("--lines="):
            lines = tok.split("=", 1)[1]
            i += 1
        elif tok == "--since" and i + 1 < len(argv):
            since = argv[i + 1]
            i += 2
        elif tok.startswith("--since="):
            since = tok.split("=", 1)[1]
            i += 1
        elif tok == "--grep" and i + 1 < len(argv):
            grep_pat = argv[i + 1]
            i += 2
        elif tok.startswith("--grep="):
            grep_pat = tok.split("=", 1)[1]
            i += 1
        elif not tok.startswith("-"):
            file_path = tok
            i += 1
        else:
            i += 1

    if service and file_path:
        sys.stderr.write("ai-gate-logs: specify either --service or a file path, not both\n")
        return 75
    if not service and not file_path:
        sys.stderr.write("ai-gate-logs: requires --service <unit> or <file_path>\n")
        return 75

    if service:
        bin_path = resolve_binary("journalctl")
        if not bin_path:
            sys.stderr.write("ai-gate-logs: journalctl not available\n")
            return 127
        cmd_argv = [bin_path, "--no-pager", "-u", service, "-n", lines]
        if since:
            cmd_argv.extend(["--since", since])
    else:
        bin_path = resolve_binary("tail")
        if not bin_path:
            sys.stderr.write("ai-gate-logs: tail not available\n")
            return 127
        cmd_argv = [bin_path, "-n", lines, "--", str(file_path)]

    rc, out, err, truncated, timed_out = run_with_caps(cmd_argv, timeout=timeout, max_bytes=max_bytes)
    if timed_out:
        sys.stderr.write("ai-gate-logs: timed out\n")
        return 124

    if grep_pat:
        filtered = [
            line for line in out.decode("utf-8", errors="replace").splitlines()
            if grep_pat in line
        ]
        out = ("\n".join(filtered) + ("\n" if filtered else "")).encode("utf-8")

    sys.stdout.buffer.write(out)
    if err:
        sys.stderr.buffer.write(err)
    if truncated:
        sys.stderr.write("\n[ai-gate: output truncated]\n")
    return rc


def main() -> int:
    policy_path = Path(os.environ.get("AI_GATE_POLICY", DEFAULT_POLICY_PATH))
    if not policy_path.is_file():
        sys.stderr.write(f"ai-gate: missing policy file {policy_path}\n")
        return 79

    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    timeout = int(policy.get("timeout", DEFAULT_TIMEOUT))
    max_bytes = int(policy.get("max_bytes", DEFAULT_MAX_BYTES))

    cmd = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    try:
        argv, _ = validate_command(cmd, policy, check_realpath=True)
    except GateDenied as exc:
        sys.stderr.write(f"ai-gate: denied ({exc.rule}): {exc.reason}\n")
        return 72

    if argv[0] == "ai-gate-health":
        return _run_native_health(timeout=timeout, max_bytes=max_bytes)
    if argv[0] == "ai-gate-logs":
        return _run_native_logs(argv, timeout=timeout, max_bytes=max_bytes)

    bin_path = resolve_binary(argv[0])
    if not bin_path:
        sys.stderr.write(f"ai-gate: binary not installed for {argv[0]}\n")
        return 127

    rc, out, err, truncated, timed_out = run_with_caps(
        [bin_path, *argv[1:]], timeout=timeout, max_bytes=max_bytes
    )
    sys.stdout.buffer.write(out)
    if err:
        sys.stderr.buffer.write(err)
    if timed_out:
        sys.stderr.write(f"\n[ai-gate: timed out after {timeout}s]\n")
        return 124
    if truncated:
        sys.stderr.write(f"\n[ai-gate: output capped at {max_bytes} bytes]\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
