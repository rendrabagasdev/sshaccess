"""Hardened OpenSSH transport with ControlMaster (%C), bounded Popen caps, health, and logs."""

from __future__ import annotations

import os
import posixpath
import shlex
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TIMEOUT,
    MAX_SOCKET_PATH_BYTES,
    MAX_TIMEOUT,
)
from .guard import (
    UNIT_RE,
    is_sensitive_path,
    is_under_read_roots,
    is_valid_alias,
    redact_secrets,
    wrap_untrusted,
)
from .trust import check_trusted_binary, clean_env, run_trusted


@dataclass(frozen=True)
class ExecResult:
    remote_exit_code: Optional[int]
    stdout: str
    stderr: str
    stdout_wrapped: str
    stderr_wrapped: str
    nonce: str
    truncated: bool
    timed_out: bool
    transport_error: bool
    duration_ms: int
    redactions: int


def control_socket_dir(base_dir: Path) -> Path:
    d = base_dir / "s"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def estimated_control_path_bytes(base_dir: Path) -> int:
    """Estimate max socket path length on macOS/Linux: <dir>/ + 40 (%C) + 17 (OpenSSH random suffix)."""
    s_dir = str(base_dir / "s")
    return len(s_dir.encode("utf-8")) + 1 + 40 + 17


def can_use_control_master(base_dir: Path) -> bool:
    return estimated_control_path_bytes(base_dir) <= MAX_SOCKET_PATH_BYTES


def build_ssh_base_args(
    base_dir: Path,
    *,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
    use_control_master: Optional[bool] = None,
) -> List[str]:
    ssh_cfg = base_dir / "ssh_config"
    known_hosts = base_dir / "known_hosts"
    args = [
        "-F",
        str(ssh_cfg),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        f"ConnectTimeout={int(connect_timeout)}",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
    ]
    enable_cm = can_use_control_master(base_dir) if use_control_master is None else use_control_master
    if enable_cm:
        s_dir = control_socket_dir(base_dir)
        args.extend(
            [
                "-o",
                "ControlMaster=auto",
                "-o",
                "ControlPersist=120",
                "-o",
                f"ControlPath={s_dir}/%C",
            ]
        )
    else:
        args.extend(["-o", "ControlMaster=no"])
    return args


def _wrap_remote_timeout_ungated(command: str, timeout: int) -> str:
    """Wrap command for ungated dev/staging hosts with POSIX/BusyBox fallback timeout."""
    quoted = shlex.quote(command)
    t = int(timeout)
    return (
        f"if command -v timeout >/dev/null 2>&1; then "
        f"timeout -k 5 {t} sh -c {quoted} 2>/dev/null || timeout {t} sh -c {quoted}; "
        f"else sh -c {quoted}; fi"
    )


def run_popen_bounded(
    argv: Sequence[str],
    *,
    timeout: int = DEFAULT_TIMEOUT,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    env: Optional[Dict[str, str]] = None,
) -> tuple[Optional[int], bytes, bytes, bool, bool, int]:
    """Run argv via Popen with incremental bounded reads and process-group kill on cap/timeout."""
    started = time.monotonic()
    proc = subprocess.Popen(
        list(argv),
        env=env if env is not None else clean_env(),
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )

    out_chunks: List[bytes] = []
    err_chunks: List[bytes] = []
    state: Dict[str, Any] = {"bytes": 0, "truncated": False, "lock": threading.Lock()}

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
                    remaining = max_output_bytes - state["bytes"]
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
    deadline = started + timeout
    while proc.poll() is None:
        if time.monotonic() >= deadline:
            timed_out = True
            _kill_group()
            break
        time.sleep(0.05)

    t_out.join(timeout=2)
    t_err.join(timeout=2)
    rc = proc.wait() if proc.poll() is None else proc.returncode
    duration_ms = int((time.monotonic() - started) * 1000)
    return rc, b"".join(out_chunks), b"".join(err_chunks), state["truncated"], timed_out, duration_ms


def run_ssh_command(
    base_dir: Path,
    host: str,
    command: str,
    *,
    gated: bool = True,
    timeout: int = DEFAULT_TIMEOUT,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
    use_control_master: Optional[bool] = None,
) -> ExecResult:
    """Execute remote command via trusted /usr/bin/ssh with bounded output, redaction, and nonce wrap."""
    if not is_valid_alias(host):
        raise ValueError(f"Invalid host alias: {host!r}")

    eff_timeout = max(1, min(int(timeout), MAX_TIMEOUT))
    ssh_bin = check_trusted_binary("ssh")
    base_args = build_ssh_base_args(
        base_dir,
        connect_timeout=connect_timeout,
        use_control_master=use_control_master,
    )

    wire_cmd = command if gated else _wrap_remote_timeout_ungated(command, eff_timeout)
    argv = [ssh_bin, *base_args, "--", host, wire_cmd]

    # Give local deadline a small buffer when remote timeout is active
    local_timeout = eff_timeout + 5 if not gated else eff_timeout
    rc, raw_out, raw_err, truncated, timed_out, duration_ms = run_popen_bounded(
        argv,
        timeout=local_timeout,
        max_output_bytes=max_output_bytes,
        env=clean_env(),
    )

    out_text = raw_out.decode("utf-8", errors="replace")
    err_text = raw_err.decode("utf-8", errors="replace")

    red_out, c1 = redact_secrets(out_text)
    red_err, c2 = redact_secrets(err_text)

    wrapped_out, nonce = wrap_untrusted(red_out)
    wrapped_err, _ = wrap_untrusted(red_err, nonce=nonce)

    # OpenSSH returns 255 for transport/auth/host-key failures; 124 for remote timeout
    is_remote_timeout = timed_out or (rc == 124)
    is_transport_err = (rc == 255) and not is_remote_timeout and not truncated

    return ExecResult(
        remote_exit_code=None if (is_remote_timeout or is_transport_err) else rc,
        stdout=red_out,
        stderr=red_err,
        stdout_wrapped=wrapped_out,
        stderr_wrapped=wrapped_err,
        nonce=nonce,
        truncated=truncated,
        timed_out=is_remote_timeout,
        transport_error=is_transport_err,
        duration_ms=duration_ms,
        redactions=c1 + c2,
    )


def build_health_command(*, gated: bool) -> str:
    if gated:
        return "ai-gate-health"
    return (
        "echo '=== uname ==='; uname -a; "
        "echo '=== uptime ==='; uptime; "
        "echo '=== memory ==='; free -h 2>/dev/null || true; "
        "echo '=== disk ==='; df -h; "
        "echo '=== ports ==='; ss -tuln 2>/dev/null || true; "
        "echo '=== failed_units ==='; systemctl list-units --failed --no-pager 2>/dev/null || true; "
        "echo '=== docker ==='; docker ps 2>/dev/null || true"
    )


def build_logs_command(
    *,
    gated: bool,
    read_roots: Sequence[str],
    service: Optional[str] = None,
    file_path: Optional[str] = None,
    lines: int = 100,
    grep: Optional[str] = None,
    since: Optional[str] = None,
) -> str:
    if bool(service) == bool(file_path):
        raise ValueError("Specify exactly one of --service or --file")
    n_lines = max(1, min(int(lines), 1000))

    if service:
        if not UNIT_RE.fullmatch(service):
            raise ValueError(f"Invalid systemd unit name: {service!r}")
    if file_path:
        norm = posixpath.normpath(file_path)
        sens = is_sensitive_path(norm)
        if sens:
            raise PermissionError(f"Sensitive path blocked ({sens}): {file_path}")
        if not is_under_read_roots(norm, read_roots):
            raise PermissionError(f"Log file {file_path!r} is outside allowed read_roots {list(read_roots)}")
        file_path = norm

    if gated:
        parts = ["ai-gate-logs", "--lines", str(n_lines)]
        if service:
            parts.extend(["--service", service])
        if since:
            parts.extend(["--since", since])
        if grep:
            parts.extend(["--grep", grep])
        if file_path:
            parts.append(file_path)
        return " ".join(parts)

    # Ungated dev/staging host
    if service:
        base_cmd = f"journalctl --no-pager -u {shlex.quote(service)} -n {n_lines}"
        if since:
            base_cmd += f" --since {shlex.quote(since)}"
    else:
        assert file_path is not None
        base_cmd = f"tail -n {n_lines} -- {shlex.quote(file_path)}"

    if grep:
        base_cmd += f" | grep -F -e {shlex.quote(grep)} -- || true"
    return base_cmd


def disconnect_host(base_dir: Path, host: str) -> bool:
    """Close active ControlMaster socket for host (called by revoke & disconnect)."""
    if not is_valid_alias(host) or not can_use_control_master(base_dir):
        return False
    base_args = build_ssh_base_args(base_dir, use_control_master=True)
    res = run_trusted("ssh", [*base_args, "-O", "exit", "--", host], capture_output=True)
    return res.returncode == 0


def disconnect_all(base_dir: Path) -> int:
    """Remove/exit all ControlMaster sockets under <base_dir>/s/."""
    s_dir = base_dir / "s"
    if not s_dir.is_dir():
        return 0
    closed = 0
    for sock in list(s_dir.iterdir()):
        try:
            res = run_trusted("ssh", ["-S", str(sock), "-O", "exit", "placeholder"], capture_output=True)
            if res.returncode == 0:
                closed += 1
            elif sock.exists():
                sock.unlink()
                closed += 1
        except OSError:
            pass
    return closed
