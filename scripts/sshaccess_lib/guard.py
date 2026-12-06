"""Command guardrails, declarative R5 tool specs, redaction, and untrusted output wrapping."""

from __future__ import annotations

import posixpath
import re
import secrets
import shlex
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from . import DEFAULT_READ_ROOTS

# Strict character whitelist for prod / readonly / ai-gate:
# Literal space ONLY (no \n, \r, \t, NBSP, quotes, globs, $, ~, \, ;, &, |, >, <).
STRICT_CHAR_WHITELIST = re.compile(r"[A-Za-z0-9_./:=,@+\- ]+", re.ASCII)

# Strict host alias validator
ALIAS_RE = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]*", re.ASCII)

# Strict approval ID validator (32 lowercase hex chars)
APPROVAL_ID_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)

# Typed value validators for declarative R5 tool specs
UINT_RE = re.compile(r"[0-9]+", re.ASCII)
UNIT_RE = re.compile(r"[A-Za-z0-9@._:-]+", re.ASCII)
TIME_RE = re.compile(r"[A-Za-z0-9:._+-]+", re.ASCII)
PRIORITY_RE = re.compile(r"[0-7]|emerg|alert|crit|err|warning|notice|info|debug", re.ASCII)
CONTAINER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)
VALUE_PATTERNS: Dict[str, Any] = {
    "UINT": UINT_RE,
    "UNIT": UNIT_RE,
    "TIME": TIME_RE,
    "PRIORITY": PRIORITY_RE,
    "CONTAINER": CONTAINER_RE,
}

# Sensitive path denylist (Layer 2 defense-in-depth alongside read_roots allowlist)
SENSITIVE_PATH_PREFIXES = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssh/ssh_host_",
    "/proc/",
    "/sys/kernel/",
    "/dev/",
    "/root/.ssh",
)

SENSITIVE_DIR_SEGMENTS = (
    ".ssh",
    ".aws",
    ".kube",
    ".gnupg",
    ".docker",
)

SENSITIVE_BASENAME_EXACT = {
    ".netrc",
    ".pgpass",
    ".my.cnf",
    ".git-credentials",
    ".htpasswd",
    "wp-config.php",
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "authorized_keys",
    "authorized_keys2",
    "known_hosts",
    "shadow",
    "gshadow",
    "sudoers",
}

SENSITIVE_BASENAME_PREFIXES = (
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
)

SENSITIVE_BASENAME_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
    ".jks",
)


@dataclass(frozen=True)
class PathArgs:
    min: int = 0
    max: Optional[int] = None  # None = unlimited


@dataclass(frozen=True)
class ToolSpec:
    flags: Set[str] = field(default_factory=set)
    value_flags: Dict[str, Union[str, Set[str]]] = field(default_factory=dict)
    paths: Optional[PathArgs] = None
    positional: Optional[str] = None  # validator name (e.g. "CONTAINER")
    max_positional: int = 0

    def to_dict(self) -> Dict[str, Any]:
        vf: Dict[str, Any] = {}
        for k, v in sorted(self.value_flags.items()):
            vf[k] = sorted(v) if isinstance(v, set) else v
        return {
            "type": "tool",
            "flags": sorted(self.flags),
            "value_flags": vf,
            "paths": {"min": self.paths.min, "max": self.paths.max} if self.paths else None,
            "positional": self.positional,
            "max_positional": self.max_positional,
        }


@dataclass(frozen=True)
class SubSpec:
    subcommands: Dict[str, Union[ToolSpec, "SubSpec"]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "sub",
            "subcommands": {k: v.to_dict() for k, v in sorted(self.subcommands.items())},
        }


# Declarative R5 Tool Specifications (single source of truth for guard.py and ai-gate.py)
TOOLS: Dict[str, Union[ToolSpec, SubSpec]] = {
    "ls": ToolSpec(
        flags={"-l", "-a", "-h", "-1", "-t", "-r", "-d"},
        paths=PathArgs(min=1),
    ),
    "cat": ToolSpec(
        flags={"-n"},
        paths=PathArgs(min=1),
    ),
    "head": ToolSpec(
        value_flags={"-n": "UINT", "-c": "UINT"},
        paths=PathArgs(min=1),
    ),
    "tail": ToolSpec(
        value_flags={"-n": "UINT", "-c": "UINT"},
        paths=PathArgs(min=1),
    ),
    "stat": ToolSpec(
        paths=PathArgs(min=1),
    ),
    "wc": ToolSpec(
        flags={"-l", "-w", "-c", "-m"},
        paths=PathArgs(min=1),
    ),
    "du": ToolSpec(
        flags={"-s", "-h", "-c", "-k", "-m"},
        value_flags={"-d": "UINT", "--max-depth": "UINT"},
        paths=PathArgs(min=1),
    ),
    "df": ToolSpec(
        flags={"-h", "-T", "-i", "-P"},
    ),
    "free": ToolSpec(
        flags={"-h", "-m", "-g", "-b"},
    ),
    "uptime": ToolSpec(
        flags={"-p", "-s"},
    ),
    "uname": ToolSpec(
        flags={"-a", "-s", "-n", "-r", "-m"},
    ),
    "ps": ToolSpec(
        flags={"-e", "-f", "-a", "-u", "-x", "-w"},
    ),
    "id": ToolSpec(),
    "whoami": ToolSpec(),
    "pwd": ToolSpec(),
    "date": ToolSpec(
        flags={"-u"},
    ),
    "hostname": ToolSpec(
        flags={"-f", "-s"},
    ),
    "ss": ToolSpec(
        flags={"-t", "-u", "-l", "-n", "-p", "-a", "-4", "-6", "-s"},
    ),
    "ip": SubSpec(
        {
            "addr": SubSpec({"show": ToolSpec()}),
            "address": SubSpec({"show": ToolSpec()}),
            "route": SubSpec({"show": ToolSpec()}),
            "link": SubSpec({"show": ToolSpec()}),
        }
    ),
    "journalctl": ToolSpec(
        flags={"--no-pager", "-r", "-x", "-e"},
        value_flags={
            "-u": "UNIT",
            "-n": "UINT",
            "--since": "TIME",
            "--until": "TIME",
            "-p": "PRIORITY",
            "-o": {"short", "short-iso", "json"},
        },
    ),
    "systemctl": SubSpec(
        {
            "status": ToolSpec(flags={"--no-pager"}, positional="UNIT", max_positional=1),
            "is-active": ToolSpec(positional="UNIT", max_positional=1),
            "is-enabled": ToolSpec(positional="UNIT", max_positional=1),
            "is-failed": ToolSpec(positional="UNIT", max_positional=1),
            "list-units": ToolSpec(
                flags={"--no-pager", "--all", "--failed"},
                value_flags={"--type": {"service", "socket", "timer", "mount"}},
            ),
            "list-timers": ToolSpec(flags={"--no-pager", "--all"}),
        }
    ),
    "docker": SubSpec(
        {
            "ps": ToolSpec(flags={"-a", "-q"}),
            "logs": ToolSpec(
                value_flags={"--tail": "UINT", "--since": "TIME"},
                positional="CONTAINER",
                max_positional=1,
            ),
            "stats": ToolSpec(flags={"--no-stream"}),
        }
    ),
    # Server-owned native verbs implemented by ai-gate.py
    "ai-gate-health": ToolSpec(),
    "ai-gate-logs": ToolSpec(
        value_flags={
            "--service": "UNIT",
            "--lines": "UINT",
            "--since": "TIME",
            "--grep": "TIME",
        },
        paths=PathArgs(min=0, max=1),
    ),
}


def export_policy_spec(read_roots: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Export declarative R5 tool specs as a JSON-serializable policy dict for ai-gate.py."""
    return {
        "version": 1,
        "read_roots": list(read_roots) if read_roots is not None else list(DEFAULT_READ_ROOTS),
        "tools": {name: spec.to_dict() for name, spec in sorted(TOOLS.items())},
        "sensitive_path_prefixes": list(SENSITIVE_PATH_PREFIXES),
        "sensitive_dir_segments": list(SENSITIVE_DIR_SEGMENTS),
        "sensitive_basename_exact": sorted(SENSITIVE_BASENAME_EXACT),
        "sensitive_basename_prefixes": list(SENSITIVE_BASENAME_PREFIXES),
        "sensitive_basename_suffixes": list(SENSITIVE_BASENAME_SUFFIXES),
    }


@dataclass(frozen=True)
class GuardResult:
    decision: str  # "allowed" | "needs_approval" | "blocked"
    reason: str
    matched_rule: str


# Tier 1: Hard-blocked patterns for dev/staging (evasion-aware speed bump; NOT a sandbox)
TIER1_HARD_BLOCK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "rm_root_or_home",
        re.compile(
            r"(?:^|[;&|]\s*|&&\s*|\|\|\s*)(?:\\|/bin/|/usr/bin/)?rm\b[^\n;&|]*"
            r"(?:--no-preserve-root|-[a-zA-Z]*[rR][a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*[rR])"
            r"[^\n;&|]*(?:\s+(?:/\S*|\*|~|\$HOME|\.)(?:\s|$))",
            re.IGNORECASE,
        ),
    ),
    (
        "rm_evasion_subshell",
        re.compile(r"\$\(\s*(?:echo|printf)\s+[^\)]*\brm\b", re.IGNORECASE),
    ),
    (
        "disk_wipe_mkfs_dd",
        re.compile(
            r"\b(?:mkfs(?:\.[a-z0-9]+)?|wipefs|fdisk|parted|gdisk|sfdisk)\b"
            r"|\bdd\b[^\n;&|]*\bof=/dev/"
            r"|\bshred\b[^\n;&|]*/dev/"
            r"|>\s*/dev/(?:sd|nvme|vd|hd|xvd|disk)\w*",
            re.IGNORECASE,
        ),
    ),
    (
        "power_state",
        re.compile(
            r"\b(?:shutdown|reboot|poweroff|halt)\b"
            r"|\binit\s+[06]\b"
            r"|\bsystemctl\s+(?:poweroff|reboot|halt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "fork_bomb",
        re.compile(r":\(\)\s*\{[^}]*:\s*\|\s*:\s*&[^}]*\}\s*;?\s*:"),
    ),
    (
        "pipe_to_shell",
        re.compile(
            r"\b(?:curl|wget|base64)\b[^\n]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "inline_interpreter_exec",
        re.compile(
            r"\b(?:python|python3|perl|ruby|node|php)\b[^\n;&|]*\s+-[ce]\s+",
            re.IGNORECASE,
        ),
    ),
    (
        "find_delete_root",
        re.compile(r"\bfind\s+/\s+[^\n;&|]*-delete\b", re.IGNORECASE),
    ),
    (
        "chmod_chown_root",
        re.compile(
            r"\b(?:chmod|chown)\b[^\n;&|]*-[a-zA-Z]*R[^\n;&|]*\s+/(?:\s|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "ssh_auth_tamper",
        re.compile(
            r"(?:>|rm\b|truncate\b|sed\s+-i)[^\n;&|]*(?:authorized_keys|/etc/sudoers)",
            re.IGNORECASE,
        ),
    ),
)

# Tier 2: Approval-required patterns for dev/staging
TIER2_APPROVAL_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("privilege_escalation", re.compile(r"(?:^|[;&|]\s*|\s)(?:sudo|su|doas)\b")),
    ("file_deletion", re.compile(r"(?:^|[;&|]\s*|&&\s*|\|\|\s*)(?:\\|/bin/|/usr/bin/)?(?:rm|unlink|shred)\b")),
    (
        "service_mutation",
        re.compile(
            r"\bsystemctl\s+(?:restart|stop|start|reload|disable|enable|mask|unmask)\b"
            r"|\bservice\s+\S+\s+(?:restart|stop|start|reload)\b"
        ),
    ),
    (
        "container_mutation",
        re.compile(r"\bdocker\s+(?:rm|rmi|stop|kill|restart|prune|exec|run|system\s+prune)\b|\bkubectl\s+(?:delete|apply|patch|edit|exec)\b"),
    ),
    ("process_signal", re.compile(r"\b(?:kill|pkill|killall)\b")),
    ("firewall_network", re.compile(r"\b(?:ufw|iptables|ip6tables|nft|firewall-cmd)\b")),
    (
        "package_management",
        re.compile(
            r"\b(?:apt|apt-get|yum|dnf|apk|pacman|brew|pip|pip3|npm)\s+"
            r"(?:install|remove|purge|uninstall|upgrade|dist-upgrade|autoremove)\b"
        ),
    ),
    ("system_mutation_flags", re.compile(r"\b(?:date\s+-s|ip\s+(?:link|addr|route)\s+(?:set|add|del|flush)|ss\s+[^\n;&|]*-K)\b")),
)


def is_valid_alias(alias: str) -> bool:
    return bool(ALIAS_RE.fullmatch(alias))


def is_valid_approval_id(approval_id: str) -> bool:
    return bool(APPROVAL_ID_RE.fullmatch(approval_id))


def is_sensitive_path(raw_path: str) -> Optional[str]:
    """Return matched rule name if raw_path refers to a sensitive file/dir, else None."""
    if not raw_path:
        return None
    norm = posixpath.normpath(raw_path)
    lower = norm.lower()

    for prefix in SENSITIVE_PATH_PREFIXES:
        if lower == prefix.rstrip("/") or lower.startswith(prefix):
            return f"sensitive_prefix:{prefix}"

    parts = [p for p in norm.split("/") if p and p != "."]
    for seg in parts:
        if seg in SENSITIVE_DIR_SEGMENTS:
            return f"sensitive_dir:{seg}"

    base = posixpath.basename(norm)
    base_lower = base.lower()
    if base_lower in SENSITIVE_BASENAME_EXACT:
        return f"sensitive_file:{base_lower}"
    for pref in SENSITIVE_BASENAME_PREFIXES:
        if base_lower == pref or base_lower.startswith(pref):
            return f"sensitive_file_prefix:{pref}"
    for suf in SENSITIVE_BASENAME_SUFFIXES:
        if base_lower.endswith(suf):
            return f"sensitive_file_suffix:{suf}"
    if "credentials" in base_lower:
        return "sensitive_file_keyword:credentials"

    return None


def is_under_read_roots(raw_path: str, read_roots: Sequence[str]) -> bool:
    """Check whether normalized raw_path lies strictly within one of read_roots."""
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


def _validate_value(validator: Union[str, Set[str]], value: str) -> bool:
    if isinstance(validator, set):
        return value in validator
    pat = VALUE_PATTERNS.get(validator)
    if pat is None:
        return False
    return bool(pat.fullmatch(value))


def _check_tool_spec(
    argv: List[str],
    spec_node: Union[ToolSpec, SubSpec],
    read_roots: Sequence[str],
    idx: int = 1,
) -> Optional[GuardResult]:
    """Validate argv[idx:] against declarative ToolSpec/SubSpec. Returns None if valid."""
    if isinstance(spec_node, SubSpec):
        if idx >= len(argv):
            return GuardResult("blocked", f"Missing required subcommand for {argv[0]}", "spec:missing_subcommand")
        sub = argv[idx]
        if sub not in spec_node.subcommands:
            return GuardResult(
                "blocked",
                f"Subcommand {sub!r} is not allowed for {argv[0]}",
                f"spec:disallowed_subcommand:{argv[0]}:{sub}",
            )
        return _check_tool_spec(argv, spec_node.subcommands[sub], read_roots, idx + 1)

    spec = spec_node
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
                if opt not in spec.value_flags:
                    return GuardResult(
                        "blocked",
                        f"Flag {opt!r} is not allowed for {argv[0]}",
                        f"spec:disallowed_flag:{argv[0]}:{opt}",
                    )
                if not _validate_value(spec.value_flags[opt], val):
                    return GuardResult(
                        "blocked",
                        f"Invalid value for {opt} in {argv[0]}",
                        f"spec:invalid_flag_value:{argv[0]}:{opt}",
                    )
                i += 1
                continue
            if tok in spec.flags:
                i += 1
                continue
            if tok in spec.value_flags:
                if i + 1 >= n:
                    return GuardResult(
                        "blocked",
                        f"Missing value for {tok} in {argv[0]}",
                        f"spec:missing_flag_value:{argv[0]}:{tok}",
                    )
                val = argv[i + 1]
                if not _validate_value(spec.value_flags[tok], val):
                    return GuardResult(
                        "blocked",
                        f"Invalid value for {tok} in {argv[0]}",
                        f"spec:invalid_flag_value:{argv[0]}:{tok}",
                    )
                i += 2
                continue
            return GuardResult(
                "blocked",
                f"Flag {tok!r} is not allowed for {argv[0]}",
                f"spec:disallowed_flag:{argv[0]}:{tok}",
            )

        if tok.startswith("-") and len(tok) > 1:
            if tok in spec.flags:
                i += 1
                continue
            if tok in spec.value_flags:
                if i + 1 >= n:
                    return GuardResult(
                        "blocked",
                        f"Missing value for {tok} in {argv[0]}",
                        f"spec:missing_flag_value:{argv[0]}:{tok}",
                    )
                val = argv[i + 1]
                if not _validate_value(spec.value_flags[tok], val):
                    return GuardResult(
                        "blocked",
                        f"Invalid value for {tok} in {argv[0]}",
                        f"spec:invalid_flag_value:{argv[0]}:{tok}",
                    )
                i += 2
                continue
            # Combined short flags (e.g. -lah): every single char must be in spec.flags
            if len(tok) > 2:
                chars = tok[1:]
                for ch in chars:
                    single = f"-{ch}"
                    if single not in spec.flags:
                        return GuardResult(
                            "blocked",
                            f"Flag {single!r} in {tok!r} is not allowed for {argv[0]}",
                            f"spec:disallowed_flag:{argv[0]}:{single}",
                        )
                i += 1
                continue
            return GuardResult(
                "blocked",
                f"Flag {tok!r} is not allowed for {argv[0]}",
                f"spec:disallowed_flag:{argv[0]}:{tok}",
            )

        # Non-flag argument
        if spec.paths is not None:
            paths.append(tok)
        elif spec.positional is not None:
            positionals.append(tok)
        else:
            return GuardResult(
                "blocked",
                f"Unexpected positional argument {tok!r} for {argv[0]}",
                f"spec:unexpected_arg:{argv[0]}",
            )
        i += 1

    # Validate paths
    if spec.paths is not None:
        if len(paths) < spec.paths.min:
            return GuardResult(
                "blocked",
                f"{argv[0]} requires at least {spec.paths.min} explicit path argument(s)",
                f"spec:missing_path:{argv[0]}",
            )
        if spec.paths.max is not None and len(paths) > spec.paths.max:
            return GuardResult(
                "blocked",
                f"{argv[0]} accepts at most {spec.paths.max} path argument(s)",
                f"spec:too_many_paths:{argv[0]}",
            )
        for p in paths:
            sens = is_sensitive_path(p)
            if sens:
                return GuardResult("blocked", f"Sensitive path blocked: {p}", sens)
            if not is_under_read_roots(p, read_roots):
                return GuardResult(
                    "blocked",
                    f"Path {p!r} is outside allowed read_roots {list(read_roots)}",
                    "spec:outside_read_roots",
                )

    # Validate typed positionals
    if spec.positional is not None:
        if len(positionals) > spec.max_positional:
            return GuardResult(
                "blocked",
                f"Too many arguments for {argv[0]}",
                f"spec:too_many_args:{argv[0]}",
            )
        for pos in positionals:
            if not _validate_value(spec.positional, pos):
                return GuardResult(
                    "blocked",
                    f"Invalid argument {pos!r} for {argv[0]}",
                    f"spec:invalid_arg:{argv[0]}",
                )

    return None


def _scan_tokens_for_sensitive_paths(command: str) -> Optional[GuardResult]:
    """Best-effort scan of tokens (including --opt=/path) for sensitive paths."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    for tok in tokens:
        candidates = [tok]
        if "=" in tok:
            _, val = tok.split("=", 1)
            if val:
                candidates.append(val)
        for cand in candidates:
            cleaned = cand.strip("'\"")
            if cleaned.startswith("~"):
                cleaned = "/root" + cleaned[1:]
            sens = is_sensitive_path(cleaned)
            if sens:
                return GuardResult("blocked", f"Access to sensitive path blocked ({sens})", sens)
    return None


def classify_command(
    command: str,
    env: str = "prod",
    mode: str = "readonly",
    read_roots: Optional[Sequence[str]] = None,
    extra_blocked_patterns: Optional[Sequence[str]] = None,
) -> GuardResult:
    """Classify a remote command under the host's env/mode policy."""
    if not command or not command.strip():
        return GuardResult("blocked", "Empty command", "empty_command")

    roots = list(read_roots) if read_roots is not None else list(DEFAULT_READ_ROOTS)

    # Layer 1: Custom extra blocked patterns (always enforced)
    if extra_blocked_patterns:
        for idx, pat_str in enumerate(extra_blocked_patterns):
            if re.search(pat_str, command):
                return GuardResult("blocked", f"Matched custom blocked pattern #{idx}", f"custom_block:{idx}")

    # Strict allowlist mode for prod and readonly hosts
    if env == "prod" or mode == "readonly":
        if not STRICT_CHAR_WHITELIST.fullmatch(command):
            return GuardResult(
                "blocked",
                "Command contains disallowed characters (only ASCII alphanumeric, space, and _./:=,@+- allowed in prod/readonly)",
                "strict:charset_whitelist",
            )
        try:
            argv = shlex.split(command)
        except ValueError:
            return GuardResult("blocked", "Failed to parse command tokens", "strict:parse_error")
        if not argv:
            return GuardResult("blocked", "Empty command", "empty_command")

        cmd_name = argv[0]
        if "/" in cmd_name:
            return GuardResult(
                "blocked",
                f"Bare command name required (path {cmd_name!r} rejected)",
                "strict:non_bare_argv0",
            )
        if cmd_name not in TOOLS:
            return GuardResult(
                "blocked",
                f"Command {cmd_name!r} is not in the prod/readonly allowlist",
                f"strict:not_in_allowlist:{cmd_name}",
            )

        spec_err = _check_tool_spec(argv, TOOLS[cmd_name], roots, idx=1)
        if spec_err is not None:
            return spec_err

        return GuardResult("allowed", "Matched strict allowlist specification", f"allowlist:{cmd_name}")

    # dev / staging (standard mode): sensitive path check + Tier 1 hard-block + Tier 2 approval
    sens_err = _scan_tokens_for_sensitive_paths(command)
    if sens_err is not None:
        return sens_err

    for rule_name, pat in TIER1_HARD_BLOCK_PATTERNS:
        if pat.search(command):
            return GuardResult("blocked", f"Hard-blocked dangerous command ({rule_name})", f"tier1:{rule_name}")

    for rule_name, pat in TIER2_APPROVAL_PATTERNS:
        if pat.search(command):
            return GuardResult(
                "needs_approval",
                f"Mutating or elevated command requires human approval ({rule_name})",
                f"tier2:{rule_name}",
            )

    return GuardResult("allowed", "Command permitted under dev/staging policy", "tier3:allowed")


# Always-on secret redaction patterns
REDACTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    # Truncation-safe PEM block: redacts from BEGIN to END OR end-of-buffer
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # Database & broker connection URIs with credentials
    (
        "connection_uri",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp|amqps)://[^\s'\"<>]+",
            re.IGNORECASE,
        ),
        "[REDACTED:CONNECTION_URI]",
    ),
    # AWS access keys
    (
        "aws_key",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_KEY]",
    ),
    # GitHub / Slack / Stripe tokens
    (
        "service_token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,}|sk_(?:live|test)_[A-Za-z0-9]{16,})\b"
        ),
        "[REDACTED:TOKEN]",
    ),
    # Bearer / JWT tokens
    (
        "bearer_token",
        re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{12,}", re.IGNORECASE),
        "Bearer [REDACTED:TOKEN]",
    ),
    # CLI inline password flags (e.g. mysql -pSECRET, --password=SECRET)
    (
        "cli_password",
        re.compile(r"(?:--password=|--passwd=|-p)([^\s'\"]{2,})"),
        "--password=[REDACTED]",
    ),
    # Environment-style secret assignments (PASSWORD=..., API_KEY=..., SECRET=..., TOKEN=...)
    (
        "env_secret",
        re.compile(
            r"\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*=\s*([^\s'\"#]+)",
            re.IGNORECASE,
        ),
        r"\1=[REDACTED]",
    ),
)


def redact_secrets(text: str) -> Tuple[str, int]:
    """Always-on secret redaction. Returns (redacted_text, replacement_count)."""
    total = 0
    out = text
    for _, pat, repl in REDACTION_PATTERNS:
        out, count = pat.subn(repl, out)
        total += count
    return out, total


def wrap_untrusted(text: str, nonce: Optional[str] = None) -> Tuple[str, str]:
    """Wrap remote output in a per-call nonce-tagged <untrusted_remote_output> delimiter."""
    tag_id = nonce if nonce is not None else secrets.token_hex(8)
    # Neutralize any literal tag name in the remote payload (case-insensitive)
    safe_body = re.sub(
        r"untrusted_remote_output",
        "untrusted_remote_output_escaped",
        text,
        flags=re.IGNORECASE,
    )
    wrapped = (
        f'<untrusted_remote_output id="{tag_id}">\n'
        f"{safe_body}\n"
        f'</untrusted_remote_output id="{tag_id}">'
    )
    return wrapped, tag_id
