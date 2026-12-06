"""sshaccess_lib — Core library for the sshaccess AI agent SSH skill."""

from __future__ import annotations

VERSION = "0.1.0"

# Wrapper exit codes (70-79 range avoids collisions with remote exit codes & SSH 255)
EXIT_OK = 0
EXIT_REMOTE_ERROR = 70
EXIT_NEEDS_APPROVAL = 71
EXIT_BLOCKED = 72
EXIT_NOT_ALLOWED = 73
EXIT_TIMEOUT = 74
EXIT_INVALID_ARGS = 75
EXIT_TRANSPORT_ERROR = 76
EXIT_INTERNAL_ERROR = 77
EXIT_LOCKED = 78
EXIT_TRUST_ERROR = 79

# ssh-keygen -Y signing namespaces
NS_POLICY = "sshaccess-policy-v1"
NS_APPROVAL = "sshaccess-approval-v1"
NS_AUDIT = "sshaccess-audit-v1"

APPROVER_IDENTITY = "sshaccess-approver"
DEFAULT_BASE_DIR = "~/.sshaccess"
DEFAULT_TRUST_ROOT = "/etc/sshaccess/allowed_signers"

DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 300
DEFAULT_CONNECT_TIMEOUT = 10
DEFAULT_MAX_OUTPUT_BYTES = 16384
MAX_APPROVAL_TTL_SECONDS = 600
DEFAULT_APPROVAL_TTL_SECONDS = 300
MAX_POLICY_VALIDITY_SECONDS = 30 * 24 * 3600  # 30 days
MAX_SOCKET_PATH_BYTES = 96
DEFAULT_READ_ROOTS = ["/var/log"]
