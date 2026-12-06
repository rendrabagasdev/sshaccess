#!/usr/bin/env python3
"""ssh_admin.py — Human-only administrative CLI for sshaccess v0.1.

NOT referenced in SKILL.md. Run directly by the human operator in their own terminal.
Manages approver keys, root-owned trust installation, host import, signed policies,
WYSIWYS approval signing, ControlMaster disconnects, tripwire unlock, and audit verification.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sshaccess_lib import (  # noqa: E402
    APPROVER_IDENTITY,
    DEFAULT_READ_ROOTS,
    DEFAULT_TRUST_ROOT,
    NS_APPROVAL,
    NS_AUDIT,
    NS_POLICY,
)
from sshaccess_lib import approvals, audit, config, guard, transport, trust  # noqa: E402


def _require_tty() -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.stderr.write("Error: ssh_admin.py interactive actions must be run from a human TTY.\n")
        raise SystemExit(1)


def _cmd_init_approver(args: argparse.Namespace, base_dir: Path) -> int:
    _require_tty()
    key_path = Path(os.path.expanduser(args.key))
    if key_path.exists():
        sys.stderr.write(f"Key already exists: {key_path}\n")
        return 1
    key_path.parent.mkdir(parents=True, exist_ok=True)
    bin_path = args.ssh_keygen_bin or trust.check_trusted_binary("ssh-keygen")
    cmd = [bin_path, "-t", args.type, "-a", "100", "-C", "sshaccess-approver", "-f", str(key_path)]
    print(f"Generating passphrase-protected approver key at {key_path} ...")
    print("IMPORTANT: Set a strong passphrase. NEVER run ssh-add on this key or save it to Keychain.")
    res = subprocess.run(cmd, shell=False)
    if res.returncode != 0:
        return res.returncode

    pub = Path(f"{key_path}.pub").read_text(encoding="utf-8").strip().split()
    staged = base_dir / "allowed_signers.staged"
    config.ensure_base_layout(base_dir)
    lines = [
        f'{APPROVER_IDENTITY} namespaces="{ns}" {pub[0]} {pub[1]}'
        for ns in (NS_POLICY, NS_APPROVAL, NS_AUDIT)
    ]
    staged.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(staged, 0o600)
    print(f"\nStaged allowed_signers written to: {staged}")
    print("Next step: install it as root-owned trust root:")
    print(f"  python3 {Path(__file__).resolve()} install-trust --staged {staged}")
    return 0


def _cmd_install_trust(args: argparse.Namespace, base_dir: Path) -> int:
    staged = Path(os.path.expanduser(args.staged))
    if not staged.is_file():
        sys.stderr.write(f"Staged allowed_signers not found: {staged}\n")
        return 1
    trust_path = Path(DEFAULT_TRUST_ROOT)
    print("Run the following commands as root (sudo) in your terminal:\n")
    print(f"  sudo install -d -o root -g wheel -m 0755 {trust_path.parent}")
    print(f"  sudo install -o root -g wheel -m 0444 {staged} {trust_path}")
    if args.sealed:
        repo_scripts = Path(__file__).resolve().parent
        sealed_dir = Path("/Library/Application Support/sshaccess/scripts")
        print("\n# Optional R4 Sealed Install (prevents same-user patching of ssh_ctl.py / approvals.py):")
        print(f"  sudo install -d -o root -g wheel -m 0755 '{sealed_dir}'")
        print(f"  sudo rsync -a --delete '{repo_scripts}/' '{sealed_dir}/'")
        print(f"  sudo chown -R root:wheel '{sealed_dir.parent}'")
        print(f"  sudo chmod -R go-w '{sealed_dir.parent}'")
    return 0


def _cmd_import_host(args: argparse.Namespace, base_dir: Path) -> int:
    _require_tty()
    alias = args.alias
    if not guard.is_valid_alias(alias):
        sys.stderr.write(f"Invalid alias: {alias!r}\n")
        return 1

    src_cfg = Path(os.path.expanduser(args.source))
    parsed = config.parse_ssh_g_allowlisted(alias, src_cfg)
    hostname = args.hostname or parsed.get("hostname", alias)
    user = args.user or parsed.get("user", "ai-ops")
    port = str(args.port or parsed.get("port", "22"))
    identity = Path(os.path.expanduser(args.identity))

    print(f"Importing host {alias!r} into isolated ssh_config:")
    print(f"  HostName:     {hostname}")
    print(f"  User:         {user}")
    print(f"  Port:         {port}")
    print(f"  IdentityFile: {identity.resolve()} (IdentitiesOnly yes)")
    print("  Note: ProxyJump/bastion, ProxyCommand, ForwardAgent, and default keys are NOT imported.\n")

    if not args.skip_keyscan:
        print(f"Scanning host key for {hostname}:{port} via ssh-keyscan ...")
        ks = subprocess.run(
            ["/usr/bin/ssh-keyscan", "-p", port, "-t", "ed25519", hostname],
            capture_output=True,
            text=True,
            shell=False,
        )
        if ks.returncode != 0 or not ks.stdout.strip():
            sys.stderr.write(f"ssh-keyscan failed: {ks.stderr.strip()}\n")
            return 1
        fp = trust.run_trusted("ssh-keygen", ["-lf", "-"], input=ks.stdout.encode("utf-8"), capture_output=True)
        print("Host key fingerprint:")
        print("  " + fp.stdout.decode("utf-8", errors="replace").strip())
        ans = input("Trust this host key and write to isolated known_hosts? [y/N]: ").strip().lower()
        if ans != "y":
            print("Aborted.")
            return 1
        config.ensure_base_layout(base_dir)
        kh_path = base_dir / "known_hosts"
        with kh_path.open("a", encoding="utf-8") as fh:
            fh.write(ks.stdout.strip() + "\n")
        os.chmod(kh_path, 0o600)

    out_cfg = config.upsert_isolated_host(
        base_dir, alias, hostname=hostname, user=user, port=port, identity_path=identity
    )
    print(f"Updated isolated ssh_config: {out_cfg}")
    print(f"Next step: allow and sign policy via `ssh_admin.py allow {alias} --approver-key <key>`")
    return 0


def _cmd_allow(args: argparse.Namespace, base_dir: Path) -> int:
    _require_tty()
    pol = config.load_raw_policy(base_dir)
    roots = [r.strip() for r in args.read_roots.split(",") if r.strip()] if args.read_roots else list(DEFAULT_READ_ROOTS)
    tags = [t.strip() for t in args.tags.split(",") if t.strip()] if args.tags else []
    config.set_host_policy(
        pol,
        args.host,
        env=args.env,
        mode=args.mode,
        read_roots=roots,
        tags=tags,
        description=args.desc or "",
        gated=not args.ungated,
    )
    signed = config.save_and_sign_policy(
        base_dir,
        pol,
        Path(os.path.expanduser(args.approver_key)),
        validity_days=args.validity_days,
        ssh_keygen_bin=args.ssh_keygen_bin,
    )
    print(
        f"Allowed {args.host!r} (env={args.env}, mode={args.mode}, gated={not args.ungated}, "
        f"serial={signed['serial']}). Policy signed."
    )
    return 0


def _cmd_revoke(args: argparse.Namespace, base_dir: Path) -> int:
    _require_tty()
    pol = config.load_raw_policy(base_dir)
    removed = config.remove_host_policy(pol, args.host)
    config.remove_isolated_host(base_dir, args.host)
    closed = transport.disconnect_host(base_dir, args.host)
    signed = config.save_and_sign_policy(
        base_dir,
        pol,
        Path(os.path.expanduser(args.approver_key)),
        ssh_keygen_bin=args.ssh_keygen_bin,
    )
    print(
        f"Revoked {args.host!r} (was_present={removed}, socket_closed={closed}, "
        f"new_serial={signed['serial']}). Remember: true revocation also removes the key on the server."
    )
    return 0


def _cmd_approvals(args: argparse.Namespace, base_dir: Path) -> int:
    items = approvals.list_pending_approvals(base_dir)
    if not items:
        print("No pending approval requests.")
        return 0
    for item in items:
        print(
            f"- {item['approval_id']}  host={item['host']} ({item['env']})  "
            f"ttl={item['expires_in_sec']}s  signed={item['signed']}  code={item['confirm_code']}\n"
            f"  cmd (ascii): {item['command_ascii']}"
        )
    return 0


def _cmd_approve(args: argparse.Namespace, base_dir: Path) -> int:
    _require_tty()
    aid = args.approval_id
    if not guard.is_valid_approval_id(aid):
        sys.stderr.write("Invalid approval_id format.\n")
        return 1

    # WYSIWYS: read ONLY the canonical payload file that will be signed
    payload = approvals.load_approval_payload(base_dir, aid)
    pol = config.load_raw_policy(base_dir)
    hpol = pol.get("hosts", {}).get(payload["host"], {"env": payload["env"], "mode": "standard"})

    # Re-run guard.classify_command independently (never trust agent-supplied reason)
    cls = guard.classify_command(
        payload["command"],
        env=hpol.get("env", payload["env"]),
        mode=hpol.get("mode", "standard"),
        read_roots=hpol.get("read_roots", DEFAULT_READ_ROOTS),
        extra_blocked_patterns=pol.get("extra_blocked_patterns", []),
    )
    code = approvals.command_confirm_code(payload["command"])

    print("\n=== WYSIWYS Approval Review ===")
    print(f"Approval ID:     {aid}")
    print(f"Host:            {payload['host']} (env={payload['env']})")
    print(f"Action:          {payload['action']}")
    print(f"Matched Rule:    {cls.matched_rule} ({cls.decision})")
    print(f"Command (ascii): {ascii(payload['command'])}")
    print(f"Confirm Code:    {code}")
    typed = input(f"\nType confirm code '{code}' to sign this approval (anything else aborts): ").strip()
    if typed != code:
        print("Aborted.")
        return 1

    sig_path = approvals.sign_approval(
        base_dir,
        aid,
        Path(os.path.expanduser(args.approver_key)),
        ssh_keygen_bin=args.ssh_keygen_bin,
    )
    print(f"Signed approval written to: {sig_path}")
    return 0


def _cmd_deny(args: argparse.Namespace, base_dir: Path) -> int:
    removed = approvals.deny_approval(base_dir, args.approval_id)
    print(f"Denied/removed approval {args.approval_id}: {removed}")
    return 0


def _cmd_disconnect(args: argparse.Namespace, base_dir: Path) -> int:
    if args.all:
        n = transport.disconnect_all(base_dir)
        print(f"Closed {n} ControlMaster socket(s).")
    elif args.host:
        ok = transport.disconnect_host(base_dir, args.host)
        print(f"Disconnected {args.host}: {ok}")
    else:
        sys.stderr.write("Specify a host or --all\n")
        return 1
    return 0


def _cmd_unlock(args: argparse.Namespace, base_dir: Path) -> int:
    _require_tty()
    audit.unlock_tripwire(base_dir)
    print("Tripwire unlocked.")
    return 0


def _cmd_export_gate_policy(args: argparse.Namespace, base_dir: Path) -> int:
    roots = [r.strip() for r in args.read_roots.split(",") if r.strip()] if args.read_roots else list(DEFAULT_READ_ROOTS)
    spec = guard.export_policy_spec(roots)
    spec["timeout"] = args.timeout
    spec["max_bytes"] = args.max_bytes
    text = json.dumps(spec, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Exported ai-gate policy to {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_audit_checkpoint(args: argparse.Namespace, base_dir: Path) -> int:
    _require_tty()
    cp = audit.create_signed_checkpoint(
        base_dir,
        Path(os.path.expanduser(args.approver_key)),
        ssh_keygen_bin=args.ssh_keygen_bin,
    )
    print(f"Signed audit checkpoint: count={cp['count']} head_hash={cp['head_hash']}")
    print("Tip: record this head_hash off-host (or ship via syslog) to detect rollback.")
    return 0


def _cmd_audit_verify(args: argparse.Namespace, base_dir: Path) -> int:
    res = audit.verify_audit_chain(
        base_dir,
        trust_root=config.get_trust_root(),
        enforce_root_owned=True,
        expected_anchor=args.anchor,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("valid") else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ssh_admin.py", description="Human-only administrative CLI for sshaccess")
    sub = p.add_subparsers(dest="subcommand", required=True)

    p_init = sub.add_parser("init-approver", help="Generate passphrase-protected approver key")
    p_init.add_argument("--key", default="~/.ssh/id_ed25519_sshaccess_approver")
    p_init.add_argument("--type", default="ed25519", choices=["ed25519", "ed25519-sk"])
    p_init.add_argument("--ssh-keygen-bin")

    p_trust = sub.add_parser("install-trust", help="Print sudo commands to install root-owned trust root")
    p_trust.add_argument("--staged", default="~/.sshaccess/allowed_signers.staged")
    p_trust.add_argument("--sealed", action="store_true", help="Include R4 sealed root-owned script copy")

    p_imp = sub.add_parser("import-host", help="Import host into isolated ssh_config with explicit dedicated key")
    p_imp.add_argument("alias")
    p_imp.add_argument("--identity", required=True, help="Explicit path to dedicated ai-ops private key")
    p_imp.add_argument("--from", dest="source", default="~/.ssh/config")
    p_imp.add_argument("--hostname")
    p_imp.add_argument("--user")
    p_imp.add_argument("--port")
    p_imp.add_argument("--skip-keyscan", action="store_true")

    p_allow = sub.add_parser("allow", help="Add/update host in policy and sign config.json")
    p_allow.add_argument("host")
    p_allow.add_argument("--approver-key", required=True)
    p_allow.add_argument("--env", default="prod", choices=["prod", "staging", "dev"])
    p_allow.add_argument("--mode", default="readonly", choices=["readonly", "standard"])
    p_allow.add_argument("--read-roots", default="/var/log")
    p_allow.add_argument("--tags", default="")
    p_allow.add_argument("--desc", default="")
    p_allow.add_argument("--ungated", action="store_true", help="Host does not run ai-gate.py")
    p_allow.add_argument("--validity-days", type=int, default=30)
    p_allow.add_argument("--ssh-keygen-bin")

    p_rev = sub.add_parser("revoke", help="Revoke host, disconnect socket, and re-sign policy")
    p_rev.add_argument("host")
    p_rev.add_argument("--approver-key", required=True)
    p_rev.add_argument("--ssh-keygen-bin")

    sub.add_parser("approvals", help="List pending approval requests")

    p_app = sub.add_parser("approve", help="Review (WYSIWYS) and sign a pending approval")
    p_app.add_argument("approval_id")
    p_app.add_argument("--approver-key", required=True)
    p_app.add_argument("--ssh-keygen-bin")

    p_deny = sub.add_parser("deny", help="Delete a pending approval request")
    p_deny.add_argument("approval_id")

    p_disc = sub.add_parser("disconnect", help="Close ControlMaster socket(s)")
    p_disc.add_argument("host", nargs="?")
    p_disc.add_argument("--all", action="store_true")

    sub.add_parser("unlock", help="Reset best-effort tripwire lock")

    p_exp = sub.add_parser("export-gate-policy", help="Export R5 policy.json for server /etc/ai-gate/policy.json")
    p_exp.add_argument("--read-roots", default="/var/log")
    p_exp.add_argument("--timeout", type=int, default=30)
    p_exp.add_argument("--max-bytes", type=int, default=16384)
    p_exp.add_argument("--out")

    p_cp = sub.add_parser("audit-checkpoint", help="Create signed audit checkpoint")
    p_cp.add_argument("--approver-key", required=True)
    p_cp.add_argument("--ssh-keygen-bin")

    p_ver = sub.add_parser("audit-verify", help="Verify audit hash chain and signed checkpoint")
    p_ver.add_argument("--anchor")

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    base_dir = config.get_base_dir()
    dispatch = {
        "init-approver": _cmd_init_approver,
        "install-trust": _cmd_install_trust,
        "import-host": _cmd_import_host,
        "allow": _cmd_allow,
        "revoke": _cmd_revoke,
        "approvals": _cmd_approvals,
        "approve": _cmd_approve,
        "deny": _cmd_deny,
        "disconnect": _cmd_disconnect,
        "unlock": _cmd_unlock,
        "export-gate-policy": _cmd_export_gate_policy,
        "audit-checkpoint": _cmd_audit_checkpoint,
        "audit-verify": _cmd_audit_verify,
    }
    return dispatch[args.subcommand](args, base_dir)


if __name__ == "__main__":
    raise SystemExit(main())
