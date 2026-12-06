# sshaccess (v0.1)

A small, auditable, defense-in-depth SSH skill for AI agents — built with **zero external dependencies** (Python 3.9+ stdlib + native OpenSSH).

## Honest Security Architecture

`sshaccess` does not pretend client-side regexes are a sandbox. Security is built in layers:

1. **Server-Side Boundary (Primary)**: Dedicated least-privilege `ai-ops` user + root-owned `/etc/ssh/authorized_keys/ai-ops` with forced command `command="/usr/local/bin/ai-gate",restrict` running [references/ai-gate.py](./references/ai-gate.py) (shell-free `subprocess.Popen(..., shell=False)`, absolute binary table, `os.path.realpath()` anti-symlink `read_roots`, server-side timeout & output cap).
2. **Root-Owned Trust Root & Cryptographic Signing**: `/etc/sshaccess/allowed_signers` (root-owned, verified up to `/`) verifies `ssh-keygen -Y` signatures across 3 namespaces:
   - `sshaccess-policy-v1`: Signs `~/.sshaccess/config.json` (including `serial`, `valid_until <= 30d`, `ssh_config_sha256`, `known_hosts_sha256`).
   - `sshaccess-approval-v1`: WYSIWYS out-of-band human approvals (full command inside signed payload, 6-char SHA-256 confirmation code, 5–10 min TTL).
   - `sshaccess-audit-v1`: Signed audit checkpoints to detect tail deletion.
3. **Client-Side Guardrails & Prompt-Injection Hygiene**: Strict declarative R5 allowlist for `prod`/`readonly`, always-on secret redaction (including truncated PEMs & DB URIs), nonce-tagged `<untrusted_remote_output id="...">`, bounded `Popen` output cap, and JSON-only exit codes (`0`, `70–79`).

See [references/security-policy.md](./references/security-policy.md) for the exact guarantee-level table.

## Quick Setup (Human Operator)

### 1. Harden the Target Server (Required Primary Boundary)
Follow [references/server-hardening.md](./references/server-hardening.md) to deploy `ai-ops`, `/usr/local/bin/ai-gate`, `/etc/ai-gate/policy.json`, and root-owned `authorized_keys`.

Export the server policy directly from the single source of truth:
```bash
python3 scripts/ssh_admin.py export-gate-policy --read-roots /var/log --out policy.json
```

### 2. Initialize Your Passphrase-Protected Approver Key & Root-Owned Trust Root
```bash
python3 scripts/ssh_admin.py init-approver
python3 scripts/ssh_admin.py install-trust --sealed
```
Run the printed `sudo install` commands in your terminal. Never `ssh-add` the approver key or store its passphrase in Keychain.

### 3. Import & Allow a Host
```bash
python3 scripts/ssh_admin.py import-host prod-web --identity ~/.ssh/id_ed25519_ai_ops
python3 scripts/ssh_admin.py allow prod-web \
  --approver-key ~/.ssh/id_ed25519_sshaccess_approver \
  --env prod --mode readonly --read-roots /var/log
```
> Note: `import-host` requires an explicit dedicated `--identity` key and never copies default keys, `ProxyCommand`, `ForwardAgent`, or `ProxyJump` (bastion hosts are not supported in v0.1).

### 4. Install the Skill (via `bunx` / `npx` or manual symlink)

Using `bunx` or `npx` (copies skill files cleanly into `~/.agents/skills/sshaccess` by default):
```bash
# From npm (after publishing) or from a GitHub repo:
bunx sshaccess
npx sshaccess

# Or directly from this local folder / GitHub:
bunx /Users/bagaskara/Development/skills/sshaccess
npx /Users/bagaskara/Development/skills/sshaccess --target antigravity
# Targets: agents (default: ~/.agents/skills), antigravity (~/.gemini/config/skills), claude (~/.claude/skills), or all
# Add --symlink for local dev repos, --force to overwrite, or --uninstall to remove
```

Or using `skills` CLI / manual symlink:
```bash
npx skills add /Users/bagaskara/Development/skills/sshaccess
# or manually:
ln -s /Users/bagaskara/Development/skills/sshaccess ~/.agents/skills/sshaccess
```
Also configure your agent runtime's permission rules to deny raw `ssh`, `scp`, and `rsync` commands.

### 5. Verify
```bash
python3 scripts/ssh_ctl.py doctor
python3 scripts/ssh_ctl.py hosts
python3 scripts/ssh_ctl.py health prod-web
```

### 6. Human Approval Flow (for `staging`/`dev` Tier 2 Commands)
When `ssh_ctl.py exec` returns exit `71` (`needs_approval`) with an `approval_id`, review and sign it in your own terminal:
```bash
python3 scripts/ssh_admin.py approvals
python3 scripts/ssh_admin.py approve <approval_id> --approver-key ~/.ssh/id_ed25519_sshaccess_approver
```

### 7. Audit Checkpoints & Verification
```bash
python3 scripts/ssh_admin.py audit-checkpoint --approver-key ~/.ssh/id_ed25519_sshaccess_approver
python3 scripts/ssh_admin.py audit-verify
```

## Running Tests

```bash
# Unit tests + bypass_corpus.json + ai-gate.py parity
python3 -m unittest discover -s tests -v

# Optional real Docker sshd + forced-command ai-gate.py integration test
SSHACCESS_RUN_DOCKER_TESTS=1 python3 -m unittest tests/test_integration_docker.py -v
```

## Roadmap

- **v0.1 (Current)**: Read-only core (`hosts`, `classify`, `exec`, `health`, `logs`, `audit`, `doctor`), WYSIWYS signed approvals, signed policy & audit checkpoints, shell-free `ai-gate.py`.
- **v0.1.1**: `upload` (signed approval over file content SHA-256 + `realpath()` anti-symlink) & `download` (strictly locked to quarantine `~/.sshaccess/downloads/<host>/`), using a separate transfer key/user.
- **v0.2**: Server-side approval verification in `ai-gate.py` (`AIGATE1 <b64url payload> <b64url sig> -- <cmd>`), `diff` (redacted), `exec-multi` (read-only only), `run-script` (always requires signed approval).
- **Later**: Managed `tunnel` (`allowed_forwards` + `ssh -O forward`/`-O cancel`), `rsync`.
