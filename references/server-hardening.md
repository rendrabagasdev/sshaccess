# Server-Side Hardening Guide (Primary Security Boundary)

Client-side wrappers protect against prompt injection and mistakes when the agent obeys the skill, but **server-side hardening is the real boundary** against an adversarial agent with same-user OS access.

## 1. Create a Dedicated Least-Privilege User (`ai-ops`)

```bash
sudo useradd --system --create-home --shell /bin/bash ai-ops
# Optional: grant read-only log access via adm / systemd-journal groups
sudo usermod -aG adm,systemd-journal ai-ops
```

> [!CAUTION]
> **NEVER add `ai-ops` to the `docker` group.** Membership in the `docker` group is root-equivalent (any user in `docker` can mount `/` into a privileged container). If you need `docker ps` / `docker logs`, use either a read-only Docker socket proxy or a narrowly scoped `sudoers` rule.

## 2. Install `/usr/local/bin/ai-gate` and `/etc/ai-gate/policy.json` (Root-Owned)

Export `policy.json` from your workstation:
```bash
python3 scripts/ssh_admin.py export-gate-policy --read-roots /var/log --out policy.json
```

Copy `references/ai-gate.py` and `policy.json` to the server, then install them as root-owned:
```bash
sudo install -o root -g root -m 0755 ai-gate.py /usr/local/bin/ai-gate
sudo install -d -o root -g root -m 0755 /etc/ai-gate
sudo install -o root -g root -m 0644 policy.json /etc/ai-gate/policy.json
```

`ai-gate` enforces:
- Strict ASCII character whitelist (`re.fullmatch`)
- Declarative R5 tool/flag allowlist + `os.path.realpath()` anti-symlink `read_roots`
- Explicit absolute binary table (no `PATH` lookup, scrubbed env, `shell=False`)
- Server-side timeout & output byte cap (`start_new_session=True` + `os.killpg`)
- Native server-owned verbs (`ai-gate-health`, `ai-gate-logs`)

## 3. Configure Root-Owned `authorized_keys` with Forced Command

Generate a dedicated `ed25519` key on your workstation (separate from your personal SSH key and separate from your approver key):
```bash
ssh-keygen -t ed25519 -a 100 -C "ai-ops-sshaccess" -f ~/.ssh/id_ed25519_ai_ops
```

On the server, store `authorized_keys` in a **root-owned** directory so `ai-ops` cannot edit its own `authorized_keys`:

1. In `/etc/ssh/sshd_config` (or `/etc/ssh/sshd_config.d/99-ai-ops.conf`):
   ```sshdconfig
   Match User ai-ops
       AuthorizedKeysFile /etc/ssh/authorized_keys/%u
       PasswordAuthentication no
       KbdInteractiveAuthentication no
       AllowAgentForwarding no
       AllowTcpForwarding no
       X11Forwarding no
       PermitTunnel no
   ```
2. Install the public key with `command="/usr/local/bin/ai-gate",restrict`:
   ```bash
   sudo install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
   echo 'command="/usr/local/bin/ai-gate",restrict ssh-ed25519 AAAA... ai-ops-sshaccess' \
     | sudo tee /etc/ssh/authorized_keys/ai-ops >/dev/null
   sudo chown root:root /etc/ssh/authorized_keys/ai-ops
   sudo chmod 0644 /etc/ssh/authorized_keys/ai-ops
   sudo sshd -t && sudo systemctl reload sshd
   ```

## 4. Narrowly Scoped `sudoers` (Only If Needed on `staging`/`dev`)

Never grant `NOPASSWD: ALL`. Because `sshaccess` runs with `BatchMode=yes` (no TTY), always test elevated commands with `sudo -n` and scope `sudoers` to exact binaries/arguments using `visudo -f /etc/sudoers.d/ai-ops`:

```sudoers
# Example: allow ONLY reading nginx status and reloading nginx (no arbitrary flags)
ai-ops ALL=(root) NOPASSWD: /usr/bin/systemctl status nginx, /usr/bin/systemctl reload nginx
```

## 5. Note on File Transfers (v0.1.1)

Because `command="/usr/local/bin/ai-gate",restrict` blocks `scp` and `sftp`, future v0.1.1 file transfers will use a separate dedicated transfer key/user (or an SFTP-only `ForceCommand internal-sftp` + `ChrootDirectory`) rather than weakening the `ai-gate` forced command.
