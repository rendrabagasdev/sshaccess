# Security Policy & Threat Model (`sshaccess` v0.1)

## Guarantee Levels (Honest Threat Model)

Because the AI agent runs under the same local OS user, local files writable by that user (`consumed_approvals.json`, `tripwire.json`, unsealed repo scripts) are defense-in-depth only. **Worst-case compromise = the privilege of the remote `ai-ops` user on allowed hosts.**

| Scenario | Protected By |
| :--- | :--- |
| **Agent follows wrapper** (prompt injection, hallucination, misunderstanding) | Client-side: `guard.py` allowlist/denylist, root-owned trust root, signed `config.json`, WYSIWYS `ssh-keygen -Y` approval, redaction, nonce-tagged `<untrusted_remote_output>`, hash-chained audit |
| **Adversarial agent with same-user OS access** | **Only server-side `ai-gate.py` (forced command) and remote `ai-ops` least privilege** (plus optional R4 sealed root-owned script install) |
| **`dev` / `staging` hosts without `ai-gate.py`** | Client-side only — treat as a speed bump and audit trail, not a hard security boundary |

## Environment Policy Matrix

| Host `env` / `mode` | Command Policy | Shell Metacharacters | File Paths |
| :--- | :--- | :--- | :--- |
| **`prod`** or **`readonly`** | Declarative R5 tool & flag allowlist (`guard.py` + `ai-gate.py` parity) | **Blocked** (`re.fullmatch(r"[A-Za-z0-9_./:=,@+\- ]+", re.ASCII)`) | Must normalize under per-host `read_roots` (default `/var/log`) + server `os.path.realpath()` check + sensitive-path denylist |
| **`staging`** / **`dev`** (`standard`) | Tier 1 hard-block (evasion-aware regexes) + Tier 2 signed approval (`sudo`, `rm`, service/container mutation, `kill`, firewall, packages) | Permitted for non-blocked commands | Sensitive-path denylist enforced |

## Cryptographic Signing Namespaces (`ssh-keygen -Y`)

All verification uses root-owned `/usr/bin/ssh-keygen` (`run_trusted()`) with a scrubbed environment (`PATH=/usr/bin:/bin`, no `SSH_ASKPASS`/`SSH_AUTH_SOCK`/`LD_*`/`DYLD_*`) against `/etc/sshaccess/allowed_signers` (verified root-owned up to `/`).

1. **`sshaccess-policy-v1`**: Signs `~/.sshaccess/config.json` (`serial`, `issued_at`, `valid_until <= 30d`, `ssh_config_sha256`, `known_hosts_sha256`). Any mismatch or expiry fails closed (`exit 79`).
2. **`sshaccess-approval-v1`**: Signs canonical WYSIWYS approval payload containing the full `command` string, `host`, `env`, `action`, `issued_at`, and `expires_at` (max TTL `600s`, no future `issued_at`).
3. **`sshaccess-audit-v1`**: Signs `audit.checkpoint.json` (`count` + `head_hash`) so tail deletion in `audit.jsonl` is detected by `ssh_admin.py audit-verify`.

## Wrapper Exit Codes (JSON Always Emitted)

| Exit Code | `status` | Meaning |
| :---: | :--- | :--- |
| `0` | `ok` | Remote command succeeded (`remote_exit_code == 0`) |
| `70` | `remote_error` | Remote command ran and returned non-zero (`remote_exit_code` contains actual code) |
| `71` | `needs_approval` | Signed out-of-band human approval required (`approval_id` returned) |
| `72` | `blocked` | Blocked by allowlist, character whitelist, `read_roots`, sensitive path, or Tier 1 |
| `73` | `not_allowed` | Host alias invalid or not in signed allowlist |
| `74` | `timeout` | Command exceeded timeout |
| `75` | `invalid_args` | Invalid CLI args (`JsonArgumentParser.error()`) or bad `--approval-id` |
| `76` | `transport_error` | SSH connection, authentication, or host-key failure |
| `77` | `internal_error` | Unexpected wrapper error (JSON formatted) |
| `78` | `locked` | Best-effort tripwire triggered (3× `blocked` in 10 min); human runs `ssh_admin.py unlock` |
| `79` | `trust_error` | Trust root missing/writable, binary untrusted, or policy signature/hash invalid (fail-closed) |

## Always-On Secret Redaction & Prompt-Injection Defense

- **Redaction** runs on all remote stdout/stderr AND on commands before writing to `audit.jsonl`:
  - Truncation-safe PEM private keys (`BEGIN ... PRIVATE KEY` through `END` or end-of-buffer)
  - Connection URIs (`postgres://`, `mysql://`, `redis://`, `mongodb+srv://`, `amqp://`, etc.)
  - AWS keys, GitHub/Slack/Stripe tokens, Bearer tokens, `KEY=value` secret assignments, `-pSECRET`/`--password=...`
- **Prompt Injection Defense**: Remote output is wrapped in `<untrusted_remote_output id="<16-hex-nonce>">...</untrusted_remote_output id="<16-hex-nonce>">` with literal tag occurrences neutralized.

## Roadmap: Server-Side Approval Verification (v0.2 — R3)

To make Tier 2 approvals a hard boundary even against an adversarial same-user agent:
- Client sends `AIGATE1 <b64url payload> <b64url sig> -- <command>`.
- `ai-gate.py` verifies the signature against root-owned `/etc/ai-gate/allowed_signers` (`sshaccess-approval-v1`), matches `host` against `/etc/ai-gate/policy.json`'s `host_id`, checks exact command & TTL `<= 600s`, and consumes single-use IDs atomically via `os.open('/var/lib/ai-gate/consumed/<id>', O_CREAT | O_EXCL)`.
