#!/usr/bin/env node
/**
 * Zero-dependency interactive installer for `sshaccess` (like `laravel new`).
 * Works via `bunx`, `npx`, `bun`, or `node`.
 */

import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, "..");

const TARGET_DIRS = {
  agents: path.join(os.homedir(), ".agents", "skills"),
  antigravity: path.join(os.homedir(), ".gemini", "config", "skills"),
  claude: path.join(os.homedir(), ".claude", "skills"),
};

const C = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
};

function printBanner() {
  console.log(`
${C.cyan}${C.bold}   ┌─────────────────────────────────────────────┐
   │           sshaccess v0.1.0 Setup            │
   │   Hardened, Zero-Dependency AI SSH Skill    │
   └─────────────────────────────────────────────┘${C.reset}
`);
}

function printHelp() {
  console.log(`sshaccess v0.1.0 — Interactive AI Agent SSH Skill Installer

Usage:
  bunx sshaccess                  # Interactive setup wizard
  npx sshaccess                   # Interactive setup wizard
  bunx sshaccess [options]        # Non-interactive / scripted mode

Options:
  --target <name>   Install target: agents, antigravity, claude, or all
  --dir <path>      Install into a custom skills parent directory
  --symlink         Symlink instead of copying
  --copy            Copy skill files (default)
  --force, -y       Overwrite existing installation without prompting
  --uninstall       Remove installed skill from target(s)
  -h, --help        Show this help message
`);
}

function parseArgs(argv) {
  const opts = {
    target: null,
    dir: null,
    mode: null,
    force: false,
    uninstall: false,
    help: false,
    hasExplicitFlags: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--force" || arg === "-y" || arg === "--yes") {
      opts.force = true;
    } else if (arg === "--uninstall") {
      opts.uninstall = true;
      opts.hasExplicitFlags = true;
    } else if (arg === "--symlink") {
      opts.mode = "symlink";
      opts.hasExplicitFlags = true;
    } else if (arg === "--copy") {
      opts.mode = "copy";
      opts.hasExplicitFlags = true;
    } else if (arg === "--target" && i + 1 < argv.length) {
      opts.target = argv[++i];
      opts.hasExplicitFlags = true;
    } else if (arg.startsWith("--target=")) {
      opts.target = arg.split("=", 2)[1];
      opts.hasExplicitFlags = true;
    } else if (arg === "--dir" && i + 1 < argv.length) {
      opts.dir = path.resolve(argv[++i]);
      opts.hasExplicitFlags = true;
    } else if (arg.startsWith("--dir=")) {
      opts.dir = path.resolve(arg.split("=", 2)[1]);
      opts.hasExplicitFlags = true;
    } else {
      console.error(`${C.red}Unknown argument: ${arg}${C.reset}`);
      process.exit(1);
    }
  }
  return opts;
}

function askText(question, defaultVal = "") {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    const suffix = defaultVal ? ` ${C.dim}[${defaultVal}]${C.reset}` : "";
    rl.question(`${C.cyan}?${C.reset} ${C.bold}${question}${C.reset}${suffix}: `, (ans) => {
      rl.close();
      const trimmed = ans.trim();
      resolve(trimmed || defaultVal);
    });
  });
}

async function askConfirm(question, defaultYes = false) {
  const hint = defaultYes ? "Y/n" : "y/N";
  const ans = (await askText(`${question} (${hint})`, defaultYes ? "y" : "n")).toLowerCase();
  return ans === "y" || ans === "yes";
}

function askSelect(question, choices, defaultIdx = 0) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
      // Fallback numbered prompt
      console.log(`\n${C.cyan}?${C.reset} ${C.bold}${question}${C.reset}`);
      choices.forEach((c, i) => {
        console.log(`  ${i + 1}) ${c.label}`);
      });
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      rl.question(`Select [1-${choices.length}] (default ${defaultIdx + 1}): `, (ans) => {
        rl.close();
        const idx = parseInt(ans.trim(), 10) - 1;
        resolve(choices[idx >= 0 && idx < choices.length ? idx : defaultIdx].value);
      });
      return;
    }

    let selected = defaultIdx;
    let renderedLines = 0;

    const render = () => {
      if (renderedLines > 0) {
        process.stdout.write(`\x1b[${renderedLines}A`);
      }
      const lines = [
        `${C.cyan}?${C.reset} ${C.bold}${question}${C.reset} ${C.dim}(↑/↓ arrows or 1-${choices.length}, Enter to confirm)${C.reset}`,
        ...choices.map((c, idx) => {
          const active = idx === selected;
          const pointer = active ? `${C.green}❯${C.reset}` : " ";
          const label = active ? `${C.green}${C.bold}${c.label}${C.reset}` : c.label;
          const desc = c.hint ? ` ${C.dim}— ${c.hint}${C.reset}` : "";
          return `  ${pointer} ${label}${desc}`;
        }),
      ];
      for (const line of lines) {
        process.stdout.write(`\x1b[2K${line}\n`);
      }
      renderedLines = lines.length;
    };

    const cleanup = () => {
      process.stdin.removeListener("keypress", onKeypress);
      if (process.stdin.isTTY) {
        process.stdin.setRawMode(false);
      }
      process.stdin.pause();
    };

    const onKeypress = (_str, key) => {
      if (!key) return;
      if (key.ctrl && key.name === "c") {
        cleanup();
        console.log("\nCancelled.");
        process.exit(130);
      }
      if (key.name === "up" || key.name === "k") {
        selected = (selected - 1 + choices.length) % choices.length;
        render();
      } else if (key.name === "down" || key.name === "j") {
        selected = (selected + 1) % choices.length;
        render();
      } else if (key.name === "return" || key.name === "enter") {
        cleanup();
        resolve(choices[selected].value);
      } else if (/^[1-9]$/.test(key.sequence || "")) {
        const num = parseInt(key.sequence, 10) - 1;
        if (num >= 0 && num < choices.length) {
          selected = num;
          render();
          cleanup();
          resolve(choices[selected].value);
        }
      }
    };

    readline.emitKeypressEvents(process.stdin);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    render();
    process.stdin.on("keypress", onKeypress);
  });
}

function resolveDestinations(target, customDir) {
  if (customDir) {
    return [path.join(customDir, "sshaccess")];
  }
  if (target === "all") {
    return Object.values(TARGET_DIRS).map((d) => path.join(d, "sshaccess"));
  }
  if (!Object.prototype.hasOwnProperty.call(TARGET_DIRS, target)) {
    console.error(`${C.red}Invalid --target '${target}'. Expected: agents, antigravity, claude, or all.${C.reset}`);
    process.exit(1);
  }
  return [path.join(TARGET_DIRS[target], "sshaccess")];
}

function copySkillFiles(dest) {
  fs.mkdirSync(dest, { recursive: true });
  const items = ["SKILL.md", "README.md", "scripts", "references"];
  for (const item of items) {
    const src = path.join(PKG_ROOT, item);
    const dst = path.join(dest, item);
    if (!fs.existsSync(src)) continue;
    fs.cpSync(src, dst, {
      recursive: true,
      filter: (p) => !p.includes("__pycache__") && !p.endsWith(".pyc"),
    });
  }

  for (const rel of [
    "scripts/ssh_ctl.py",
    "scripts/ssh_admin.py",
    "references/ai-gate.py",
  ]) {
    const p = path.join(dest, rel);
    if (fs.existsSync(p)) {
      fs.chmodSync(p, 0o755);
    }
  }
}

function checkPrereqs() {
  for (const [name, args] of [
    ["python3", ["--version"]],
    ["ssh", ["-V"]],
  ]) {
    try {
      execFileSync(name, args, { stdio: "ignore" });
    } catch {
      console.warn(`${C.yellow}[warn] '${name}' not found on PATH. Install it before using sshaccess.${C.reset}`);
    }
  }
}

function runAdminStep(adminScript, args) {
  const res = spawnSync("python3", [adminScript, ...args], { stdio: "inherit" });
  return res.status === 0;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  const interactive = Boolean(process.stdin.isTTY && process.stdout.isTTY && !opts.hasExplicitFlags);
  if (interactive) {
    printBanner();
  }

  // Handle uninstall
  if (opts.uninstall) {
    const dests = resolveDestinations(opts.target || "agents", opts.dir);
    for (const dest of dests) {
      if (fs.existsSync(dest) || fs.lstatSync(dest, { throwIfNoEntry: false })) {
        fs.rmSync(dest, { recursive: true, force: true });
        console.log(`${C.green}✓${C.reset} Removed: ${dest}`);
      } else {
        console.log(`${C.dim}• Not installed: ${dest}${C.reset}`);
      }
    }
    return;
  }

  checkPrereqs();

  // Determine target & mode (interactive wizard if TTY and no explicit flags)
  let target = opts.target || "agents";
  let customDir = opts.dir;
  let mode = opts.mode || "copy";

  if (interactive) {
    const choice = await askSelect("Where do you want to install sshaccess?", [
      { value: "agents", label: "Agents (Universal)", hint: "~/.agents/skills/sshaccess" },
      { value: "antigravity", label: "Antigravity Global", hint: "~/.gemini/config/skills/sshaccess" },
      { value: "claude", label: "Claude Code", hint: "~/.claude/skills/sshaccess" },
      { value: "all", label: "All of the above", hint: "Install to all 3 locations" },
      { value: "custom", label: "Custom directory", hint: "Specify a custom parent folder" },
    ]);

    if (choice === "custom") {
      const entered = await askText("Parent skills directory", path.join(os.homedir(), ".agents", "skills"));
      customDir = path.resolve(entered.replace(/^~(?=$|[\\/])/, os.homedir()));
    } else {
      target = choice;
    }

    mode = await askSelect("How should the skill files be installed?", [
      { value: "copy", label: "Copy files (Recommended)", hint: "Standalone copy, safe for bunx/npx cache" },
      { value: "symlink", label: "Symlink", hint: "Links directly to this folder (for local dev)" },
    ]);
  }

  const destinations = resolveDestinations(target, customDir);

  for (const dest of destinations) {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    const existing = fs.lstatSync(dest, { throwIfNoEntry: false });
    if (existing) {
      let overwrite = opts.force;
      if (!overwrite && interactive) {
        overwrite = await askConfirm(`${dest} already exists. Overwrite?`, false);
      }
      if (!overwrite) {
        console.error(`${C.red}Aborted: ${dest} already exists (pass --force to overwrite).${C.reset}`);
        process.exit(1);
      }
      fs.rmSync(dest, { recursive: true, force: true });
    }

    if (mode === "symlink") {
      fs.symlinkSync(PKG_ROOT, dest, "dir");
      console.log(`${C.green}✓${C.reset} Symlinked ${dest} -> ${PKG_ROOT}`);
    } else {
      copySkillFiles(dest);
      console.log(`${C.green}✓${C.reset} Installed skill to ${dest}`);
    }
  }

  const primary = destinations[0];
  const adminScript = path.join(primary, "scripts", "ssh_admin.py");
  const ctlScript = path.join(primary, "scripts", "ssh_ctl.py");

  // Optional Laravel-style guided onboarding right inside the installer
  if (interactive) {
    console.log("");
    const wantInit = await askConfirm("Initialize your approver signing key now? (recommended)", true);
    if (wantInit) {
      runAdminStep(adminScript, ["init-approver"]);
      console.log("");
      runAdminStep(adminScript, ["install-trust", "--sealed"]);
      console.log(`\n${C.yellow}Run the sudo install commands above in your terminal to seal /etc/sshaccess/allowed_signers.${C.reset}\n`);
    }

    const wantHost = await askConfirm("Do you want to import & allow a server right now?", false);
    if (wantHost) {
      const alias = await askText("Host alias (from ~/.ssh/config or new name)", "my-vps");
      const idKey = await askText("Path to dedicated SSH private key for this server", "~/.ssh/id_ed25519_ai_ops");
      const envChoice = await askSelect("Select server environment policy:", [
        { value: "staging", label: "staging (Standard + Human Approval)", hint: "Allows commands; risky ones need approval" },
        { value: "prod", label: "prod (Strict Read-Only Allowlist)", hint: "Only safe inspection commands allowed" },
        { value: "dev", label: "dev (Standard + Human Approval)", hint: "Permissive dev mode with guardrails" },
      ]);
      const gated = await askConfirm("Does this server have /usr/local/bin/ai-gate installed?", envChoice === "prod");
      const approverKey = await askText("Path to your approver private key", "~/.ssh/id_ed25519_sshaccess_approver");

      if (runAdminStep(adminScript, ["import-host", alias, "--identity", idKey])) {
        const allowArgs = [
          "allow",
          alias,
          "--approver-key",
          approverKey,
          "--env",
          envChoice,
          "--mode",
          envChoice === "prod" ? "readonly" : "standard",
        ];
        if (!gated) {
          allowArgs.push("--ungated");
        }
        runAdminStep(adminScript, allowArgs);
      }
    }
  }

  console.log(`
${C.green}${C.bold}Setup complete!${C.reset} Quick reference:
  ${C.dim}# Verify trust root & config${C.reset}
  python3 "${ctlScript}" doctor

  ${C.dim}# Manage hosts & approvals (human terminal)${C.reset}
  python3 "${adminScript}" --help
`);
}

main().catch((err) => {
  console.error(`${C.red}Installer error: ${err?.message || err}${C.reset}`);
  process.exit(1);
});
