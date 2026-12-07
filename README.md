# agent-guard

[![CI](https://github.com/malsa-dev/agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/malsa-dev/agent-guard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/%40malsa-dev%2Fagent-guard.svg)](https://www.npmjs.com/package/@malsa-dev/agent-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Prose is for judgment. Hooks are for invariants.**

Zero-dependency `PreToolUse` guardrail and instruction-file linter for **`AGENTS.md` (Codex)**, **`CLAUDE.md` (Claude Code)**, and **`GEMINI.md` (Antigravity)**.

https://github.com/user-attachments/assets/1fb7f86b-5e45-4475-8b83-78f873734c73

---

## Why `agent-guard`?

Coding-agent instruction files often accumulate dozens of mechanical prohibitions (*"never run `git reset --hard`"*, *"don't dump `.env` to stdout"*, *"remember `-Encoding utf8` on Windows PowerShell"*). Every line is re-read on every session and burns prompt-cache tokens, while mechanical checks belong in deterministic tooling.

In a pre-registered 18-run ablation study — where all three conditions shared the **same constant pre-tool/stop hook prototype** (0 hook blocks triggered across the 18 trials) and **only the prose instruction size varied**:

| Condition | Prose Instruction Size | Median Score (0–20) | Cache-Write Tokens (avg/run) | API Cost (6-run total) |
| :--- | :--- | :---: | :---: | :---: |
| **A — Full** | 6.1 KB root + 157 KB docs + 17 skills | 16.0 | 17,121 | $0.59 |
| **B — Domain** | 3.2 KB root + 33 KB docs | 16.5 | 13,736 | $0.51 |
| **C — Minimal** | **1.3 KB root (9 judgment rules)** | 17.5 (+1.5, below 2.0 threshold) | **12,230 (-28.6%)** | **$0.48 (-18.6%)** |

> Pre-registered before execution (`claude-sonnet-5-5`, 2 tasks × 3 runs per condition, blinded cross-provider judging). That study did **not** measure hook block effectiveness directly (the hook was a constant prototype across A/B/C and fired 0 times); it measured whether deleting 99% of redundant prose degraded task quality. It did not, while cutting cache-write tokens by 28.6% and cost by 18.6%. Full protocol, confounders, and limitations are documented in [docs/ablation-study.md](docs/ablation-study.md).

`agent-guard` is the clean, generalized, multi-harness open-source release of that hook + linter workflow so you can keep `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` short and prevent them from bloating back with `docs-check`.

---

## Features

- **One hook, three harnesses**: Auto-detects wire formats for **Claude Code**, **Codex** (including Windows `exit 2` handling), and **Antigravity (`agy`)**.
- **Zero dependencies**: Pure Node.js ESM (`node >= 18`). Fast local startup (~50 ms per invocation with local `node`).
- **Predictable failure modes**: Malformed hook JSON or missing/unreadable configs warn on `stderr` and fail open so harness glitches never brick your session, while unexpected evaluator exceptions or excessive nested-shell depth fail closed (deny).
- **Shell-aware single-pass O(N) lexer**: Uses an iterative context stack with lexical state (zero JS recursion) across Bash, PowerShell, and `cmd` — handling escaped `#` and `${#var}` without truncating commands, nested quotes inside `$(...)`, `case ... esac` patterns, `$((...))` vs `$((cmd); ...)` fallback, POSIX backtick unescaping, single-pass heredocs (including pipelines/chains and `<<<` here-strings), PowerShell `@'...'@`/`@"..."@` here-strings and `${var}` blocks, `cmd` parentheses/`^`/`if`/`for`, and pathological inputs in linear time.
- **Trusted config boundary**: Never auto-trusts `./agent-guard.config.json` from an untrusted working directory; optional project configs are additive-only, run strictly after all built-in and trusted user rules finish, reject ReDoS-prone patterns (nested quantifiers, quantified alternations, chained/overlapping variable quantifiers including across nullable groups and branches, excessive quantifiers, backreferences), and can never disable guards.
- **Instruction-file linter (`docs-check`)**: Fails CI when `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` exceed your byte budget, reference missing absolute paths, or point to non-existent `--root` files.

---

## Quick Start

### 1. Install

Install globally from npm (0 dependencies, Node.js `>= 18`):

```bash
npm install -g @malsa-dev/agent-guard
```

Or clone and run locally from source:

```bash
git clone https://github.com/malsa-dev/agent-guard.git
cd agent-guard
npm test
```

Try dry-running commands or read paths directly from the CLI (replace `agent-guard` with `node ./bin/agent-guard.mjs` if running from a clone):

```bash
agent-guard check --shell bash "git reset --hard HEAD~1"
# [agent-guard:git-worktree] Destructive Git working-tree commands ...

agent-guard check --shell bash "git commit -m 'explain git reset'"
# allow

agent-guard check --read .env.production
# [agent-guard:secret-read] Opening secret/credential files ...
```

### 2. Generate ready-to-paste harness config

`init` outputs snippets pointing directly to your installed `bin/agent-guard.mjs` absolute path (fast local `node` execution, no unpinned `npx` download on every tool call):

```bash
agent-guard init --harness all
```

#### Claude Code (`~/.claude/settings.json` or `.claude/settings.json`)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Read|Grep",
        "hooks": [
          {
            "type": "command",
            "command": "node /abs/path/to/agent-guard/bin/agent-guard.mjs hook",
            "timeout": 30
          }
        ]
      }
    ]
  }
}
```

#### Codex (`~/.codex/hooks.json`)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Shell|PowerShell|Read|Grep",
        "hooks": [
          {
            "type": "command",
            "command": "node /abs/path/to/agent-guard/bin/agent-guard.mjs hook",
            "timeout": 30
          }
        ]
      }
    ]
  }
}
```

> Note: Some Codex builds require enabling or trusting hooks in your local Codex configuration (`hooks` / `[hooks.state]`) before `hooks.json` is executed.

#### Antigravity (`~/.gemini/config/hooks.json`)

```json
{
  "agent-guard": {
    "PreToolUse": [
      {
        "matcher": "run_command|read_file|view_file|grep_search",
        "hooks": [
          {
            "type": "command",
            "command": "node /abs/path/to/agent-guard/bin/agent-guard.mjs hook",
            "timeout": 30
          }
        ]
      }
    ]
  }
}
```

---

## Multi-Harness Wire Compatibility

| Harness | Detection | Deny Contract | Tools Inspected |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `hook_event_name: "PreToolUse"` | `exit 2` + reason on `stderr` | `Bash`, `PowerShell`, `Read`, `Grep` |
| **Codex** | `hook_event_name: "PreToolUse"` + `turn_id` | `exit 0` + JSON `permissionDecision: "deny"` (avoids Windows `exit 2` fail-open behavior) | `Bash` / `Shell` (treated as PowerShell on `win32`), `PowerShell`, `Read`, `Grep` |
| **Antigravity (`agy`)** | `toolCall` / `hookEventName` | `exit 0` + JSON `{"decision":"deny","reason":"..."}` | `run_command`, `read_file`, `view_file`, `grep_search` |

---

## Built-in Rules

Run `agent-guard rules` (or `node ./bin/agent-guard.mjs rules`) to inspect active rules. Built-in rules can be toggled in trusted user config via `disabledRules`.

| Rule ID | Scope | What It Blocks | Safe Alternatives Allowed |
| :--- | :--- | :--- | :--- |
| `git-worktree` | Shell | `git stash` (except `list`/`show`), `reset`, `clean`, destructive `checkout` (including `-f -b`), `switch -f`/`--discard-changes`, and `restore` (including `git.exe`, `git -P`, quoted subcommands, subshells/blocks, nested shells) | `git switch -c`, `git checkout -b`, `git restore --staged`, `git diff`, `git show`, `git worktree add` |
| `git-force-push` | Shell | `git push --force`, `-f`, `-uf`/`-fu`, `--force-with-lease`, `+refspec` | Regular `git push`, or `allowForceWithLease: true` (also permits `--force-if-includes`) |
| `destructive-rm` | Shell | Recursive delete (`rm`, `rmdir`, `rd`, `del /s`, `ri`, `Remove-Item`, unfiltered `find -delete`/`-exec rm -rf {}`, piped `Get-ChildItem [-Recurse] \| Remove-Item` or `ForEach-Object { Remove-Item $_ -Recurse }`) aimed at `/`, `/*`, `/c/`, `~`, `$HOME`, `${HOME:?}`, `/home`, `/home/<user>`, `/Users`, `/Users/<user>`, `C:\Users`, `C:\Users\<user>`, `$env:USERPROFILE`, `$PWD`, `$(pwd)`, `(Get-Location)`, `.`, `..`, `*`, `*.*`, `C:\` | Targeted cleanup (`rm -rf dist`, `rm -rf ./node_modules`, `find . -name "*.tmp" -delete`, `Remove-Item * -ErrorAction SilentlyContinue`, `Get-ChildItem -Recurse -Include bin,obj \| Remove-Item -Recurse -Force`, `Get-ChildItem -Recurse \| Where-Object { $_.Extension -eq '.log' } \| Remove-Item -Force`, `git rm -r --cached .`) |
| `secret-print` | Shell | Dumping, encoding, grepping, or `sed`/`awk` printing `.env`, `.env*`, `.env-production`, `.env.{local,prod}`, `*.env`, `.envrc`, SSH private keys (`id_rsa*`, `id_ed25519*`), `.aws/credentials`, `.netrc`, `.npmrc`, `.git-credentials`, keystores, `*.pem`/`*.key` to stdout (including `cat -n .env`, `cat<.env`, `echo "$(<.env)"`, ``echo `<.env` ``, `base64`/`xxd`/`cut`/`sort`/`od`/`uniq`, `Get-Content -Path:.env`, `sudo`, `if ... then`, `Write-Host (Get-Content ...)`, `echo $(cat ...)`, ``echo `cat ...` ``) | Search pattern literals (`grep -rn "process.env" src/`, `rg --iglob "*.ts" "process.env"`), `.env.example`/`.env.local.example`/`.sample`/`.template`, `*.pub`, public CA bundles (`ca-bundle.pem`), `sed -i`, and pure variable/env capture (`TOKEN=$(cat .env)`, `export $(grep -v '^#' .env \| xargs)`) |
| `secret-read` | Read / Grep | Opening or globbing (`Grep` `glob`, `grep_search` `Includes`) secret/credential files directly into the transcript | Template files, public certs/keys, and trusted `allowReadPatterns` |
| `ps-encoding` | PowerShell | `Set-Content` / `Add-Content` / `Out-File` / `sc` / `ac` (excluding `sc.exe` / `C:\Windows\System32\sc.exe`) without `-Encoding utf8`, plus upstream `Get-Content` pipes missing `-Encoding utf8` | Commands with `-Encoding utf8` / `"utf8"`, `Get-Help Set-Content`, `sc.exe`, `npm run gc \| Out-File -Encoding utf8` |
| `ps-redirect` | PowerShell | `>` / `>>` redirection in segments containing non-ASCII text outside comments (including `@"..."@`/`@'...'@` here-strings and `("...")` / `& { "..." }` groups) | ASCII redirects (`> build.log`), `2>$null`, `Out-File -Encoding utf8` |
| `protected-process` | Shell | `kill`, `pkill`, `killall`, `taskkill`, `Stop-Process` (including `Get-Process \| Where-Object \| Stop-Process`, `Stop-Process -Id (Get-Process ...).Id`, `kill $(pgrep ...)`, `pgrep ... \| xargs kill`) targeting user-listed process names | Opt-in via `protectedProcesses` in config |

---

## Configuration & Trust Model

`agent-guard` separates **trusted user configuration** from **untrusted repository configuration**:

1. **Trusted config** (loaded in order): `--config <path>` → `AGENT_GUARD_CONFIG` → `~/.config/agent-guard/config.json`. Can enable/disable rules, set `allowForceWithLease`, add `allowReadPatterns`, and define custom rules.
2. **Project config (`./agent-guard.config.json`)**: **Ignored by default** so a cloned repository or an agent with file-write access cannot drop a config file that disables your guards. Opt in with `--allow-project-config` or `AGENT_GUARD_ALLOW_PROJECT_CONFIG=1` — even when enabled, project configs are **additive-only** (`protectedProcesses`, `extraSecretPatterns`, `customCommandRules`, `customReadRules`, stricter `docsCheck.maxBytes`), run strictly **after** all built-in and trusted user rules finish, skip ReDoS-prone patterns, and can never weaken or disable existing rules.

See [examples/agent-guard.config.json](examples/agent-guard.config.json) for a full template.

---

## Prevent Instruction Rot (`docs-check`)

Keep `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` lean (see [examples/minimal-AGENTS.md](examples/minimal-AGENTS.md)) and verify them in CI:

```bash
# Auto-discovers AGENTS.md, CLAUDE.md, GEMINI.md in cwd & home
agent-guard docs-check

# Explicit root + custom size limit + cross-platform glob expansion
agent-guard docs-check --root ./AGENTS.md --max-bytes 3000 "docs/*.md"
```

`docs-check` enforces three invariants:
1. **Explicit files must exist**: Missing `--root` files or unmatched globs fail with exit `1` instead of silently passing.
2. **Byte budget**: Fails if any `--root` instruction file exceeds `--max-bytes` (default `3600`).
3. **No dead absolute paths**: Checks backticked Windows (`C:\...`) and POSIX (`/Users/...`, `/home/...`, `/opt/...`, `~/...`) paths (stripping `:line:col` suffixes) while skipping placeholders (`<name>`, `{id}`, `...`), globs, command invocations (flagged `-Force` / `/c` or flagless `foo.exe status` / `/usr/bin/env node`), and API routes (`/api/v1/users`).

---

## Scope & Limitations

`agent-guard` is a **deterministic accident-prevention guardrail** for everyday coding-agent mistakes, **not a security sandbox or adversarial boundary**.

- A determined script or adversarial fuzzer can always obfuscate shell commands (e.g., base64 / `-EncodedCommand`, dynamic variable concatenation or empty command-position expansions like `$1 git ...` / `$(true) git ...` / `` `true`git ... `` / `cmd` `set x=... & call %x%`, crafted multi-shell lexer edge cases, shell wildcard globs like `.e*` / `.[e]nv`, process-launcher cmdlets like `Start-Process`, invoking Python/Node scripts that read files directly, or running binaries via indirect paths).
- For untrusted code execution or strict secret isolation, use OS containers, VMs, or scoped short-lived credentials alongside `agent-guard`.
- `agent-guard` fails open on malformed hook JSON so harness wire glitches never lock you out of your editor, and fails closed (denies) on unexpected internal evaluation errors or excessive nested-shell depth.

---

## Programmatic API

```js
import { checkCommand, checkRead, handleHookStdin, checkDocs } from '@malsa-dev/agent-guard';

const hit = checkCommand('git reset --hard', 'bash');
// => { rule: 'git-worktree', reason: '...' }

const readHit = checkRead('/repo/.env');
// => { rule: 'secret-read', reason: '...' }

const { problems } = checkDocs({ roots: ['./AGENTS.md'], maxBytes: 3600 });
```

---

## License

MIT — [Malsa Dev](https://github.com/malsa-dev) ([malsastudio.kro.kr](https://malsastudio.kro.kr))
