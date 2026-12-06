#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../src/config.mjs';
import { BUILTIN_RULES, checkCommand, checkRead } from '../src/rules.mjs';
import { handleHookStdin } from '../src/hook.mjs';
import { DEFAULT_ROOT_LIMIT, checkDocs, discoverDefaultRoots } from '../src/docs-check.mjs';

const BIN_PATH = fileURLToPath(import.meta.url);
const PKG_DIR = dirname(dirname(BIN_PATH));
const PKG = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8'));
const VALID_SHELLS = new Set(['auto', 'bash', 'powershell', 'pwsh', 'cmd']);

function printHelp() {
  console.log(`agent-guard v${PKG.version} — PreToolUse guardrail & instruction linter for coding agents

Usage:
  agent-guard hook [--config <path>] [--allow-project-config]
      Read a PreToolUse hook JSON payload from stdin (Claude Code, Codex, Antigravity).

  agent-guard check [--shell bash|powershell|pwsh|cmd|auto] [--config <path>] [--allow-project-config] [--json] [--] <command...>
  agent-guard check --read <filePath> [--config <path>] [--allow-project-config] [--json]
      Dry-run a shell command or file-read path against active rules. Exit 2 if blocked, 0 if allowed.

  agent-guard docs-check [--root <file>]... [--max-bytes <n>] [--config <path>] [--allow-project-config] [--json] [files...]
      Check AGENTS.md / CLAUDE.md / GEMINI.md for byte-size bloat and dead absolute paths.

  agent-guard rules [--config <path>] [--allow-project-config] [--json]
      List active built-in and custom rules.

  agent-guard init [--harness claude|codex|agy|all] [--command <cmd>]
      Print ready-to-paste hook configuration snippets pointing to this local installation.

Options:
  -h, --help                 Show this help message
  -v, --version              Show version number
  --allow-project-config     Opt-in to additive rules from ./agent-guard.config.json (cannot disable guards)`);
}

const KNOWN_CLI_FLAGS = new Set([
  '--config',
  '--shell',
  '--read',
  '--root',
  '--max-bytes',
  '--harness',
  '--command',
  '--allow-project-config',
  '--json',
  '--help',
  '-h',
  '--version',
  '-v',
]);

function parseFlags(argv, { isCheck = false } = {}) {
  const flags = { _: [], roots: [], error: null };
  let explicitEnd = false;

  const takeValue = (flagName, idx) => {
    const next = argv[idx + 1];
    if (next === undefined || KNOWN_CLI_FLAGS.has(next)) {
      flags.error = `Missing value for ${flagName}.`;
      return null;
    }
    return next;
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      flags._.push(...argv.slice(i + 1));
      explicitEnd = true;
      break;
    }
    if (isCheck && flags._.length > 0) {
      // Allow trailing `--json` after a quoted command like `check "git status" --json`,
      // while passing command flags like `-r` or `-c` untouched to the checked command.
      if (a === '--json' && i === argv.length - 1) {
        flags.json = true;
        continue;
      }
      flags._.push(a);
      continue;
    }
    if (a === '--config') {
      const v = takeValue(a, i);
      if (v === null) break;
      flags.config = v;
      i++;
    } else if (a === '--shell') {
      const v = takeValue(a, i);
      if (v === null) break;
      flags.shell = v;
      i++;
    } else if (a === '--read') {
      const v = takeValue(a, i);
      if (v === null) break;
      flags.read = v;
      i++;
    } else if (a === '--root') {
      const v = takeValue(a, i);
      if (v === null) break;
      flags.roots.push(v);
      i++;
    } else if (a === '--max-bytes') {
      const v = takeValue(a, i);
      if (v === null) break;
      flags.maxBytesRaw = v;
      i++;
    } else if (a === '--harness') {
      const v = takeValue(a, i);
      if (v === null) break;
      flags.harness = v;
      i++;
    } else if (a === '--command') {
      const v = takeValue(a, i);
      if (v === null) break;
      flags.command = v;
      i++;
    } else if (a === '--allow-project-config') {
      flags.allowProjectConfig = true;
    } else if (a === '--json') {
      flags.json = true;
    } else if (a === '--help' || a === '-h') {
      flags.help = true;
    } else if (a === '--version' || a === '-v') {
      flags.version = true;
    } else {
      flags._.push(a);
    }
  }
  flags.explicitEnd = explicitEnd;
  return flags;
}

function readAllStdin() {
  return new Promise((resolve) => {
    let raw = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      raw += chunk;
    });
    process.stdin.on('end', () => resolve(raw));
  });
}

function defaultHookCommand() {
  const normalizedBin = BIN_PATH.replace(/\\/g, '/');
  return normalizedBin.includes(' ') ? `node "${normalizedBin}" hook` : `node ${normalizedBin} hook`;
}

function printInit(harness = 'all', customCommand) {
  const hookCmd = customCommand || defaultHookCommand();
  const sections = {
    claude: {
      title: 'Claude Code (~/.claude/settings.json or .claude/settings.json)',
      body: JSON.stringify(
        {
          hooks: {
            PreToolUse: [
              {
                matcher: 'Bash|PowerShell|Read|Grep',
                hooks: [{ type: 'command', command: hookCmd, timeout: 30 }],
              },
            ],
          },
        },
        null,
        2,
      ),
    },
    codex: {
      title: 'Codex (~/.codex/hooks.json — enable hooks in Codex config if required by your version)',
      body: JSON.stringify(
        {
          hooks: {
            PreToolUse: [
              {
                matcher: 'Bash|Shell|PowerShell|Read|Grep',
                hooks: [{ type: 'command', command: hookCmd, timeout: 30 }],
              },
            ],
          },
        },
        null,
        2,
      ),
    },
    agy: {
      title: 'Antigravity (~/.gemini/config/hooks.json)',
      body: JSON.stringify(
        {
          'agent-guard': {
            PreToolUse: [
              {
                matcher: 'run_command|read_file|view_file|grep_search',
                hooks: [{ type: 'command', command: hookCmd, timeout: 30 }],
              },
            ],
          },
        },
        null,
        2,
      ),
    },
  };

  const keys = harness === 'all' ? ['claude', 'codex', 'agy'] : [harness];
  for (const k of keys) {
    if (!sections[k]) {
      console.error(`Unknown harness "${k}". Expected one of: claude, codex, agy, all.`);
      process.exitCode = 1;
      return;
    }
    console.log(`# ${sections[k].title}\n${sections[k].body}\n`);
  }
}

async function run() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === '-h' || args[0] === '--help') {
    printHelp();
    return;
  }
  if (args[0] === '-v' || args[0] === '--version') {
    console.log(PKG.version);
    return;
  }

  const sub = args[0];
  const flags = parseFlags(args.slice(1), { isCheck: sub === 'check' });
  if (flags.help) {
    printHelp();
    return;
  }
  if (flags.error) {
    console.error(flags.error);
    process.exitCode = 1;
    return;
  }

  const allowProjectConfig = flags.allowProjectConfig || process.env.AGENT_GUARD_ALLOW_PROJECT_CONFIG === '1';

  if (sub === 'hook') {
    const { config } = loadConfig({
      configPath: flags.config,
      strict: false,
      allowProjectConfig,
      warn: true,
    });
    const raw = await readAllStdin();
    const out = handleHookStdin(raw, { config });
    if (out.stdout) process.stdout.write(out.stdout);
    if (out.stderr) process.stderr.write(out.stderr);
    process.exitCode = out.code ?? 0;
    return;
  }

  if (sub === 'check') {
    if (flags.shell && !VALID_SHELLS.has(flags.shell.toLowerCase())) {
      console.error(`Invalid --shell "${flags.shell}". Expected one of: bash, powershell, pwsh, cmd, auto.`);
      process.exitCode = 1;
      return;
    }

    const { config, configPath, projectConfigPath } = loadConfig({
      configPath: flags.config,
      strict: Boolean(flags.config),
      allowProjectConfig,
      warn: true,
    });

    let hit = null;
    let mode = 'command';
    let target = '';

    if (flags.read) {
      mode = 'read';
      target = flags.read;
      hit = checkRead(flags.read, config);
    } else {
      target = flags._.join(' ');
      if (!target.trim()) {
        console.error('Missing command or --read <filePath>. Run `agent-guard --help` for usage.');
        process.exitCode = 1;
        return;
      }
      const rawShell = flags.shell ? flags.shell.toLowerCase() : 'auto';
      const shell =
        rawShell === 'auto'
          ? process.platform === 'win32'
            ? 'powershell'
            : 'bash'
          : rawShell === 'pwsh'
            ? 'powershell'
            : rawShell;
      hit = checkCommand(target, shell, config);
    }

    if (flags.json) {
      console.log(
        JSON.stringify({ decision: hit ? 'deny' : 'allow', mode, target, configPath, projectConfigPath, hit }, null, 2),
      );
    } else if (hit) {
      console.error(`[agent-guard:${hit.rule}] ${hit.reason}`);
    } else {
      console.log('allow');
    }
    process.exitCode = hit ? 2 : 0;
    return;
  }

  if (sub === 'docs-check') {
    let cliMaxBytes;
    if (flags.maxBytesRaw !== undefined) {
      const parsed = Number(flags.maxBytesRaw);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        console.error(`Invalid --max-bytes "${flags.maxBytesRaw}". Expected a positive integer.`);
        process.exitCode = 1;
        return;
      }
      cliMaxBytes = parsed;
    }

    const { config } = loadConfig({
      configPath: flags.config,
      strict: Boolean(flags.config),
      allowProjectConfig,
      warn: true,
    });
    const explicitRoots = flags.roots.length ? flags.roots : config.docsCheck.roots;
    const explicitFiles = flags._.length ? flags._ : config.docsCheck.files;
    const roots = explicitRoots.length || explicitFiles.length ? explicitRoots : discoverDefaultRoots();
    const maxBytes = cliMaxBytes ?? (config.docsCheck.maxBytes || DEFAULT_ROOT_LIMIT);

    const result = checkDocs({
      roots,
      files: explicitFiles,
      maxBytes,
      ignorePaths: config.docsCheck.ignorePaths,
    });

    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.problems.length) {
      console.error(result.problems.map((p) => p.message).join('\n'));
    } else {
      console.log(`ok (${result.checkedFiles.length} file${result.checkedFiles.length === 1 ? '' : 's'} checked, limit ${maxBytes} bytes)`);
    }
    process.exitCode = result.problems.length ? 1 : 0;
    return;
  }

  if (sub === 'rules') {
    const { config, configPath, projectConfigPath, warnings } = loadConfig({
      configPath: flags.config,
      strict: Boolean(flags.config),
      allowProjectConfig,
      warn: !flags.json,
    });
    const disabled = new Set(config.disabledRules);
    const items = [
      ...BUILTIN_RULES.map((r) => ({
        ...r,
        source: 'builtin',
        enabled: !disabled.has(r.id) && (r.id !== 'protected-process' || config.protectedProcesses.length > 0),
      })),
      ...config.customCommandRules.map((r) => ({
        id: r.id,
        kind: 'command',
        source: 'custom',
        enabled: !disabled.has(r.id),
        summary: r.reason,
      })),
      ...config.customReadRules.map((r) => ({
        id: r.id,
        kind: 'read',
        source: 'custom',
        enabled: !disabled.has(r.id),
        summary: r.reason,
      })),
    ];

    if (flags.json) {
      console.log(JSON.stringify({ configPath, projectConfigPath, warnings, rules: items }, null, 2));
    } else {
      for (const item of items) {
        const state = item.enabled ? 'on ' : 'off';
        console.log(`[${state}] ${item.id.padEnd(20)} (${item.kind}/${item.source})  ${item.summary}`);
      }
    }
    return;
  }

  if (sub === 'init') {
    printInit(flags.harness || 'all', flags.command);
    return;
  }

  console.error(`Unknown subcommand "${sub}". Run \`agent-guard --help\` for usage.`);
  process.exitCode = 1;
}

run().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
