import { checkCommand, checkRead } from './rules.mjs';

function checkReadTargets(targets, config) {
  for (const raw of targets) {
    if (Array.isArray(raw)) {
      for (const item of raw) {
        const hit = checkRead(item, config);
        if (hit) return hit;
      }
    } else if (typeof raw === 'string' && raw.trim()) {
      const hit = checkRead(raw, config);
      if (hit) return hit;
    }
  }
  return null;
}

/**
 * Normalize a tool command payload into a shell string.
 * Supports argv arrays (e.g. `['bash', '-lc', 'git reset --hard']`) by quoting whitespace and
 * shell metacharacters (including `#`, `{`, `}`, `~`, `*`, `?`, `[`, `]`, `\`, `!`, `^`).
 */
function normalizeCommandInput(command, shell) {
  if (typeof command === 'string') return command;
  if (!Array.isArray(command)) return '';
  return command
    .map((part) => {
      const s = String(part ?? '');
      if (s === '') return '""';
      if (/[\s"'`$&|;()<>#{}[\]\\~*?!=^\u2013-\u2015\u2018-\u201E]/.test(s)) {
        if (shell === 'powershell') {
          return `'${s.replace(/['\u2018-\u201B]/g, "''")}'`;
        }
        return `"${s.replace(/([\\"$`])/g, '\\$1')}"`;
      }
      return s;
    })
    .join(' ');
}

function formatDenyResult(input, reason) {
  if (input && typeof input === 'object' && (input.toolCall || input.hookEventName)) {
    return {
      code: 0,
      stdout: JSON.stringify({ decision: 'deny', reason }),
    };
  }
  if (input && typeof input === 'object' && 'turn_id' in input) {
    return {
      code: 0,
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: reason,
        },
      }),
    };
  }
  return { code: 2, stderr: reason };
}

/**
 * Evaluate a parsed hook payload from Claude Code, Codex, or Antigravity (agy).
 *
 * Wire protocols differ by harness:
 * - Claude Code: { hook_event_name, tool_name, tool_input: { command | file_path | path | glob } }
 *                deny = exit 2 + stderr
 * - Codex:       same shape + turn_id
 *                deny = exit 0 + stdout JSON { hookSpecificOutput: { hookEventName, permissionDecision: "deny", permissionDecisionReason } }
 *                (Codex on Windows treats exit 2 as a failed hook and still runs the command.)
 * - Antigravity: { hookEventName, toolCall: { name, args: { CommandLine | Path | SearchPath | Includes } } }
 *                deny/allow = exit 0 + stdout JSON { decision: "deny" | "allow", reason? }
 */
export function evaluateHookInput(input, { config, platform = process.platform } = {}) {
  if (!input || typeof input !== 'object') return { code: 0 };

  // Antigravity (agy) hook shape
  if (input.toolCall && typeof input.toolCall === 'object') {
    const { name, args = {} } = input.toolCall;
    const defaultShell = platform === 'win32' ? 'powershell' : 'bash';
    let hit = null;
    if (name === 'run_command') {
      const cmd = normalizeCommandInput(args.CommandLine ?? args.command, defaultShell);
      hit = checkCommand(cmd, defaultShell, config);
    } else if (name === 'read_file' || name === 'view_file') {
      hit = checkRead(args.Path ?? args.AbsolutePath ?? args.file_path, config);
    } else if (name === 'grep_search') {
      hit = checkReadTargets(
        [args.SearchPath, args.Path, args.path, args.Includes, args.IncludePattern, args.glob],
        config,
      );
    }
    return {
      code: 0,
      stdout: JSON.stringify(
        hit ? { decision: 'deny', reason: `[agent-guard:${hit.rule}] ${hit.reason}` } : { decision: 'allow' },
      ),
    };
  }
  if (input.hookEventName) {
    return { code: 0, stdout: JSON.stringify({ decision: 'allow' }) };
  }

  // Claude Code & Codex hook shape
  if (input.hook_event_name === 'PreToolUse') {
    const tool = input.tool_name;
    const toolInput = input.tool_input && typeof input.tool_input === 'object' ? input.tool_input : {};
    const isCodex = 'turn_id' in input;

    let hit = null;
    if (tool === 'Read') {
      hit = checkRead(toolInput.file_path ?? toolInput.path, config);
    } else if (tool === 'Grep') {
      hit = checkReadTargets([toolInput.path, toolInput.file_path, toolInput.glob], config);
    } else if (tool === 'PowerShell' || (isCodex && platform === 'win32' && (tool === 'Bash' || tool === 'Shell'))) {
      const cmd = normalizeCommandInput(toolInput.command, 'powershell');
      hit = checkCommand(cmd, 'powershell', config);
    } else if (tool === 'Bash' || tool === 'Shell') {
      const cmd = normalizeCommandInput(toolInput.command, 'bash');
      hit = checkCommand(cmd, 'bash', config);
    }

    if (!hit) return { code: 0 };

    const reason = `[agent-guard:${hit.rule}] ${hit.reason}`;
    return formatDenyResult(input, reason);
  }

  return { code: 0 };
}

/**
 * Parse raw stdin text and return { code, stdout?, stderr? }.
 * - Malformed JSON fails open with a stderr warning so broken harness frames never lock out a session.
 * - Unexpected runtime exceptions while evaluating a valid JSON payload fail closed (deny) so parser
 *   or evaluator errors cannot silently bypass guards.
 */
export function handleHookStdin(rawText, options = {}) {
  const cleaned = String(rawText ?? '').replace(/^\uFEFF/, '');
  let input;
  try {
    input = JSON.parse(cleaned);
  } catch (err) {
    const stderr = cleaned.trim()
      ? `[agent-guard] Warning: malformed hook payload JSON (${err.message}); failing open.\n`
      : undefined;
    if (/"hookEventName"|"toolCall"/.test(cleaned)) {
      return { code: 0, stdout: JSON.stringify({ decision: 'allow' }), stderr };
    }
    return { code: 0, stderr };
  }

  try {
    return evaluateHookInput(input, options);
  } catch (err) {
    const reason = `[agent-guard:internal-error] Unexpected evaluation error (${err.message}); blocking command for safety.`;
    return formatDenyResult(input, reason);
  }
}
