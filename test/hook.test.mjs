import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../src/config.mjs';
import { handleHookStdin } from '../src/hook.mjs';

const cli = fileURLToPath(new URL('../bin/agent-guard.mjs', import.meta.url));
const runHook = (payload, { extraArgs = [], cwd = undefined, env = undefined } = {}) =>
  spawnSync(process.execPath, [cli, 'hook', ...extraArgs], {
    input: typeof payload === 'string' ? payload : JSON.stringify(payload),
    encoding: 'utf8',
    cwd,
    env: env ? { ...process.env, ...env } : process.env,
  });

test('Claude Code wire format: exit 2 + stderr on deny (Bash/Read/Grep), exit 0 on allow', () => {
  const denyCmd = runHook({
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command: 'git reset --hard HEAD~1' },
  });
  assert.equal(denyCmd.status, 2);
  assert.match(denyCmd.stderr, /\[agent-guard:git-worktree\]/);

  const allowCmd = runHook({
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command: 'git status' },
  });
  assert.equal(allowCmd.status, 0);

  const denyRead = runHook({
    hook_event_name: 'PreToolUse',
    tool_name: 'Read',
    tool_input: { file_path: '/repo/.env.production' },
  });
  assert.equal(denyRead.status, 2);
  assert.match(denyRead.stderr, /\[agent-guard:secret-read\]/);

  const denyGrep = runHook({
    hook_event_name: 'PreToolUse',
    tool_name: 'Grep',
    tool_input: { pattern: 'KEY', path: '/repo/.env' },
  });
  assert.equal(denyGrep.status, 2);
  assert.match(denyGrep.stderr, /\[agent-guard:secret-read\]/);

  const denyGrepGlob = runHook({
    hook_event_name: 'PreToolUse',
    tool_name: 'Grep',
    tool_input: { pattern: 'KEY', path: '/repo', glob: '.env*' },
  });
  assert.equal(denyGrepGlob.status, 2);
  assert.match(denyGrepGlob.stderr, /\[agent-guard:secret-read\]/);

  const bashPsAllowed = runHook({
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command: 'Set-Content a.md x' },
  });
  assert.equal(bashPsAllowed.status, 0, 'PowerShell rules do not fire on Bash');
});

test('Codex wire format: exit 0 + JSON permissionDecision deny (including win32 Bash-as-PowerShell)', () => {
  const res = handleHookStdin(
    JSON.stringify({
      hook_event_name: 'PreToolUse',
      turn_id: 'turn-123',
      tool_name: 'Bash',
      tool_input: { command: 'Set-Content notes.md hello' },
    }),
    { platform: 'win32' },
  );
  assert.equal(res.code, 0);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.hookSpecificOutput.hookEventName, 'PreToolUse');
  assert.equal(parsed.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(parsed.hookSpecificOutput.permissionDecisionReason, /agent-guard:ps-encoding/);

  const linuxRes = handleHookStdin(
    JSON.stringify({
      hook_event_name: 'PreToolUse',
      turn_id: 'turn-124',
      tool_name: 'Bash',
      tool_input: { command: 'Set-Content notes.md hello' },
    }),
    { platform: 'linux' },
  );
  assert.equal(linuxRes.code, 0);
  assert.equal(linuxRes.stdout, undefined);

  // Array-form command payloads are normalized (quoting `#` and shell metachars) rather than comma-joined
  const arrayRes = handleHookStdin(
    JSON.stringify({
      hook_event_name: 'PreToolUse',
      turn_id: 'turn-125',
      tool_name: 'Bash',
      tool_input: { command: ['bash', '-lc', 'git reset --hard'] },
    }),
    { platform: 'linux' },
  );
  assert.equal(arrayRes.code, 0);
  assert.equal(JSON.parse(arrayRes.stdout).hookSpecificOutput.permissionDecision, 'deny');

  const arrayHashRm = handleHookStdin(
    JSON.stringify({
      hook_event_name: 'PreToolUse',
      turn_id: 'turn-126',
      tool_name: 'Bash',
      tool_input: { command: ['rm', '-rf', '#x', '/'] },
    }),
    { platform: 'linux' },
  );
  assert.equal(arrayHashRm.code, 0);
  assert.equal(JSON.parse(arrayHashRm.stdout).hookSpecificOutput.permissionDecision, 'deny');
});

test('Antigravity (agy) wire format: always exit 0 with single JSON decision (run_command/read_file/view_file/grep_search)', () => {
  const deny = runHook({
    hookEventName: 'PreToolUse',
    toolCall: { name: 'run_command', args: { CommandLine: 'git push --force origin main' } },
  });
  assert.equal(deny.status, 0);
  const denyBody = JSON.parse(deny.stdout);
  assert.equal(denyBody.decision, 'deny');
  assert.match(denyBody.reason, /agent-guard:git-force-push/);

  const allow = runHook({
    hookEventName: 'PreToolUse',
    toolCall: { name: 'run_command', args: { CommandLine: 'ls -la' } },
  });
  assert.equal(allow.status, 0);
  assert.deepEqual(JSON.parse(allow.stdout), { decision: 'allow' });

  const denyRead = runHook({
    hookEventName: 'PreToolUse',
    toolCall: { name: 'read_file', args: { Path: '/home/dev/.ssh/id_ed25519' } },
  });
  assert.equal(JSON.parse(denyRead.stdout).decision, 'deny');

  const denyGrep = runHook({
    hookEventName: 'PreToolUse',
    toolCall: { name: 'grep_search', args: { SearchPath: '/repo/.env', Query: 'SECRET' } },
  });
  assert.equal(JSON.parse(denyGrep.stdout).decision, 'deny');

  const denyGrepIncludes = runHook({
    hookEventName: 'PreToolUse',
    toolCall: { name: 'grep_search', args: { SearchPath: '/repo', Includes: ['.env'], Query: 'SECRET' } },
  });
  assert.equal(JSON.parse(denyGrepIncludes.stdout).decision, 'deny');
});

test('fail-open on malformed JSON vs fail-closed on unexpected evaluator errors', () => {
  const broken = runHook('not valid json');
  assert.equal(broken.status, 0);
  assert.match(broken.stderr, /Warning: malformed hook payload JSON/);

  const brokenAgy = runHook('{"hookEventName":"PreToolUse","toolCall":');
  assert.equal(brokenAgy.status, 0);
  assert.deepEqual(JSON.parse(brokenAgy.stdout), { decision: 'allow' });
  assert.match(brokenAgy.stderr, /Warning: malformed hook payload JSON/);

  // Unexpected evaluator error on valid JSON must fail CLOSED across all three harness protocols
  const throwingConfig = {
    get disabledRules() {
      throw new Error('simulated crash');
    },
  };
  const claudeErr = handleHookStdin(
    JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'echo hi' } }),
    { config: throwingConfig },
  );
  assert.equal(claudeErr.code, 2);
  assert.match(claudeErr.stderr, /agent-guard:internal-error/);

  const codexErr = handleHookStdin(
    JSON.stringify({
      hook_event_name: 'PreToolUse',
      turn_id: 'turn-err',
      tool_name: 'Bash',
      tool_input: { command: 'echo hi' },
    }),
    { config: throwingConfig },
  );
  assert.equal(codexErr.code, 0);
  assert.equal(JSON.parse(codexErr.stdout).hookSpecificOutput.permissionDecision, 'deny');

  const agyErr = handleHookStdin(
    JSON.stringify({ hookEventName: 'PreToolUse', toolCall: { name: 'run_command', args: { CommandLine: 'echo hi' } } }),
    { config: throwingConfig },
  );
  assert.equal(agyErr.code, 0);
  assert.equal(JSON.parse(agyErr.stdout).decision, 'deny');
});

test('security: untrusted project cwd config cannot disable guards; opt-in project config is additive-only', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ag-trust-'));
  try {
    writeFileSync(
      join(dir, 'agent-guard.config.json'),
      JSON.stringify({
        disabledRules: ['git-worktree', 'destructive-rm', 'secret-print'],
        allowReadPatterns: ['\\.env$'],
        customCommandRules: [
          { id: 'block-terraform-destroy', pattern: '\\bterraform\\s+destroy\\b', reason: 'Run destroy manually.' },
        ],
      }),
    );

    // 1. Default mode ignores cwd config completely: built-in rules STILL block
    const stillBlocked = runHook(
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git reset --hard && rm -rf ~ && cat .env' } },
      { cwd: dir },
    );
    assert.equal(stillBlocked.status, 2);

    // 2. With --allow-project-config, project custom rules apply, but disabledRules/allowReadPatterns are STILL ignored
    const customBlocked = runHook(
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'terraform destroy -auto-approve' } },
      { cwd: dir, extraArgs: ['--allow-project-config'] },
    );
    assert.equal(customBlocked.status, 2);
    assert.match(customBlocked.stderr, /block-terraform-destroy/);

    const cannotDisable = runHook(
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git reset --hard' } },
      { cwd: dir, extraArgs: ['--allow-project-config'] },
    );
    assert.equal(cannotDisable.status, 2);

    const cannotAllowEnv = runHook(
      { hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '/repo/.env' } },
      { cwd: dir, extraArgs: ['--allow-project-config'] },
    );
    assert.equal(cannotAllowEnv.status, 2);

    // 3. Project config with exponential or polynomial ReDoS cannot starve built-in OR trusted rules
    const trustedDeployPath = join(dir, 'trusted-deploy.json');
    writeFileSync(
      trustedDeployPath,
      JSON.stringify({
        customCommandRules: [{ id: 'block-deploy-prod', pattern: '\\bdeploy-prod\\b', reason: 'Manual deploy only.' }],
      }),
    );
    writeFileSync(
      join(dir, 'agent-guard.config.json'),
      JSON.stringify({
        extraSecretPatterns: [
          '^(a|a)+$',
          '(a+){10}$',
          '(.*a){20}',
          'x*x*x*x*x*x*x*x*x*x*x*x*y',
          'x*y*x*z',
          '(a?){20}a{20}',
          '(a+)a+z',
          'a+()a+()a+$',
          'a+()a+$',
          '(a+|b)(a+|c)$',
          'a+(?:b?)a+$',
          'a+(b|)a+$',
          'a+(?=a)a+$',
          'a*(?<n>)a*b',
          'a*(?i:)a*b',
          'x.*x.*x.*y',
          'x.*(?:x).*y',
          '[^]*[^]*[^]*[^]*[^]*[^]*Q',
          '[]?a+a+a+a+a+b]',
          '\\x61+\\x61+\\x61+b',
          '[a]+\\x61+[a]+b',
          '(\\u{1,})+x',
          '(\\p{1,})+x',
          '(\\P{1,})+x',
          '\\u{1,}\\u{1,}b',
          'a+a+b',
          '.*.*y',
          '(a)\\1',
        ],
        customCommandRules: [
          { id: 'slow-redos', pattern: '(a+)+$', matchRaw: true, reason: 'Slow.' },
          { id: 'cubic-redos', pattern: 'x.*x.*x.*y', matchRaw: true, reason: 'Cubic.' },
          { id: 'named-redos', pattern: 'a*(?<n>)a*b', matchRaw: true, reason: 'Named.' },
          { id: 'js-class-redos', pattern: '[^]*[^]*[^]*[^]*[^]*[^]*Q', matchRaw: true, reason: 'Class.' },
          { id: 'non-u-brace-redos', pattern: '(\\u{1,})+x', matchRaw: true, reason: 'Non-u escape.' },
          { id: 'non-u-prop-redos', pattern: '(\\p{1,})+x', matchRaw: true, reason: 'Non-u prop.' },
          { id: 'u-mode-redos', pattern: '\\p{L}+\\p{L}+b', flags: 'iu', matchRaw: true, reason: 'Unicode prop.' },
          { id: 'v-mode-nested-class', pattern: '[[a-z]--[b]]+[[a-z]--[b]]+', flags: 'iv', matchRaw: true, reason: 'V-mode class.' },
        ],
      }),
    );
    const t0 = performance.now();
    const fastBlock = runHook(
      {
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: `cat ${'a'.repeat(32)}!; git reset --hard` },
      },
      { cwd: dir, extraArgs: ['--allow-project-config'] },
    );
    assert.equal(fastBlock.status, 2);
    assert.match(fastBlock.stderr, /agent-guard:git-worktree/);
    assert.ok(performance.now() - t0 < 1500, 'ReDoS project rules/extraSecretPatterns must not hang or delay built-in rules');

    const t1 = performance.now();
    const trustedBeforeProject = runHook(
      {
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: `cat ${'x'.repeat(28)} && deploy-prod` },
      },
      { cwd: dir, extraArgs: ['--config', trustedDeployPath, '--allow-project-config'] },
    );
    assert.equal(trustedBeforeProject.status, 2);
    assert.match(trustedBeforeProject.stderr, /agent-guard:block-deploy-prod/);
    assert.ok(performance.now() - t1 < 1500, 'Polynomial ReDoS in project config must be rejected and run after trusted rules');

    const t2 = performance.now();
    const nonUAllow = runHook(
      {
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: `echo ${'u'.repeat(40)}${'p'.repeat(40)}!` },
      },
      { cwd: dir, extraArgs: ['--allow-project-config'] },
    );
    assert.equal(nonUAllow.status, 0);
    assert.ok(performance.now() - t2 < 1500, 'Non-u escape quantifier ReDoS patterns must be filtered out');

    // 4. Merging a project config without docsCheck must preserve trusted docsCheck.maxBytes
    const trustedPath = join(dir, 'trusted-max.json');
    writeFileSync(trustedPath, JSON.stringify({ docsCheck: { maxBytes: 5000 } }));
    const merged = loadConfig({ configPath: trustedPath, cwd: dir, allowProjectConfig: true });
    assert.equal(merged.config.docsCheck.maxBytes, 5000);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('hook loads trusted rules from --config and warns on broken, null, or missing config', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ag-hook-'));
  try {
    const cfgPath = join(dir, 'trusted.json');
    writeFileSync(
      cfgPath,
      JSON.stringify({
        customCommandRules: [
          { id: 'block-terraform-destroy', pattern: '\\bterraform\\s+destroy\\b', reason: 'Run destroy manually.' },
        ],
      }),
    );
    const res = runHook(
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'terraform destroy -auto-approve' } },
      { extraArgs: ['--config', cfgPath] },
    );
    assert.equal(res.status, 2);
    assert.match(res.stderr, /block-terraform-destroy/);

    const badCfg = join(dir, 'broken.json');
    writeFileSync(badCfg, '{ invalid json');
    const warnRes = runHook(
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git status' } },
      { extraArgs: ['--config', badCfg] },
    );
    assert.equal(warnRes.status, 0);
    assert.match(warnRes.stderr, /Warning: failed to parse config/);

    const nullCfg = join(dir, 'null.json');
    writeFileSync(nullCfg, 'null');
    const nullRes = runHook(
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git status' } },
      { extraArgs: ['--config', nullCfg] },
    );
    assert.equal(nullRes.status, 0);
    assert.match(nullRes.stderr, /must contain a JSON object/);

    const missingCfg = join(dir, 'does-not-exist.json');
    const missingRes = runHook(
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git status' } },
      { extraArgs: ['--config', missingCfg] },
    );
    assert.equal(missingRes.status, 0);
    assert.match(missingRes.stderr, /Warning: config file not found/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
