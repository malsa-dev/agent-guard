import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/agent-guard.mjs', import.meta.url));
const runCli = (args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });

test('CLI check handles multi-token commands, trailing --json, pwsh normalization, and rejects invalid --shell', () => {
  const blockedRm = runCli(['check', '--shell', 'bash', 'rm', '-r', '/']);
  assert.equal(blockedRm.status, 2);
  assert.match(blockedRm.stderr, /destructive-rm/);

  const blockedGit = runCli(['check', '--shell', 'bash', 'git', '-c', 'user.name=a', 'reset', '--hard']);
  assert.equal(blockedGit.status, 2);
  assert.match(blockedGit.stderr, /git-worktree/);

  // Trailing --json works as shown in help
  const trailingJson = runCli(['check', 'git status', '--json']);
  assert.equal(trailingJson.status, 0);
  assert.equal(JSON.parse(trailingJson.stdout).decision, 'allow');

  // --shell pwsh normalizes to powershell rules
  const pwshBlocked = runCli(['check', '--shell', 'pwsh', 'Set-Content a.txt hi']);
  assert.equal(pwshBlocked.status, 2);
  assert.match(pwshBlocked.stderr, /ps-encoding/);

  // Invalid --shell fails cleanly with exit 1
  const badShell = runCli(['check', '--shell', 'fish', 'git status']);
  assert.equal(badShell.status, 1);
  assert.match(badShell.stderr, /Invalid --shell/);

  const blockedRead = runCli(['check', '--read', '/repo/.env', '--json']);
  assert.equal(blockedRead.status, 2);
  assert.equal(JSON.parse(blockedRead.stdout).hit.rule, 'secret-read');
});

test('CLI init emits working local node path (never unpublished npx) and valid Antigravity schema', () => {
  const initAll = runCli(['init', '--harness', 'all']);
  assert.equal(initAll.status, 0);
  assert.doesNotMatch(initAll.stdout, /npx -y @malsa-dev\/agent-guard/);
  assert.match(initAll.stdout, /bin\/agent-guard\.mjs/);
  assert.match(initAll.stdout, /"agent-guard"/);
  assert.match(initAll.stdout, /view_file/);
  assert.match(initAll.stdout, /grep_search/);
});

test('CLI docs-check validates --max-bytes, missing flag values, and fails on missing --root', () => {
  const badLimit = runCli(['docs-check', '--max-bytes', 'abc']);
  assert.equal(badLimit.status, 1);
  assert.match(badLimit.stderr, /Invalid --max-bytes/);

  const missingMaxVal = runCli(['docs-check', '--max-bytes']);
  assert.equal(missingMaxVal.status, 1);
  assert.match(missingMaxVal.stderr, /Missing value for --max-bytes/);

  const missingRootVal = runCli(['docs-check', '--root']);
  assert.equal(missingRootVal.status, 1);
  assert.match(missingRootVal.stderr, /Missing value for --root/);
  assert.doesNotMatch(missingRootVal.stderr, /Cannot read properties/);

  const missingRoot = runCli(['docs-check', '--root', './DEFINITELY_MISSING_FILE.md']);
  assert.equal(missingRoot.status, 1);
  assert.match(missingRoot.stderr, /does not exist/);

  const dir = mkdtempSync(join(tmpdir(), 'ag-cli-'));
  try {
    const okRoot = join(dir, 'AGENTS.md');
    writeFileSync(okRoot, '# Minimal Rules\nKeep instructions short.\n');
    const dc = runCli(['docs-check', '--root', okRoot, '--max-bytes', '500']);
    assert.equal(dc.status, 0);
    assert.match(dc.stdout, /^ok/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI rules and version commands work cleanly', () => {
  const ver = runCli(['--version']);
  assert.equal(ver.status, 0);
  assert.match(ver.stdout.trim(), /^\d+\.\d+\.\d+$/);

  const rules = runCli(['rules', '--json']);
  assert.equal(rules.status, 0);
  const parsed = JSON.parse(rules.stdout);
  assert.ok(parsed.rules.some((r) => r.id === 'git-worktree' && r.enabled));
});
