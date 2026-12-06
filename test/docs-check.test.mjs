import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkDocs, DEFAULT_ROOT_LIMIT, extractAbsolutePaths } from '../src/docs-check.mjs';

test('extractAbsolutePaths captures real paths, strips :line:col, and ignores URLs, globs, templates, and command flags', () => {
  const md = [
    'Real win: `C:\\Tools\\script.py`, `D:/work/app`, `C:\\repo\\file.js:42`, `C:\\repo\\file.js:42:10`.',
    'Real posix: `/Users/dev/project/run.sh`, `/etc/hosts`, `~/scripts/build.sh`.',
    'Skip API routes: `/api/v1/users`, `/health`, `/compact`.',
    'Skip templates/globs/commands: `C:/out/<name>.png`, `C:\\out\\{id}.png`, `/var/log/*.log`, `C:\\bin\\run.ps1 -Force`, `C:\\Windows\\System32\\cmd.exe /c dir`, `C:\\tools\\foo.exe status`, `/usr/bin/env node`, `relative/file.md`.',
  ].join('\n');

  const found = extractAbsolutePaths(md);
  assert.deepEqual(
    found.sort(),
    [
      'C:\\Tools\\script.py',
      'D:/work/app',
      'C:\\repo\\file.js',
      '/Users/dev/project/run.sh',
      '/etc/hosts',
      '~/scripts/build.sh',
    ].sort(),
  );
});

test('checkDocs flags dead paths, oversized roots, missing explicit root files, and unmatched globs', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ag-docs-'));
  try {
    const root = join(dir, 'AGENTS.md');
    const doc = join(dir, 'guide.md');
    const missing = join(dir, 'does-not-exist.mjs');

    writeFileSync(root, `Valid dir: \`${dir}\`\n` + 'x'.repeat(DEFAULT_ROOT_LIMIT));
    writeFileSync(doc, `Dead ref: \`${missing}\`\nAPI route: \`/api/v1/health\`\n`);

    const res = checkDocs({ roots: [root], files: [doc], cwd: dir });
    assert.equal(res.checkedFiles.length, 2);
    assert.equal(res.problems.length, 2);
    assert.ok(res.problems.some((p) => p.kind === 'oversized' && p.file === root));
    assert.ok(res.problems.some((p) => p.kind === 'missing-path' && p.file === doc));

    // Missing explicit --root must fail instead of silently reporting 0 files checked
    const missingRootRes = checkDocs({ roots: ['./NOPE.md'], cwd: dir });
    assert.equal(missingRootRes.problems.length, 1);
    assert.equal(missingRootRes.problems[0].kind, 'missing-file');

    // Cross-platform glob expansion works and unmatched globs fail
    const sub = join(dir, 'docs');
    mkdirSync(sub);
    writeFileSync(join(sub, 'a.md'), '# A\n');
    const globOk = checkDocs({ files: ['docs/*.md'], cwd: dir });
    assert.equal(globOk.checkedFiles.length, 1);
    assert.deepEqual(globOk.problems, []);

    const dotSlashGlob = checkDocs({ files: ['./*.md'], cwd: dir });
    assert.equal(dotSlashGlob.checkedFiles.length, 2);
    assert.ok(dotSlashGlob.problems.every((p) => p.kind !== 'missing-file'));

    const globMiss = checkDocs({ files: ['docs/*.txt'], cwd: dir });
    assert.equal(globMiss.problems.length, 1);
    assert.equal(globMiss.problems[0].kind, 'missing-file');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('checkDocs respects custom maxBytes and ignorePaths', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ag-docs-ignore-'));
  try {
    const root = join(dir, 'AGENTS.md');
    const fake = join(dir, 'ignored-example.sh');
    writeFileSync(root, `Example: \`${fake}\`\n`);

    const res = checkDocs({
      roots: [root],
      maxBytes: 1024,
      ignorePaths: ['ignored-example\\.sh$'],
      cwd: dir,
    });
    assert.deepEqual(res.problems, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
