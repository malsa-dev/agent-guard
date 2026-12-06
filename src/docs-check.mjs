import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';

export const DEFAULT_ROOT_LIMIT = 3600;

const POSIX_ROOT_PREFIXES = 'Users|home|opt|etc|var|usr|srv|mnt|tmp|root|Library|Applications';
const WIN_BACKTICK_PATH = /`([A-Za-z]:[\\/][^`\n]*)`/g;
const POSIX_BACKTICK_PATH = new RegExp(
  String.raw`` + '`' + String.raw`((?:~|\/(?:${POSIX_ROOT_PREFIXES}))(?:\/[^` + '`' + String.raw`\n]*)?)` + '`',
  'g',
);

function shouldSkipPathToken(candidate) {
  if (!candidate) return true;
  if (/[<>{}*?|"]|\.\.\.|…/.test(candidate)) return true; // placeholder or glob
  if (/\s-{1,2}\w/.test(candidate)) return true; // command line with -flag / --flag
  if (/\s\/[A-Za-z]\b/.test(candidate)) return true; // Windows command line with /c, /F, etc.
  // Flagless command invocation after an executable/script extension (e.g. `C:\tools\foo.exe status`)
  if (/\.(?:exe|cmd|bat|ps1|sh|mjs|cjs|js|py|rb|pl)\s+\S/i.test(candidate)) return true;
  // Flagless POSIX bin invocation (e.g. `/usr/bin/env node`, `/bin/sh run.sh`)
  if (/^\/(?:usr\/(?:local\/)?s?bin|s?bin)\/[^\s]+\s+\S/.test(candidate)) return true;
  return false;
}

/**
 * Strip trailing `:line` or `:line:col` suffixes from file references (e.g. `C:\repo\a.js:42`).
 */
function stripLineColSuffix(p) {
  return p.replace(/(?<=[^:]):\d+(?::\d+)?$/, '');
}

/**
 * Extract backticked absolute Windows and POSIX filesystem paths from Markdown text.
 * Skips placeholders (`<name>`, `{id}`, `...`), globs (`*`, `?`), command invocations
 * (both flagged `-Force`/`/c` and flagless `foo.exe status`, `/usr/bin/env node`),
 * and relative/API routes like `/api/v1/users`.
 */
export function extractAbsolutePaths(text) {
  const out = new Set();
  const src = String(text ?? '');
  for (const re of [WIN_BACKTICK_PATH, POSIX_BACKTICK_PATH]) {
    for (const m of src.matchAll(re)) {
      const cleaned = stripLineColSuffix(m[1].trim().replace(/[.,;)]+$/, ''));
      if (shouldSkipPathToken(cleaned)) continue;
      out.add(cleaned);
    }
  }
  return [...out];
}

function expandHome(p, home = homedir()) {
  if (p === '~') return home;
  if (p.startsWith('~/') || p.startsWith('~\\')) return join(home, p.slice(2));
  return p;
}

/**
 * Expand simple single-directory globs (e.g. `./*.md`, `docs/*.md`) cross-platform, including Windows cmd.
 * Returns `{ matches, unmatchedPattern }`.
 */
export function expandFilePattern(pattern, cwd = process.cwd(), home = homedir()) {
  const expanded = expandHome(pattern, home);
  if (!/[*?]/.test(expanded)) {
    return { matches: [resolve(cwd, expanded)], unmatchedPattern: null };
  }
  const dirPart = dirname(expanded);
  const basePart = basename(expanded);
  const absDir = resolve(cwd, dirPart);
  if (!existsSync(absDir) || !statSync(absDir).isDirectory()) {
    return { matches: [], unmatchedPattern: pattern };
  }
  const regexSrc = '^' + basePart.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$';
  const re = new RegExp(regexSrc, process.platform === 'win32' ? 'i' : '');
  const matches = readdirSync(absDir)
    .filter((name) => re.test(name))
    .map((name) => join(absDir, name))
    .filter((full) => statSync(full).isFile());
  return { matches, unmatchedPattern: matches.length === 0 ? pattern : null };
}

export function discoverDefaultRoots(cwd = process.cwd(), home = homedir()) {
  const candidates = [
    join(cwd, 'AGENTS.md'),
    join(cwd, 'CLAUDE.md'),
    join(cwd, 'GEMINI.md'),
    join(home, '.codex', 'AGENTS.md'),
    join(home, '.claude', 'CLAUDE.md'),
    join(home, '.gemini', 'GEMINI.md'),
  ];
  return [...new Set(candidates.map((p) => resolve(p)))].filter((p) => existsSync(p) && statSync(p).isFile());
}

/**
 * Lint instruction files so they do not silently bloat or accumulate dead absolute paths.
 * Explicitly specified files or globs that do not exist are reported as errors (never silently skipped).
 */
export function checkDocs({
  roots = [],
  files = [],
  maxBytes = DEFAULT_ROOT_LIMIT,
  ignorePaths = [],
  cwd = process.cwd(),
  home = homedir(),
  platform = process.platform,
} = {}) {
  const checkedFiles = [];
  const problems = [];

  const resolvedRoots = [];
  for (const r of roots) {
    const { matches, unmatchedPattern } = expandFilePattern(r, cwd, home);
    if (unmatchedPattern) {
      problems.push({
        file: r,
        kind: 'missing-file',
        message: `${r}: no files matched pattern`,
      });
      continue;
    }
    for (const m of matches) resolvedRoots.push(m);
  }

  const resolvedFiles = [];
  for (const f of files) {
    const { matches, unmatchedPattern } = expandFilePattern(f, cwd, home);
    if (unmatchedPattern) {
      problems.push({
        file: f,
        kind: 'missing-file',
        message: `${f}: no files matched pattern`,
      });
      continue;
    }
    for (const m of matches) resolvedFiles.push(m);
  }

  const rootSet = new Set(resolvedRoots);
  const allFiles = [...new Set([...resolvedRoots, ...resolvedFiles])];

  const ignoreRegexes = ignorePaths
    .map((p) => {
      try {
        return new RegExp(p, 'i');
      } catch {
        return null;
      }
    })
    .filter(Boolean);

  for (const file of allFiles) {
    if (!existsSync(file) || !statSync(file).isFile()) {
      problems.push({
        file,
        kind: 'missing-file',
        message: `${file}: instruction file does not exist`,
      });
      continue;
    }

    checkedFiles.push(file);
    const text = readFileSync(file, 'utf8');

    for (const rawTarget of extractAbsolutePaths(text)) {
      if (ignoreRegexes.some((re) => re.test(rawTarget))) continue;
      const isWinPath = /^[A-Za-z]:[\\/]/.test(rawTarget);
      const isPosixAbs = rawTarget.startsWith('/');
      if (isWinPath && platform !== 'win32') continue;
      if (isPosixAbs && platform === 'win32') continue;

      const diskTarget = expandHome(rawTarget, home);
      if (!existsSync(diskTarget)) {
        problems.push({
          file,
          kind: 'missing-path',
          target: rawTarget,
          message: `${file}: missing path \`${rawTarget}\``,
        });
      }
    }

    if (rootSet.has(file)) {
      const bytes = Buffer.byteLength(text, 'utf8');
      if (bytes > maxBytes) {
        problems.push({
          file,
          kind: 'oversized',
          bytes,
          limit: maxBytes,
          message: `${file}: ${bytes} bytes exceeds root instruction limit (${maxBytes} bytes)`,
        });
      }
    }
  }

  return { checkedFiles, problems };
}
