import { normalizeConfig } from './config.mjs';
import {
  GROUP_MARKER_PREFIX,
  GROUP_MARKER_RE,
  extractNestedCommands,
  parseShellStructure,
  resolveParenStringArg,
  splitCmdForHeaderToken,
  splitSegments,
  tokenizeFrameSegments,
  unwrapCommandTokens,
} from './shell.mjs';

const MAX_ALT_PARSE_PASSES = 64;
const MAX_FRAME_ALT_PASSES = 16;
const MAX_TOTAL_EVAL_PASSES = 256;

const BOUNDARY_BEFORE = String.raw`(?:^|[\\/])`;
const BOUNDARY_AFTER = String.raw`$`;

/**
 * Secret file patterns matched against individual normalized path/glob tokens (not search patterns).
 * Explicitly excludes common non-secret template/example files (including multi-segment templates
 * like `.env.local.example`) and public CA certificates/keys, while matching globs targeting secrets
 * (including brace globs like `.env.{local,prod}`).
 */
export const DEFAULT_SECRET_PATTERNS = Object.freeze([
  // .env, .env*, .env?, .env.local, .env-production, .env.{local,prod} (excludes *.example / *.sample / *.template / *.dist / *.schema)
  `${BOUNDARY_BEFORE}\\.env(?:[.-](?!(?:[a-z0-9_.-]+[.-])?(?:example|sample|template|dist|schema)$)[a-z0-9_.*?[\\]{},-]+|[*?]+)?${BOUNDARY_AFTER}`,
  // prod.env, local.env, *.env (excludes example.env / sample.env / template.env)
  `${BOUNDARY_BEFORE}(?!example\\.env$|sample\\.env$|template\\.env$)[a-z0-9_.*?[\\]{},-]+\\.env${BOUNDARY_AFTER}`,
  `${BOUNDARY_BEFORE}\\.envrc${BOUNDARY_AFTER}`,
  // SSH private keys (id_rsa, id_rsa*, id_ed25519, id_ed25519_github, etc., excluding *.pub)
  `${BOUNDARY_BEFORE}id_(?:rsa|ed25519|ecdsa|dsa)(?:_[a-z0-9_.*?[\\]{},-]+|[*?]+)?(?<!\\.pub)${BOUNDARY_AFTER}`,
  `${BOUNDARY_BEFORE}\\.aws[\\\\/]credentials${BOUNDARY_AFTER}`,
  `${BOUNDARY_BEFORE}\\.codex[\\\\/]auth\\.json${BOUNDARY_AFTER}`,
  `${BOUNDARY_BEFORE}\\.credentials\\.json${BOUNDARY_AFTER}`,
  `${BOUNDARY_BEFORE}\\.(?:netrc|npmrc|git-credentials)${BOUNDARY_AFTER}`,
  `${BOUNDARY_BEFORE}keystore\\.(?:pass|properties)${BOUNDARY_AFTER}`,
  // Private keys & keystores (excludes public CA bundles like ca-bundle.pem / cacert.pem / root-ca.pem)
  `${BOUNDARY_BEFORE}(?!(?:ca-bundle|cacert|ca-certificates|root-ca|chain|fullchain)\\.pem$)[^\\\\/\\s"']+\\.(?:pem|p12|pfx|jks|keystore|key)${BOUNDARY_AFTER}`,
]);

export const BUILTIN_RULES = Object.freeze([
  {
    id: 'git-worktree',
    kind: 'command',
    summary: 'Block destructive Git working-tree rewinds (stash, reset, destructive checkout/switch/restore, clean).',
  },
  {
    id: 'git-force-push',
    kind: 'command',
    summary: 'Block Git force pushes (--force, -f, -uf, --force-with-lease, +refspec).',
  },
  {
    id: 'destructive-rm',
    kind: 'command',
    summary: 'Block recursive deletion targeting filesystem root, home directory, or entire cwd.',
  },
  {
    id: 'secret-print',
    kind: 'command',
    summary: 'Block shell commands that print, dump, or grep secret/credential files directly to stdout.',
  },
  {
    id: 'secret-read',
    kind: 'read',
    summary: 'Block file-read and search tools from opening or globbing secret/credential files into the transcript.',
  },
  {
    id: 'ps-encoding',
    kind: 'command',
    shells: ['powershell'],
    summary: 'Block PowerShell Set-Content/Add-Content/Out-File (and aliases) without -Encoding utf8.',
  },
  {
    id: 'ps-redirect',
    kind: 'command',
    shells: ['powershell'],
    summary: 'Block PowerShell > / >> redirection on commands containing non-ASCII text.',
  },
  {
    id: 'protected-process',
    kind: 'command',
    summary: 'Block killing user-configured protected processes (configured via protectedProcesses).',
  },
]);

const PRINT_HEADS = new Set([
  'cat',
  'get-content',
  'gc',
  'type',
  'more',
  'head',
  'tail',
  'bat',
  'less',
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'select-string',
  'sls',
  'findstr',
  'sed',
  'awk',
  'gawk',
  'mawk',
  'tac',
  'nl',
  'strings',
  'cut',
  'sort',
  'base64',
  'xxd',
  'od',
  'hexdump',
  'rev',
  'uniq',
  'diff',
  'sdiff',
  'fc',
]);

const GREP_HEADS = new Set(['grep', 'egrep', 'fgrep', 'rg']);
const SELECT_STRING_HEADS = new Set(['select-string', 'sls']);
const SCRIPT_FILTER_HEADS = new Set(['sed', 'awk', 'gawk', 'mawk']);

const GREP_COMMON_OPTS_WITH_VAL = new Set([
  '-m',
  '--max-count',
  '-A',
  '-B',
  '-C',
  '--after-context',
  '--before-context',
  '--context',
  '-d',
  '--directories',
  '-D',
  '--devices',
  '--exclude',
  '--exclude-dir',
  '--exclude-from',
  '--label',
]);

const RG_ONLY_OPTS_WITH_VAL = new Set([
  '-t',
  '--type',
  '-T',
  '--type-not',
  '--type-add',
  '--type-clear',
  '-j',
  '--threads',
  '--color',
  '--colors',
  '--encoding',
  '-E',
  '--max-depth',
  '--max-filesize',
  '-M',
  '--max-columns',
  '--max-columns-preview',
  '--sort',
  '--sortr',
  '--engine',
  '--dfa-size-limit',
  '--regex-size-limit',
  '--field-context-separator',
  '--field-match-separator',
  '--path-separator',
  '-r',
  '--replace',
  '--pre',
  '--pre-glob',
  '--ignore-file',
  '--context-separator',
]);

// Per-command options that actually consume the next token as a non-file value.
// Boolean flags (e.g. `cat -n`, `tail -f`, `sort -n`, `uniq -c`, `base64 -d`, `od -c`, `less -N`)
// are NEVER listed here so following file paths like `.env` are never skipped!
const DUMPER_OPTS_BY_HEAD = Object.freeze({
  cat: new Set(),
  type: new Set(),
  rev: new Set(),
  tac: new Set(['-s', '--separator']),
  head: new Set(['-n', '-c', '--lines', '--bytes']),
  tail: new Set(['-n', '-c', '--lines', '--bytes', '--pid', '-s', '--sleep-interval', '--max-unchanged-stats']),
  nl: new Set([
    '-b',
    '-d',
    '-f',
    '-h',
    '-i',
    '-l',
    '-n',
    '-s',
    '-v',
    '-w',
    '--body-numbering',
    '--section-delimiter',
    '--footer-numbering',
    '--header-numbering',
    '--line-increment',
    '--join-blank-lines',
    '--number-format',
    '--number-separator',
    '--starting-line-number',
    '--number-width',
  ]),
  cut: new Set(['-b', '-c', '-d', '-f', '--bytes', '--characters', '--delimiter', '--fields', '--output-delimiter']),
  sort: new Set([
    '-k',
    '-t',
    '-o',
    '-T',
    '-S',
    '--key',
    '--field-separator',
    '--output',
    '--temporary-directory',
    '--buffer-size',
    '--parallel',
    '--batch-size',
    '--compress-program',
  ]),
  uniq: new Set(['-f', '-s', '-w', '--skip-fields', '--skip-chars', '--check-chars']),
  base64: new Set(['-w', '--wrap']),
  xxd: new Set(['-c', '-g', '-l', '-o', '-s', '-cols', '-groupsize', '-len', '-seek']),
  od: new Set([
    '-A',
    '-j',
    '-N',
    '-S',
    '-t',
    '--address-radix',
    '--skip-bytes',
    '--read-bytes',
    '--format',
  ]),
  hexdump: new Set(['-e', '-f', '-n', '-s']),
  strings: new Set(['-n', '-t', '-e', '-T', '--bytes', '--radix', '--encoding', '--target', '--output-separator']),
  bat: new Set([
    '-l',
    '--language',
    '-r',
    '--line-range',
    '-H',
    '--highlight-line',
    '--theme',
    '--style',
    '--color',
    '--paging',
    '--pager',
    '--tabs',
    '--wrap',
    '--terminal-width',
    '--file-name',
  ]),
  less: new Set(['-p', '-P', '-j', '-x', '-z', '-b', '-h', '-y', '-o', '-O', '-T', '-t', '-k']),
  more: new Set(['-P', '-n']),
  'get-content': new Set([
    '-encoding',
    '-delimiter',
    '-totalcount',
    '-head',
    '-first',
    '-tail',
    '-last',
    '-readcount',
    '-filter',
    '-include',
    '-exclude',
    '-stream',
  ]),
  gc: new Set([
    '-encoding',
    '-delimiter',
    '-totalcount',
    '-head',
    '-first',
    '-tail',
    '-last',
    '-readcount',
    '-filter',
    '-include',
    '-exclude',
    '-stream',
  ]),
  diff: new Set([
    '-U',
    '--unified',
    '-C',
    '--context',
    '-L',
    '--label',
    '-I',
    '--ignore-matching-lines',
    '-F',
    '--show-function-line',
    '-S',
    '--starting-file',
    '-W',
    '--width',
    '-x',
    '--exclude',
    '-X',
    '--exclude-from',
    '--line-format',
    '--old-line-format',
    '--new-line-format',
    '--unchanged-line-format',
    '--from-file',
    '--to-file',
  ]),
  sdiff: new Set(['-w', '--width', '-o', '--output', '-I', '--ignore-matching-lines', '--tabsize']),
  fc: new Set(['/lb']),
});

const OUTPUT_ECHO_HEADS = new Set(['echo', 'printf', 'write-output', 'write-host']);

const SEARCH_HEADS = new Set([
  'rg',
  'grep',
  'egrep',
  'fgrep',
  'select-string',
  'sls',
  'findstr',
  'ls',
  'dir',
  'get-childitem',
  'gci',
  'echo',
  'write-output',
  'write-host',
  'test-path',
  'get-help',
]);

const KILL_HEADS = new Set(['stop-process', 'spps', 'taskkill', 'kill', 'pkill', 'killall']);
const PROC_LOOKUP_HEADS = new Set(['get-process', 'gps', 'ps', 'pgrep', 'pidof']);
const RM_HEADS = new Set(['rm', 'rmdir', 'rd', 'del', 'erase', 'ri', 'remove-item']);
const LIST_DIR_HEADS = new Set(['get-childitem', 'gci', 'ls', 'dir']);
const LIST_DIR_NON_NARROWING_OPTS_WITH_ARG = new Set(['-exclude', '-depth', '-attributes']);
const PIPE_PASSTHROUGH_HEADS = new Set([
  'where-object',
  'where',
  '?',
  'sort-object',
  'sort',
  'select-object',
  'select',
  'tee-object',
  'tee',
  'out-default',
]);
const PROC_PIPE_FILTER_HEADS = new Set([
  ...PIPE_PASSTHROUGH_HEADS,
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'awk',
  'gawk',
  'mawk',
  'sed',
  'cut',
  'head',
  'tail',
  'tr',
  'uniq',
]);
const SHELL_PIPE_RELAY_HEADS = new Set(['tee', 'cat', 'tr', 'head', 'tail', 'sed']);
const FOREACH_HEADS = new Set(['foreach-object', 'foreach', '%']);
const PS_WRITE_HEADS = new Set(['set-content', 'add-content', 'out-file', 'sc', 'ac']);

const GIT_GLOBAL_OPTS_WITH_ARG = new Set([
  '-c',
  '-C',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--super-prefix',
  '--config-env',
  '--exec-path',
]);

function safeRegex(pattern, flags = 'i') {
  try {
    return new RegExp(pattern, flags);
  } catch {
    return null;
  }
}

function buildProtectedProcessRegex(names) {
  if (!names.length) return null;
  const escaped = names.map((n) => n.replace(/\.exe$/i, '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  return new RegExp(String.raw`(?<![a-z0-9_-])(?:${escaped.join('|')})(?:\.exe)?(?![a-z0-9_-])`, 'i');
}

function buildRegexList(patterns) {
  const out = [];
  for (const p of patterns) {
    const re = safeRegex(p, 'i');
    if (re) out.push(re);
  }
  return out;
}

const DEFAULT_SECRET_REGEXES = buildRegexList(DEFAULT_SECRET_PATTERNS);

function isAllowedPath(candidate, allowReadPatterns) {
  for (const p of allowReadPatterns) {
    const re = safeRegex(p, 'i');
    if (re && re.test(candidate)) return true;
  }
  return false;
}

function isSecretToken(tokenValue, secretRegexes, allowReadPatterns) {
  let clean = String(tokenValue ?? '').trim().replace(/^["']|["']$/g, '');
  if (!clean) return false;

  // Strip leading input redirection (`<.env`, `0<.env`) without touching `<<EOF`
  clean = clean.replace(/^\d?<(?!<)/, '').trim().replace(/^["']|["']$/g, '');
  if (!clean) return false;

  // Handle `-Path:.env`, `-LiteralPath:".env"`, `--file=.env` flag-attached path arguments
  if (clean.startsWith('-')) {
    const attached = clean.match(/^-{1,2}[A-Za-z0-9_-]+[:=](.+)$/);
    if (!attached) return false;
    clean = attached[1].trim().replace(/^["']|["']$/g, '');
    if (!clean) return false;
  }

  if (isAllowedPath(clean, allowReadPatterns)) return false;
  return secretRegexes.some((re) => re.test(clean));
}

/**
 * Extract only file-path / glob-filter arguments from print/search commands so search pattern
 * literals (e.g. `grep -rn "process.env" src/`, `rg --iglob "*.ts" "process.env"`) are never
 * falsely classified as secret file paths.
 */
function extractPrintFileCandidates(head, args, inputRedirTargets, markerPrefix = GROUP_MARKER_PREFIX) {
  const out = [...inputRedirTargets];

  if (GREP_HEADS.has(head)) {
    let hasExplicitPattern = false;
    let endOfOpts = false;
    for (let i = 0; i < args.length; i++) {
      const v = args[i].value;
      if (!endOfOpts && v === '--') {
        endOfOpts = true;
        continue;
      }
      if (!endOfOpts && v.startsWith('-') && v.length > 1) {
        if (v === '-e' || v === '--regexp' || /^-[a-zA-Z]*e$/.test(v)) {
          hasExplicitPattern = true;
          i++;
          continue;
        }
        if (v.startsWith('--regexp=') || (v.startsWith('-e') && v.length > 2)) {
          hasExplicitPattern = true;
          continue;
        }
        if (v === '-f' || v === '--file' || /^-[a-zA-Z]*f$/.test(v)) {
          hasExplicitPattern = true;
          if (i + 1 < args.length) out.push(args[++i].value);
          continue;
        }
        if (v.startsWith('--file=')) {
          hasExplicitPattern = true;
          out.push(v.slice('--file='.length));
          continue;
        }
        if (v === '-g' || v === '--glob' || v === '--iglob' || v === '--include') {
          if (i + 1 < args.length) out.push(args[++i].value);
          continue;
        }
        if (v.startsWith('--glob=')) {
          out.push(v.slice('--glob='.length));
          continue;
        }
        if (v.startsWith('--iglob=')) {
          out.push(v.slice('--iglob='.length));
          continue;
        }
        if (v.startsWith('--include=')) {
          out.push(v.slice('--include='.length));
          continue;
        }
        if (GREP_COMMON_OPTS_WITH_VAL.has(v) || (head === 'rg' && RG_ONLY_OPTS_WITH_VAL.has(v))) {
          i++;
          continue;
        }
        continue;
      }
      if (!args[i].quoted && /^(?:\d+|&|\*)?>>?$/.test(v)) {
        i++;
        continue;
      }
      if (!args[i].quoted && /^(?:\d+|&|\*)?>>?&(?:\d+|-)$/.test(v)) {
        continue;
      }
      if (/^\d?<$/.test(v)) {
        if (i + 1 < args.length) out.push(args[++i].value);
        continue;
      }
      if (!hasExplicitPattern) {
        hasExplicitPattern = true;
        continue;
      }
      out.push(v);
    }
    return out;
  }

  if (SELECT_STRING_HEADS.has(head)) {
    let hasExplicitPattern = false;
    for (let i = 0; i < args.length; i++) {
      const v = args[i].value;
      const low = v.toLowerCase();
      if (low === '-pattern' || low === '-pat') {
        hasExplicitPattern = true;
        i++;
        continue;
      }
      if (/^-(?:pattern|pat)[:=]/i.test(v)) {
        hasExplicitPattern = true;
        continue;
      }
      if (low === '-path' || low === '-literalpath' || low === '-include') {
        if (i + 1 < args.length) out.push(args[++i].value);
        continue;
      }
      if (/^-(?:path|literalpath|include)[:=]/i.test(v)) {
        out.push(v);
        continue;
      }
      if (low === '-context' || low === '-encoding' || low === '-exclude' || low === '-culture') {
        i++;
        continue;
      }
      if (v.startsWith('-')) continue;
      if (!hasExplicitPattern) {
        hasExplicitPattern = true;
        continue;
      }
      out.push(v);
    }
    return out;
  }

  if (head === 'findstr') {
    let hasExplicitPattern = false;
    for (let i = 0; i < args.length; i++) {
      const v = args[i].value;
      const low = v.toLowerCase();
      if (low.startsWith('/c:')) {
        hasExplicitPattern = true;
        continue;
      }
      if (low.startsWith('/g:') || low.startsWith('/f:')) {
        hasExplicitPattern = true;
        out.push(v.slice(3));
        continue;
      }
      if (low.startsWith('/')) continue;
      if (!hasExplicitPattern) {
        hasExplicitPattern = true;
        continue;
      }
      out.push(v);
    }
    return out;
  }

  if (SCRIPT_FILTER_HEADS.has(head)) {
    let hasExplicitScript = false;
    for (let i = 0; i < args.length; i++) {
      const v = args[i].value;
      if (v === '-e' || v === '--expression') {
        hasExplicitScript = true;
        i++;
        continue;
      }
      if (v.startsWith('--expression=')) {
        hasExplicitScript = true;
        continue;
      }
      if (v === '-f' || v === '--file') {
        hasExplicitScript = true;
        if (i + 1 < args.length) out.push(args[++i].value);
        continue;
      }
      if (v.startsWith('--file=')) {
        hasExplicitScript = true;
        out.push(v.slice('--file='.length));
        continue;
      }
      if (head === 'sed' && /^-[a-zA-Z]*e/.test(v)) {
        hasExplicitScript = true;
        const eIdx = v.indexOf('e');
        if (eIdx === v.length - 1) i++;
        continue;
      }
      if (head === 'sed' && /^-[a-zA-Z]*f/.test(v)) {
        hasExplicitScript = true;
        const fIdx = v.indexOf('f');
        if (fIdx === v.length - 1) {
          if (i + 1 < args.length) out.push(args[++i].value);
        } else {
          out.push(v.slice(fIdx + 1));
        }
        continue;
      }
      if (/^-f.+/.test(v)) {
        hasExplicitScript = true;
        out.push(v.slice(2));
        continue;
      }
      if (head !== 'sed' && (v === '-F' || v === '-v')) {
        i++;
        continue;
      }
      if (v.startsWith('-')) continue;
      if (!hasExplicitScript) {
        hasExplicitScript = true;
        continue;
      }
      out.push(v);
    }
    return out;
  }

  // Direct dumpers (`cat`, `Get-Content`, `head`, `tail`, `more`, `less`, `bat`, `type`, `tac`,
  // `nl`, `strings`, `cut`, `sort`, `base64`, `xxd`, `od`, `hexdump`, `rev`, `uniq`)
  const valOpts = DUMPER_OPTS_BY_HEAD[head] ?? new Set();
  const isPsHead = head === 'get-content' || head === 'gc';
  let endOfOpts = false;
  for (let i = 0; i < args.length; i++) {
    const v = args[i].value;
    if (!endOfOpts && v === '--') {
      endOfOpts = true;
      continue;
    }
    // Skip output redirections (`> out`, `2>/dev/null`, `2>&1`) so output destinations are never treated as secret reads
    if (!args[i].quoted && /^(?:\d+|&|\*)?>>?$/.test(v)) {
      i++;
      continue;
    }
    if (!args[i].quoted && /^(?:\d+|&|\*)?>>?&(?:\d+|-)$/.test(v)) {
      continue;
    }
    if (!args[i].quoted && v === '<<<') {
      i++;
      continue;
    }
    if (!args[i].quoted && v.startsWith('<<<')) {
      continue;
    }
    if (/^(?:\d+|\{[A-Za-z_]\w*\})?<>?$/.test(v)) {
      if (i + 1 < args.length) out.push(args[++i].value);
      continue;
    }
    if (head === 'fc' && !endOfOpts && /^\/(?:[abclntuw]|lb\d*|\d+)$/i.test(v)) {
      if (v.toLowerCase() === '/lb') i++;
      continue;
    }
    if (!endOfOpts && v.startsWith('-') && !/^-(?:path|literalpath|file)[:=]/i.test(v)) {
      const key = isPsHead ? v.toLowerCase() : v;
      if (valOpts.has(key)) {
        i++;
      }
      continue;
    }
    if (
      (head === 'type' || head === 'fc') &&
      /[,;=\v\f\u0085\u00A0\u1680\u180E\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/.test(args[i].raw ?? v)
    ) {
      for (const part of splitCmdForHeaderToken(args[i], markerPrefix)) {
        if (part.value) out.push(part.value);
      }
      continue;
    }
    out.push(v);
  }
  return out;
}

function resolveTokenForRm(tokenValue, groups, markerPrefix = GROUP_MARKER_PREFIX, markerRe = GROUP_MARKER_RE) {
  let v = String(tokenValue ?? '').trim();
  if (v.includes(markerPrefix)) {
    v = v.replace(markerRe, (_, idStr) => groups[Number(idStr)]?.raw ?? '');
  }
  const attached = v.match(/^-(?:path|literalpath)[:=](.+)$/i);
  if (attached) v = attached[1];
  return v.trim().replace(/^["']|["']$/g, '');
}

function isDangerousRmTarget(tokenValue, groups = [], markerPrefix = GROUP_MARKER_PREFIX, markerRe = GROUP_MARKER_RE) {
  const clean = resolveTokenForRm(tokenValue, groups, markerPrefix, markerRe);
  if (!clean) return false;
  return /^(?:\/+|\/\*+|\\+(?:\.{1,2}[\\/]?|\*(?:\.\*)?)?|\/[a-z](?:\/\*?)?|\/mnt\/[a-z](?:\/\*?)?|\/root(?:\/\*?)?|\/(?:home|Users)(?:\/[^\\/]+)?(?:\/\*?)?|\/(?:mnt\/)?[a-z]\/Users(?:\/[^\\/]+)?(?:\/\*?)?|[A-Za-z]:[\\/](?:\*(?:\.\*)?)?|[A-Za-z]:[\\/]Users(?:[\\/][^\\/]+)?(?:[\\/](?:\*(?:\.\*)?)?)?|~[\\/]?(?:\*(?:\.\*)?)?|\$HOME[\\/]?(?:\*(?:\.\*)?)?|\$\{HOME(?:[:?+-][^}]*)?\}[\\/]?(?:\*(?:\.\*)?)?|\$env:USERPROFILE[\\/]?(?:\*(?:\.\*)?)?|%USERPROFILE%[\\/]?(?:\*(?:\.\*)?)?|\$PWD[\\/]?(?:\*(?:\.\*)?)?|\$\{PWD(?:[:?+-][^}]*)?\}[\\/]?(?:\*(?:\.\*)?)?|\$?\((?:pwd|Get-Location|gl)\)[\\/]?(?:\*(?:\.\*)?)?|`pwd`[\\/]?(?:\*(?:\.\*)?)?|\.{1,2}[\\/]?(?:\*(?:\.\*)?)?|\*(?:\.\*)?)$/i.test(
    clean,
  );
}

const FIND_NARROWING_TESTS = new Set([
  '-name',
  '-iname',
  '-path',
  '-ipath',
  '-wholename',
  '-iwholename',
  '-regex',
  '-iregex',
  '-newer',
  '-mtime',
  '-mmin',
  '-atime',
  '-ctime',
  '-size',
  '-empty',
  '-user',
  '-group',
]);

function stripRedirectionArgs(args) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const t = args[i];
    const v = t.value;
    const raw = t.raw ?? v;
    // Bash/POSIX heredoc tokens (`<<EOF`, `<<'E'`, `<<"E"`, `<<-'E'`, `<<''`, or `<<` + next token; excludes `<<<`)
    if (!/^["']/.test(raw) && /^(?:\d+|\{[A-Za-z_]\w*\})?<<(?!<)-?/.test(v)) {
      if (/^(?:\d+|\{[A-Za-z_]\w*\})?<<-?$/.test(raw)) {
        i++;
      }
      continue;
    }
    if (!t.quoted) {
      if (
        v === '<<<' ||
        /^(?:\d+|\{[A-Za-z_]\w*\})?<>?$/.test(v) ||
        /^(?:\d+|&|\*|\{[A-Za-z_]\w*\})?(?:>>?|>\|)$/.test(v)
      ) {
        i++;
        continue;
      }
      if (
        v.startsWith('<<<') ||
        /^(?:\d+|\{[A-Za-z_]\w*\})?<&(?:\d+|-)$/.test(v) ||
        /^(?:\d+|\{[A-Za-z_]\w*\})?<(?!<).+/.test(v) ||
        /^(?:\d+|&|\*|\{[A-Za-z_]\w*\})?>>?&(?:\d+|-)$/.test(v)
      ) {
        continue;
      }
    }
    out.push(t);
  }
  return out;
}

function isDestructiveFindCommand(args, groups, markerPrefix, markerRe) {
  const cleanArgs = stripRedirectionArgs(args);
  const paths = [];
  let idx = 0;
  while (idx < cleanArgs.length) {
    const v = cleanArgs[idx].value;
    if (v === '-H' || v === '-L' || v === '-P') {
      idx++;
      continue;
    }
    if (v.startsWith('-') || v === '!' || v === '(') break;
    paths.push(v);
    idx++;
  }
  const effectivePaths = paths.length > 0 ? paths : ['.'];
  if (!effectivePaths.some((p) => isDangerousRmTarget(p, groups, markerPrefix, markerRe))) {
    return false;
  }

  let hasNarrowingTest = false;
  let hasDelete = false;
  let hasExecRm = false;

  for (let i = idx; i < cleanArgs.length; i++) {
    const low = cleanArgs[i].value.toLowerCase();
    if (FIND_NARROWING_TESTS.has(low)) {
      const testVal = i + 1 < cleanArgs.length ? cleanArgs[i + 1].value : '';
      if (!isCatchAllWildcard(testVal)) {
        hasNarrowingTest = true;
      }
      i++;
      continue;
    }
    if (low === '-delete') {
      hasDelete = true;
      continue;
    }
    if (low === '-exec' || low === '-execdir' || low === '-ok' || low === '-okdir') {
      const execToks = [];
      let j = i + 1;
      while (j < cleanArgs.length && cleanArgs[j].value !== ';' && cleanArgs[j].value !== '+') {
        execToks.push(cleanArgs[j]);
        j++;
      }
      if (execToks.length > 0) {
        const u = unwrapCommandTokens(execToks, 'bash', markerPrefix);
        if (
          u.head &&
          RM_HEADS.has(u.head) &&
          hasRecursiveRmFlag(u.head, u.args) &&
          u.args.some((t) => t.value === '{}' || isDangerousRmTarget(t.value, groups, markerPrefix, markerRe))
        ) {
          hasExecRm = true;
        }
      }
      i = j;
    }
  }

  return !hasNarrowingTest && (hasDelete || hasExecRm);
}

function isPipeItemVar(tokenValue) {
  return /^\$(?:_|PSItem)(?:\.[A-Za-z_]\w*)?$/i.test(String(tokenValue ?? '').trim());
}

function expandCmdDeleteArgs(args, markerPrefix = GROUP_MARKER_PREFIX) {
  const expanded = [];
  for (const t of args) {
    const raw = t.raw ?? t.value;
    const parts =
      !t.value.includes(markerPrefix) &&
      /[,;=\v\f\u0085\u00A0\u1680\u180E\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/.test(raw)
        ? splitCmdForHeaderToken(t, markerPrefix)
        : [t];
    for (const p of parts) {
      const cleanVal = p.value.startsWith('(') && p.value.length > 1 ? p.value.slice(1) : p.value;
      if (cleanVal) {
        expanded.push(cleanVal === p.value ? p : { ...p, value: cleanVal });
      }
    }
  }
  return expanded;
}

function hasRecursiveRmFlag(head, args, markerPrefix = GROUP_MARKER_PREFIX) {
  const isCmdDelete = head === 'rd' || head === 'rmdir' || head === 'del' || head === 'erase';
  const isPosixRm = head === 'rm' || head === 'rmdir';
  const list = isCmdDelete ? expandCmdDeleteArgs(args, markerPrefix) : args;

  for (const t of list) {
    const v = t.value;
    const low = v.toLowerCase();
    if (low === '--recursive') return true;
    // Exact `-r` / `-R` or PowerShell `-Recurse` abbreviations (including `-Recurse:$true` / `-Recurse:1`, excluding `:$false`)
    if (/^-(?:r|re|rec|recu|recur|recurs|recurse)(?::(?:\$true|true|1))?$/i.test(v)) return true;
    // POSIX combined short flags (strictly `rm` short-option alphabet so `-Force` / `-ErrorAction` never match)
    if (isPosixRm && /^-[rfivdPI]*[rR][rfivdPI]*$/.test(v)) return true;
    // Windows cmd recursive switch `/s` (including combined `/s/q`, `/f/s/q`)
    if (isCmdDelete && /^\/[a-z]*(?:\/[a-z]+)*$/i.test(low) && /(?:^|\/)s(?:\/|$)/i.test(low)) return true;
  }
  return false;
}

function checkGitSegment(args, disabled, config) {
  const cleanArgs = stripRedirectionArgs(args);
  let i = 0;
  while (i < cleanArgs.length) {
    const v = cleanArgs[i].value;
    if (v === '--') {
      i++;
      break;
    }
    if (GIT_GLOBAL_OPTS_WITH_ARG.has(v)) {
      i += 2;
      continue;
    }
    if (v.startsWith('-')) {
      i++;
      continue;
    }
    break;
  }

  if (i >= cleanArgs.length) return null;
  const sub = cleanArgs[i].value.toLowerCase();
  const subArgs = cleanArgs.slice(i + 1);

  if (!disabled.has('git-worktree')) {
    if (sub === 'reset' || sub === 'clean') {
      return {
        rule: 'git-worktree',
        reason:
          'Destructive Git working-tree commands (stash/reset/checkout/switch -f/restore/clean) are blocked to protect uncommitted work. Use `git switch -c`, `git diff`, `git show`, or `git worktree add` instead.',
      };
    }
    if (sub === 'stash') {
      const firstSub = subArgs.find((t) => !t.value.startsWith('-'))?.value.toLowerCase();
      if (firstSub !== 'list' && firstSub !== 'show') {
        return {
          rule: 'git-worktree',
          reason:
            'Destructive Git working-tree commands (stash/reset/checkout/switch -f/restore/clean) are blocked to protect uncommitted work. Use `git switch -c`, `git diff`, `git show`, or `git worktree add` instead.',
        };
      }
    }
    if (sub === 'checkout') {
      const createsBranch = subArgs.some((t) => t.value === '-b' || t.value === '-B' || t.value === '--orphan');
      const hasForce = subArgs.some((t) => t.value === '--force' || /^-[a-zA-Z]*f[a-zA-Z]*$/.test(t.value));
      if (!createsBranch || hasForce) {
        return {
          rule: 'git-worktree',
          reason:
            'Destructive `git checkout` is blocked to protect uncommitted work. Use `git switch -c <branch>` for new branches, or `git diff`/`git show` to inspect revisions.',
        };
      }
    }
    if (sub === 'switch') {
      const discardsChanges = subArgs.some(
        (t) =>
          t.value === '--force' ||
          t.value === '--discard-changes' ||
          /^-[a-zA-Z]*f[a-zA-Z]*$/.test(t.value),
      );
      if (discardsChanges) {
        return {
          rule: 'git-worktree',
          reason:
            'Destructive `git switch --force` / `--discard-changes` is blocked to protect uncommitted work. Use `git switch` without `-f` or `git switch -c <branch>`.',
        };
      }
    }
    if (sub === 'restore') {
      const hasStaged = subArgs.some((t) => t.value === '--staged' || t.value === '-S');
      const hasWorktree = subArgs.some((t) => t.value === '--worktree' || t.value === '-W');
      if (!(hasStaged && !hasWorktree)) {
        return {
          rule: 'git-worktree',
          reason:
            'Working-tree `git restore` is blocked to protect uncommitted changes. Unstaging with `git restore --staged <file>` is allowed.',
        };
      }
    }
  }

  if (!disabled.has('git-force-push') && sub === 'push') {
    for (const t of subArgs) {
      const v = t.value;
      if (v === '--force') {
        return {
          rule: 'git-force-push',
          reason: 'Force push is blocked. Fetch and merge/rebase remote changes, then run a regular `git push`.',
        };
      }
      if (/^-[a-zA-Z]*f[a-zA-Z]*$/.test(v)) {
        return {
          rule: 'git-force-push',
          reason: 'Force push is blocked. Fetch and merge/rebase remote changes, then run a regular `git push`.',
        };
      }
      if ((v === '--force-with-lease' || v.startsWith('--force-with-lease=')) && !config.allowForceWithLease) {
        return {
          rule: 'git-force-push',
          reason:
            'Force push (`--force-with-lease`) is blocked. Enable `allowForceWithLease: true` in trusted config if your workflow permits it.',
        };
      }
      if (!v.startsWith('-') && v.startsWith('+') && v.length > 1) {
        return {
          rule: 'git-force-push',
          reason: 'Force push via `+refspec` is blocked. Run a regular `git push` instead.',
        };
      }
    }
  }

  return null;
}

function checkGitDiffNoIndexSecret(args, secretRegexes, allowReadPatterns) {
  const cleanArgs = stripRedirectionArgs(args);
  let i = 0;
  while (i < cleanArgs.length) {
    const v = cleanArgs[i].value;
    if (v === '--') {
      i++;
      break;
    }
    if (GIT_GLOBAL_OPTS_WITH_ARG.has(v)) {
      i += 2;
      continue;
    }
    if (v.startsWith('-')) {
      i++;
      continue;
    }
    break;
  }
  if (i >= cleanArgs.length || cleanArgs[i].value.toLowerCase() !== 'diff') return null;
  const subArgs = cleanArgs.slice(i + 1);
  let hasNoIndex = false;
  let endOfOpts = false;
  const paths = [];
  for (let j = 0; j < subArgs.length; j++) {
    const v = subArgs[j].value;
    if (!endOfOpts && v === '--') {
      endOfOpts = true;
      continue;
    }
    if (!endOfOpts && v === '--no-index') {
      hasNoIndex = true;
      continue;
    }
    if (!endOfOpts && v.startsWith('-')) continue;
    paths.push(v);
  }
  if (!hasNoIndex) return null;
  for (const p of paths) {
    if (isSecretToken(p, secretRegexes, allowReadPatterns)) {
      return {
        rule: 'secret-print',
        reason:
          'Diffing secret/credential files via `git diff --no-index` prints their contents to stdout. Avoid dumping secret files directly.',
      };
    }
  }
  return null;
}

function hasUtf8EncodingFlag(args) {
  for (let i = 0; i < args.length; i++) {
    const low = args[i].value.toLowerCase();
    if ((low === '-encoding' || low === '-enc') && i + 1 < args.length) {
      if (/^utf-?8/i.test(args[i + 1].value)) return true;
    } else if (/^-enc(?:oding)?[:=]utf-?8/i.test(args[i].value)) {
      return true;
    }
  }
  return false;
}

function extractMarkerIds(text, markerPrefix = GROUP_MARKER_PREFIX, markerRe = GROUP_MARKER_RE) {
  const ids = [];
  if (!text || !text.includes(markerPrefix)) return ids;
  for (const m of text.matchAll(markerRe)) {
    ids.push(Number(m[1]));
  }
  return ids;
}

function hasUpstreamGetContentWithoutUtf8(prevSegment, groups, markerPrefix, markerRe) {
  const prevUnwrapped = unwrapCommandTokens(prevSegment.tokens, 'powershell', markerPrefix);
  if (prevUnwrapped.head === 'get-content' || prevUnwrapped.head === 'gc') {
    return !hasUtf8EncodingFlag(prevUnwrapped.args);
  }
  for (const gid of extractMarkerIds(prevSegment.raw, markerPrefix, markerRe)) {
    const grp = groups[gid];
    if (!grp || !grp.buf.trim()) continue;
    for (const innerSeg of tokenizeFrameSegments(grp.buf, 'powershell', grp.heredocs)) {
      const inner = unwrapCommandTokens(innerSeg.tokens, 'powershell', markerPrefix);
      if ((inner.head === 'get-content' || inner.head === 'gc') && !hasUtf8EncodingFlag(inner.args)) {
        return true;
      }
    }
  }
  return false;
}

function checkPowerShellEncodingSegment(head, headRaw, args, prevSegment, groups, markerPrefix, markerRe) {
  if (/(?:^|[\\/])sc\.exe$/i.test(headRaw)) return null;

  if (PS_WRITE_HEADS.has(head)) {
    if (!hasUtf8EncodingFlag(args)) {
      return {
        rule: 'ps-encoding',
        reason:
          'PowerShell Set-Content/Add-Content/Out-File without `-Encoding utf8` corrupts non-ASCII files on Windows PowerShell 5.1. Add `-Encoding utf8` or use a dedicated file tool.',
      };
    }

    if (
      prevSegment &&
      prevSegment.nextOp === '|' &&
      hasUpstreamGetContentWithoutUtf8(prevSegment, groups, markerPrefix, markerRe)
    ) {
      return {
        rule: 'ps-encoding',
        reason:
          'Piping `Get-Content` into a write cmdlet without `-Encoding utf8` on both sides corrupts UTF-8 text on Windows PowerShell 5.1.',
      };
    }
  }

  return null;
}

/**
 * Linear O(N) check for PowerShell `>` / `>>` redirection to a non-null file target.
 */
function hasNonNullPowerShellRedirect(unquotedRaw) {
  const s = String(unquotedRaw ?? '');
  for (let i = 0; i < s.length; i++) {
    if (s[i] !== '>') continue;
    const prev = i > 0 ? s[i - 1] : '';
    if (/[0-9*&>=-]/.test(prev)) continue;
    let j = i + 1;
    if (s[j] === '>') j++;
    while (j < s.length && (s[j] === ' ' || s[j] === '\t')) j++;
    if (j >= s.length) continue;
    const rest = s.slice(j);
    if (/^\$null(?:\s|$|[;|&)])/i.test(rest) || /^&\d/.test(rest)) {
      i = j;
      continue;
    }
    return true;
  }
  return false;
}

function isCatchAllWildcard(pattern) {
  const clean = String(pattern ?? '').trim().replace(/^["']|["']$/g, '');
  return /^(?:\*+(?:\.\*+)?|\.\*)$/.test(clean);
}

/**
 * Inspect a `Get-ChildItem`/`ls`/`dir` command to extract:
 * - `targets`: explicit path arguments (skipping option values like `-Exclude .git`)
 * - `hasNarrowingFilter`: true if a non-catch-all `-Include` / `-Filter` narrows the listing
 *   (e.g. `Get-ChildItem -Recurse -Include bin,obj`)
 * - `hasRecurse`: true if `-Recurse` / `-r` is present on the listing command itself
 */
function inspectListDirArgs(args) {
  const targets = [];
  let hasNarrowingFilter = false;
  let hasRecurse = false;

  for (let i = 0; i < args.length; i++) {
    const v = args[i].value;
    const low = v.toLowerCase();
    if (/^-(?:r|re|rec|recu|recur|recurs|recurse)(?::(?:\$true|true|1))?$/i.test(v)) {
      hasRecurse = true;
      continue;
    }
    if (low === '-path' || low === '-literalpath') {
      if (i + 1 < args.length) targets.push(args[++i].value);
      continue;
    }
    if (/^-(?:path|literalpath)[:=](.+)$/i.test(v)) {
      targets.push(v.replace(/^-(?:path|literalpath)[:=]/i, ''));
      continue;
    }
    if (low === '-include' || low === '-filter') {
      if (i + 1 < args.length) {
        const filterVal = args[++i].value;
        if (filterVal && !isCatchAllWildcard(filterVal)) {
          hasNarrowingFilter = true;
        }
      }
      continue;
    }
    if (/^-(?:include|filter)[:=](.+)$/i.test(v)) {
      const filterVal = v.replace(/^-(?:include|filter)[:=]/i, '');
      if (filterVal && !isCatchAllWildcard(filterVal)) {
        hasNarrowingFilter = true;
      }
      continue;
    }
    if (LIST_DIR_NON_NARROWING_OPTS_WITH_ARG.has(low)) {
      i++;
      continue;
    }
    if (v.startsWith('-')) continue;
    targets.push(v);
  }
  return { targets, hasNarrowingFilter, hasRecurse };
}

function segmentMentionsProtectedProcess(seg, prevUnwrapped, protectedRegex, groups, markerPrefix, markerRe) {
  if (!protectedRegex) return false;
  if (prevUnwrapped.args.some((t) => protectedRegex.test(t.value))) return true;
  for (const gid of extractMarkerIds(seg.raw, markerPrefix, markerRe)) {
    const grp = groups[gid];
    if (grp && protectedRegex.test(grp.buf)) return true;
  }
  return false;
}

function isNarrowingWhereSegment(seg, prevUnwrapped, groups, markerPrefix, markerRe) {
  if (!['where-object', 'where', '?'].includes(prevUnwrapped.head)) return false;
  const parts = prevUnwrapped.args.map((t) => t.value);
  for (const gid of extractMarkerIds(seg.raw, markerPrefix, markerRe)) {
    const grp = groups[gid];
    if (grp) parts.push(grp.buf);
  }
  const text = parts.join(' ').trim();
  if (!text) return false;
  // Tautologies like `{ $true }`, `{ 1 }`, `{ $_ }` do NOT narrow
  if (/^\$?(?:true|1|_)$/i.test(text)) return false;
  // Pure negation/exclusion filters (e.g. `{ $_.Name -ne '.git' }`) still delete almost everything
  const hasPositiveFilter =
    /(?:-(?:c|i)?(?:eq|like|match|in|contains|gt|lt|ge|le)\b|\.(?:EndsWith|StartsWith|Contains)\s*\(|==)/i.test(
      text,
    );
  if (!hasPositiveFilter) return false;
  // Catch-all wildcards like `-like '*'` or `-match '.*'` do not meaningfully narrow
  if (/-(?:c|i)?like\s+['"]?\*(?:\.\*)?['"]?(?:\s|$)|-(?:c|i)?match\s+['"]?\.\*['"]?(?:\s|$)/i.test(text)) {
    return false;
  }
  return true;
}

/**
 * Walk backwards across piped segments, skipping passthrough filter cmdlets (`Where-Object`,
 * `Sort-Object`, `Select-Object`, `Tee-Object`) and Unix process filters (`grep`, `awk`, `sed`,
 * `cut`) to detect upstream directory listings or protected process streams.
 */
function getUpstreamPipeContext(segments, idx, shell, protectedRegex, groups, markerPrefix, markerRe) {
  const ctx = {};
  let cursor = idx - 1;
  let sawProtectedFilter = false;
  let sawNarrowingWhere = false;
  let brokeRmChain = false;

  while (cursor >= 0 && segments[cursor].nextOp === '|') {
    const seg = segments[cursor];
    const prev = unwrapCommandTokens(seg.tokens, shell, markerPrefix);
    if (!brokeRmChain && prev.head && LIST_DIR_HEADS.has(prev.head)) {
      const { targets, hasNarrowingFilter, hasRecurse } = inspectListDirArgs(prev.args);
      if (
        !hasNarrowingFilter &&
        !sawNarrowingWhere &&
        (targets.length === 0 || targets.some((t) => isDangerousRmTarget(t, groups, markerPrefix, markerRe)))
      ) {
        ctx.dangerousRmPipe = true;
        if (hasRecurse) ctx.dangerousRmPipeRecursive = true;
      }
      if (!protectedRegex) break;
      brokeRmChain = true;
    }
    if (protectedRegex && prev.head && PROC_LOOKUP_HEADS.has(prev.head)) {
      if (prev.args.some((t) => protectedRegex.test(t.value)) || sawProtectedFilter) {
        ctx.protectedProcessPipe = true;
      }
      break;
    }
    if (prev.head && PIPE_PASSTHROUGH_HEADS.has(prev.head)) {
      if (isNarrowingWhereSegment(seg, prev, groups, markerPrefix, markerRe)) {
        sawNarrowingWhere = true;
      }
      if (segmentMentionsProtectedProcess(seg, prev, protectedRegex, groups, markerPrefix, markerRe)) {
        sawProtectedFilter = true;
      }
      cursor--;
      continue;
    }
    if (protectedRegex && prev.head && PROC_PIPE_FILTER_HEADS.has(prev.head)) {
      brokeRmChain = true;
      if (segmentMentionsProtectedProcess(seg, prev, protectedRegex, groups, markerPrefix, markerRe)) {
        sawProtectedFilter = true;
      }
      cursor--;
      continue;
    }
    break;
  }
  return ctx.dangerousRmPipe || ctx.protectedProcessPipe ? ctx : null;
}

/**
 * Memoized iterative O(N) inspection of inline groups passed as arguments to a kill command
 * (e.g. `kill -9 $(pgrep node)`, `Stop-Process -Id (Get-Process node).Id`,
 * `kill $(ps aux | grep node | awk '{print $2}')`).
 * Each group id is tokenized and checked at most once per evaluation pass, preventing O(N^2)
 * blowup on deeply nested `kill $(kill $(...))`.
 */
function groupTargetsProtectedProcess(
  rootGids,
  groups,
  shell,
  protectedRegex,
  markerPrefix,
  markerRe,
  memo,
) {
  if (!protectedRegex || rootGids.length === 0) return false;

  const evalSingleGroup = (startGid) => {
    if (memo.has(startGid)) return memo.get(startGid);

    // Iterative post-order DFS (zero recursion, strict O(N) across entire command)
    const stack = [{ gid: startGid, expanded: false, directHit: false, childIds: [] }];
    const inProgress = new Set();

    while (stack.length > 0) {
      const top = stack[stack.length - 1];
      if (memo.has(top.gid)) {
        stack.pop();
        continue;
      }
      if (!top.expanded) {
        top.expanded = true;
        inProgress.add(top.gid);
        const grp = groups[top.gid];
        if (!grp || !grp.buf.trim()) {
          memo.set(top.gid, false);
          inProgress.delete(top.gid);
          stack.pop();
          continue;
        }
        const innerSegs = tokenizeFrameSegments(grp.buf, shell, grp.heredocs);
        let sawProcLookup = false;
        let sawProtectedMention = false;
        const childIds = [];

        for (const s of innerSegs) {
          const u = unwrapCommandTokens(s.tokens, shell, markerPrefix);
          if (u.head && PROC_LOOKUP_HEADS.has(u.head)) {
            sawProcLookup = true;
            if (u.args.some((t) => protectedRegex.test(t.value))) {
              top.directHit = true;
              break;
            }
          } else if (u.head && PROC_PIPE_FILTER_HEADS.has(u.head)) {
            if (segmentMentionsProtectedProcess(s, u, protectedRegex, groups, markerPrefix, markerRe)) {
              sawProtectedMention = true;
            }
          }
          for (const cid of extractMarkerIds(s.raw, markerPrefix, markerRe)) {
            childIds.push(cid);
          }
        }
        if (top.directHit || (sawProcLookup && sawProtectedMention)) {
          memo.set(top.gid, true);
          inProgress.delete(top.gid);
          stack.pop();
          continue;
        }
        top.childIds = childIds;
        for (const cid of childIds) {
          if (!memo.has(cid) && !inProgress.has(cid)) {
            stack.push({ gid: cid, expanded: false, directHit: false, childIds: [] });
          }
        }
      } else {
        const result = top.childIds.some((cid) => memo.get(cid) === true);
        memo.set(top.gid, result);
        inProgress.delete(top.gid);
        stack.pop();
      }
    }

    return memo.get(startGid) === true;
  };

  for (const gid of rootGids) {
    if (evalSingleGroup(gid)) return true;
  }
  return false;
}

/**
 * Legacy helper retained for compatibility with programmatic callers.
 */
export function stripQuotedData(cmd, shell = 'bash') {
  const segs = splitSegments(cmd, shell);
  return segs.map((s) => s.unquotedRaw).join(' ; ');
}

const MAX_NESTED_SHELL_DEPTH = 16;

function pipeCtxKey(ctx) {
  if (!ctx) return '000';
  return `${ctx.dangerousRmPipe ? 1 : 0}${ctx.dangerousRmPipeRecursive ? 1 : 0}${ctx.protectedProcessPipe ? 1 : 0}`;
}

function decodePrintfEscapes(str, { isEcho = false } = {}) {
  const s = String(str ?? '');
  let out = '';
  let stopped = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch !== '\\' || i + 1 >= s.length) {
      out += ch;
      continue;
    }
    const next = s[i + 1];
    if (next === 'c') {
      stopped = true;
      break;
    }
    if (next === '\\') {
      out += '\\';
      i++;
    } else if (next === 'n') {
      out += '\n';
      i++;
    } else if (next === 'r') {
      out += '\r';
      i++;
    } else if (next === 't') {
      out += '\t';
      i++;
    } else if (next === 'v') {
      out += '\v';
      i++;
    } else if (next === 'f') {
      out += '\f';
      i++;
    } else if (next === 'b') {
      out += '\b';
      i++;
    } else if (next === 'a') {
      out += '\x07';
      i++;
    } else if (next === 'e' || next === 'E') {
      out += '\x1b';
      i++;
    } else if (next === '"' || next === "'") {
      out += next;
      i++;
    } else if (next === 'x') {
      const m = s.slice(i + 2).match(/^[0-9a-fA-F]{1,2}/);
      if (m) {
        out += String.fromCharCode(parseInt(m[0], 16));
        i += 1 + m[0].length;
      } else {
        out += '\\x';
        i++;
      }
    } else if (next === 'u') {
      const m = s.slice(i + 2).match(/^[0-9a-fA-F]{1,4}/);
      if (m) {
        out += String.fromCharCode(parseInt(m[0], 16));
        i += 1 + m[0].length;
      } else {
        out += '\\u';
        i++;
      }
    } else if (isEcho && next === '0') {
      const m = s.slice(i + 2).match(/^[0-7]{0,3}/);
      const oct = m && m[0].length > 0 ? m[0] : '0';
      out += String.fromCharCode(parseInt(oct, 8) & 0xff);
      i += 1 + (m ? m[0].length : 0);
    } else if (!isEcho && /[0-7]/.test(next)) {
      const m = s.slice(i + 1).match(/^[0-7]{1,3}/);
      out += String.fromCharCode(parseInt(m[0], 8) & 0xff);
      i += m[0].length;
    } else {
      out += ch + next;
      i++;
    }
  }
  return { text: out, stopped };
}

function decodePipedEchoOrPrintf(head, args) {
  if (!args || args.length === 0) return null;

  if (head === 'printf') {
    let i = 0;
    while (i < args.length) {
      const v = args[i].value;
      if (v === '--') {
        i++;
        break;
      }
      if (v === '-v' || v.startsWith('-v')) {
        // `printf -v var ...` assigns to a shell variable rather than writing to stdout
        return null;
      }
      if (v.startsWith('-')) {
        i++;
        continue;
      }
      break;
    }
    if (i >= args.length) return null;
    const fmt = args[i].value;
    const fmtArgs = args.slice(i + 1).map((t) => t.value);
    if (fmtArgs.length === 0) {
      return decodePrintfEscapes(fmt).text;
    }

    // Strict O(N) format specifier scanner: compile format string ONCE so repeated passes stay O(L + K)
    const parseFormatSpec = (s, start) => {
      if (s[start] !== '%') return null;
      if (s[start + 1] === '%') return { end: start + 2, isLiteralPercent: true, stars: 0, conv: '%' };
      let k = start + 1;
      let stars = 0;
      while (k < s.length && (s[k] === '-' || s[k] === '+' || s[k] === '#' || s[k] === ' ' || s[k] === '0')) k++;
      if (s[k] === '*') {
        stars++;
        k++;
      } else {
        while (k < s.length && s[k] >= '0' && s[k] <= '9') k++;
      }
      if (s[k] === '.') {
        k++;
        if (s[k] === '*') {
          stars++;
          k++;
        } else {
          while (k < s.length && s[k] >= '0' && s[k] <= '9') k++;
        }
      }
      if (k < s.length && ((s[k] >= 'a' && s[k] <= 'z') || (s[k] >= 'A' && s[k] <= 'Z'))) {
        return { end: k + 1, isLiteralPercent: false, stars, conv: s[k] };
      }
      return null;
    };

    const fmtOps = [];
    let compileCursor = 0;
    while (compileCursor < fmt.length) {
      const pct = fmt.indexOf('%', compileCursor);
      if (pct === -1) {
        const tail = decodePrintfEscapes(fmt.slice(compileCursor));
        if (tail.text || tail.stopped) fmtOps.push({ type: 'lit', text: tail.text, stopped: tail.stopped });
        break;
      }
      if (pct > compileCursor) {
        const lit = decodePrintfEscapes(fmt.slice(compileCursor, pct));
        if (lit.text || lit.stopped) fmtOps.push({ type: 'lit', text: lit.text, stopped: lit.stopped });
        if (lit.stopped) break;
      }
      const spec = parseFormatSpec(fmt, pct);
      if (!spec) {
        fmtOps.push({ type: 'lit', text: '%', stopped: false });
        compileCursor = pct + 1;
        continue;
      }
      if (spec.isLiteralPercent) {
        fmtOps.push({ type: 'lit', text: '%', stopped: false });
      } else {
        fmtOps.push({ type: 'spec', stars: spec.stars, conv: spec.conv });
      }
      compileCursor = spec.end;
    }

    const MAX_PRINTF_OUTPUT = 262144;
    const MAX_PRINTF_STEPS = 65536;
    const chunks = [];
    let outLen = 0;
    let steps = 0;
    let argIdx = 0;
    const maxPasses = Math.max(1, fmtArgs.length);
    for (let pass = 0; pass < maxPasses && outLen < MAX_PRINTF_OUTPUT && steps < MAX_PRINTF_STEPS; pass++) {
      const startArgIdx = argIdx;
      let halted = false;
      for (let oi = 0; oi < fmtOps.length && outLen < MAX_PRINTF_OUTPUT && steps < MAX_PRINTF_STEPS; oi++) {
        steps++;
        const op = fmtOps[oi];
        if (op.type === 'lit') {
          if (op.text) {
            chunks.push(op.text);
            outLen += op.text.length;
          }
          if (op.stopped) {
            halted = true;
            break;
          }
        } else {
          argIdx += op.stars;
          const val = argIdx < fmtArgs.length ? fmtArgs[argIdx++] : '';
          if (op.conv === 'b') {
            const dec = decodePrintfEscapes(val);
            chunks.push(dec.text);
            outLen += dec.text.length;
            if (dec.stopped) {
              halted = true;
              break;
            }
          } else {
            chunks.push(val);
            outLen += val.length;
          }
        }
      }
      if (halted || argIdx <= startArgIdx || argIdx >= fmtArgs.length) break;
    }
    return chunks.join('');
  }

  if (head === 'echo') {
    let interpretEscapes = false;
    let i = 0;
    while (i < args.length && /^-[eEn]+$/.test(args[i].value)) {
      for (const flag of args[i].value.slice(1)) {
        if (flag === 'e') interpretEscapes = true;
        else if (flag === 'E') interpretEscapes = false;
      }
      i++;
    }
    const text = args.slice(i).map((t) => t.value).join(' ');
    if (!text) return null;
    return interpretEscapes ? decodePrintfEscapes(text, { isEcho: true }).text : text;
  }

  const textArgs = args.filter((t) => !t.value.startsWith('-'));
  return textArgs.length > 0 ? textArgs.map((t) => t.value).join(' ') : null;
}

function unescapeCmdCaretsOutsideQuotes(str) {
  let out = '';
  let inDquote = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === '"') {
      inDquote = !inDquote;
      out += ch;
    } else if (!inDquote && ch === '^' && i + 1 < str.length) {
      out += str[++i];
    } else {
      out += ch;
    }
  }
  return out;
}

function pushCmdForFInner(results, rawInner) {
  const inner = rawInner.trim();
  if (!inner) return;
  if (inner.length >= 2 && inner.startsWith('"') && inner.endsWith('"')) {
    const stripped = inner.slice(1, -1).trim();
    const hasInnerQuote = inner.indexOf('"', 1) < inner.length - 1;
    if (hasInnerQuote) {
      results.push({ command: inner, shell: 'cmd' });
    }
    if (stripped) {
      results.push({ command: stripped, shell: 'cmd' });
    }
    return;
  }
  results.push({ command: inner, shell: 'cmd' });
}

function extractCmdForFCommands(seg, shell, groups, markerPrefix, markerSuffix) {
  if (shell !== 'cmd' || seg.tokens.length === 0) return [];
  const hasPotentialFor = seg.tokens.some(
    (t) =>
      /(?:^|[,;=])@*for(?:$|[,;=])/i.test(t.value) ||
      /(?:^|[,;=])@*for(?:$|[,;=])/i.test(t.raw ?? ''),
  );
  if (!hasPotentialFor) return [];

  const flatTokens = [];
  for (const t of seg.tokens) {
    const parts = splitCmdForHeaderToken(t, markerPrefix);
    for (const p of parts) flatTokens.push(p);
  }
  if (flatTokens.length < 4) return [];

  const results = [];
  for (let start = 0; start < flatTokens.length; start++) {
    const tok = flatTokens[start].value.replace(/^@+/, '').toLowerCase();
    if (tok !== 'for') continue;

    let hasSlashF = false;
    let inIdx = -1;
    let stopIdx = flatTokens.length - 1;
    for (let i = start + 1; i < flatTokens.length; i++) {
      const low = flatTokens[i].value.toLowerCase();
      if (low === 'do') {
        stopIdx = i;
        break;
      }
      if (low === '/f') hasSlashF = true;
      if (low === 'in') {
        inIdx = i;
        stopIdx = i;
        break;
      }
    }
    if (!hasSlashF || inIdx === -1 || inIdx + 1 >= flatTokens.length) {
      // No valid `for /f ... in (...)` exists inside `[start + 1 .. stopIdx]`; jump in O(N)
      start = stopIdx;
      continue;
    }

    const setTok = flatTokens[inIdx + 1].value;
    if (!setTok.startsWith(markerPrefix) || !setTok.endsWith(markerSuffix)) {
      start = inIdx;
      continue;
    }
    const gid = Number(setTok.slice(markerPrefix.length, setTok.length - markerSuffix.length));
    const grp = groups[gid];
    if (grp) {
      // Outer `cmd` unescapes one layer of unquoted `^` before recognizing `'...'` / `` `...` ``.
      // Inspect BOTH `'...'` and `` `...` `` regardless of option strings so tricky options like
      // `"delims=usebackq"` or `"usebackqtokens=*"` can never trick quote-mode detection.
      const unescaped = unescapeCmdCaretsOutsideQuotes(grp.buf).trim();
      if (
        unescaped.length >= 2 &&
        ((unescaped.startsWith("'") && unescaped.endsWith("'")) ||
          (unescaped.startsWith('`') && unescaped.endsWith('`')))
      ) {
        pushCmdForFInner(results, unescaped.slice(1, -1));
      }
    }
    start = inIdx + 1;
  }
  return results;
}

function extractCmdForFReadFiles(seg, shell, groups, markerPrefix, markerSuffix) {
  if (shell !== 'cmd' || seg.tokens.length === 0) return [];
  const hasPotentialFor = seg.tokens.some(
    (t) =>
      /(?:^|[,;=])@*for(?:$|[,;=])/i.test(t.value) ||
      /(?:^|[,;=])@*for(?:$|[,;=])/i.test(t.raw ?? ''),
  );
  if (!hasPotentialFor) return [];

  const flatTokens = [];
  for (const t of seg.tokens) {
    const parts = splitCmdForHeaderToken(t, markerPrefix);
    for (const p of parts) flatTokens.push(p);
  }
  if (flatTokens.length < 4) return [];

  const files = [];
  for (let start = 0; start < flatTokens.length; start++) {
    const tok = flatTokens[start].value.replace(/^@+/, '').toLowerCase();
    if (tok !== 'for') continue;

    let hasSlashF = false;
    let hasUsebackq = false;
    let inIdx = -1;
    let stopIdx = flatTokens.length - 1;
    for (let i = start + 1; i < flatTokens.length; i++) {
      const low = flatTokens[i].value.toLowerCase();
      if (low === 'do') {
        stopIdx = i;
        break;
      }
      if (low === '/f') hasSlashF = true;
      if (low.includes('usebackq')) hasUsebackq = true;
      if (low === 'in') {
        inIdx = i;
        stopIdx = i;
        break;
      }
    }
    if (!hasSlashF || inIdx === -1 || inIdx + 1 >= flatTokens.length) {
      start = stopIdx;
      continue;
    }

    const setTok = flatTokens[inIdx + 1].value;
    if (!setTok.startsWith(markerPrefix) || !setTok.endsWith(markerSuffix)) {
      start = inIdx;
      continue;
    }
    const gid = Number(setTok.slice(markerPrefix.length, setTok.length - markerSuffix.length));
    const grp = groups[gid];
    if (grp) {
      const unescaped = unescapeCmdCaretsOutsideQuotes(grp.buf).trim();
      const isCmdSet =
        unescaped.length >= 2 &&
        ((unescaped.startsWith("'") && unescaped.endsWith("'")) ||
          (unescaped.startsWith('`') && unescaped.endsWith('`')));
      if (!isCmdSet && unescaped) {
        // Without `usebackq`, `"..."` in `for /f ... in ("...")` is a literal string, not a filename.
        // With `usebackq`, `"..."` is a filename; unquoted tokens (including `,`/`;`/`=` lists like `in (.env,x)`) are filenames in both modes.
        const innerSegs = tokenizeFrameSegments(unescaped, 'cmd', [], {});
        for (const iseg of innerSegs) {
          for (const itok of iseg.tokens) {
            const parts = splitCmdForHeaderToken(itok, markerPrefix);
            for (const pt of parts) {
              const isQuotedStr = (pt.raw ?? '').startsWith('"');
              if (isQuotedStr && !hasUsebackq) continue;
              if (pt.value) files.push(pt.value);
            }
          }
        }
      }
    }
    start = inIdx + 1;
  }
  return files;
}

/**
 * Return true only when a cmd `for /f ... in (<secret>) do ...` loop suppresses echo (`@set`),
 * assigns cleanly without printing, and is not followed in the same frame by an echo/print segment.
 */
function isSafeCmdForFSetOnly(seg, segments, idx, head, args, markerPrefix) {
  if (head !== 'set') return false;
  // `@set VAR=VAL` assigns silently; bare `@set`, `@set VAR`, `@set /p`, and `@set /a` print to stdout
  const isSilentSetArgs = (setArgs) =>
    setArgs.some((t) => t.value.includes('=')) &&
    !setArgs.some((t) => /^\/[pa](?:$|:)/i.test(t.value.trim()));
  if (!isSilentSetArgs(args)) return false;
  let sawAtSet = false;
  let afterDo = false;
  let checkedNext = false;
  for (const t of seg.tokens) {
    for (const pt of splitCmdForHeaderToken(t, markerPrefix)) {
      const low = pt.value.toLowerCase();
      if (!afterDo) {
        if (low === 'do') afterDo = true;
        continue;
      }
      const raw = pt.raw ?? pt.value;
      if (/^@+set$/i.test(raw) || /^@+set$/i.test(pt.value)) {
        sawAtSet = true;
      }
      checkedNext = true;
      break;
    }
    if (checkedNext) break;
  }
  if (!sawAtSet) return false;
  for (let k = idx + 1; k < segments.length; k++) {
    const nextU = unwrapCommandTokens(segments[k].tokens, 'cmd', markerPrefix);
    if (!nextU.head) continue;
    if (OUTPUT_ECHO_HEADS.has(nextU.head) || PRINT_HEADS.has(nextU.head)) {
      return false;
    }
    if (nextU.head === 'set' && !isSilentSetArgs(nextU.args)) {
      return false;
    }
  }
  return true;
}

/**
 * Evaluate a single parsed shell string for built-in rules (Pass 1), trusted user rules (Pass 2),
 * or untrusted project rules (Pass 3).
 * Within a single command string, arbitrarily deep `(...)` / `$(...)` / `{...}` / heredoc nesting
 * is processed iteratively in O(N).
 */
function evaluateCommandPass(
  rawCommand,
  shell,
  config,
  disabled,
  secretRegexes,
  customCommandRules,
  protectedRegex,
  depth,
  passMode,
  parseOptions = {},
  altBudget = null,
  seenAltKeys = null,
) {
  if (depth > MAX_NESTED_SHELL_DEPTH) {
    return {
      rule: 'nested-shell-depth',
      reason: `Nested shell invocation exceeded the maximum inspection depth (${MAX_NESTED_SHELL_DEPTH}) and was blocked for safety.`,
    };
  }
  const raw = String(rawCommand ?? '');
  if (!raw.trim()) return null;

  const budget =
    altBudget ?? {
      used: 0,
      chars: 0,
      maxChars: Math.max(32768, raw.length * 16),
      totalEvals: 0,
      totalChars: 0,
      maxTotalChars: Math.max(131072, raw.length * 24),
      allowedCache: new Set(),
    };
  const altKeyOf = (opts) =>
    `${opts.posixShell ? 1 : 0}:${opts.posixParamQuotes ? 1 : 0}:${opts.posixCrLfContinue ? 1 : 0}:${opts.stripCr ? 1 : 0}:${opts.extglobBang ? 1 : 0}:${opts.psMidHashMode ?? 'exact'}:${opts.psHereStringMode ?? 'exact'}:${opts.psStopParseMode ?? 'exact'}:${opts.psBacktickNlMode ?? 'exact'}:${opts.skipPsEncoding ? 1 : 0}`;
  const curAltKey = altKeyOf(parseOptions);
  const cacheKey =
    depth > 0 ? `${passMode}\0${shell}\0${curAltKey}\0${disabled.has('secret-print') ? 1 : 0}\0${raw}` : '';
  if (depth > 0 && budget.allowedCache.has(cacheKey)) return null;

  budget.totalEvals++;
  budget.totalChars += raw.length;
  if (budget.totalEvals > MAX_TOTAL_EVAL_PASSES || budget.totalChars > budget.maxTotalChars) {
    return {
      rule: 'nested-shell-depth',
      reason: 'Shell parser evaluation budget exceeded due to deeply nested or ambiguous constructs; command blocked for safety.',
    };
  }

  const seenKeys = seenAltKeys ?? new Set([curAltKey]);

  const {
    rootBuf,
    rootHeredocs,
    groups,
    markerPrefix,
    markerSuffix,
    markerRe,
    depthExceeded,
    parseBudgetExceeded,
    ambiguities,
  } = parseShellStructure(raw, shell, parseOptions);
  if (depthExceeded || parseBudgetExceeded) {
    return {
      rule: 'nested-shell-depth',
      reason:
        parseBudgetExceeded
          ? 'Shell parser reparse budget exceeded due to ambiguous nested constructs; command blocked for safety.'
          : 'Command substitution nesting exceeded the maximum safe inspection depth and was blocked for safety.',
    };
  }

  const effectiveDisabled = parseOptions.skipPsEncoding ? new Set([...disabled, 'ps-encoding']) : disabled;
  const workQueue = [
    {
      buf: rootBuf,
      heredocs: rootHeredocs,
      kind: 'top',
      disabledSet: effectiveDisabled,
      pipeContext: null,
    },
  ];
  const queuedGroupModes = new Set();
  const seenLeafKeys = new Set();
  const protectedGroupMemo = new Map();

  const enqueueGroup = (gid, parentDisabled, pipeCtx, segAllowsAssignCapture = true) => {
    const grp = groups[gid];
    if (!grp) return;
    if (!grp.buf.trim() && grp.heredocs.length === 0) return;

    const relaxSecret = grp.isAssignmentRhs && segAllowsAssignCapture;
    const effectivePipe = grp.kind === 'block' ? pipeCtx : null;
    const modeKey = `${gid}:${relaxSecret ? 1 : 0}:${pipeCtxKey(effectivePipe)}`;
    if (queuedGroupModes.has(modeKey)) return;
    queuedGroupModes.add(modeKey);

    if (grp.heredocs.length === 0 && !grp.buf.includes(markerPrefix)) {
      const leafKey = `${grp.kind}:${relaxSecret ? 1 : 0}:${pipeCtxKey(effectivePipe)}:${grp.buf}`;
      if (seenLeafKeys.has(leafKey)) return;
      seenLeafKeys.add(leafKey);
    }

    const grpDisabled = relaxSecret ? new Set([...parentDisabled, 'secret-print']) : parentDisabled;
    workQueue.push({
      buf: grp.buf,
      heredocs: grp.heredocs,
      kind: grp.kind,
      disabledSet: grpDisabled,
      pipeContext: effectivePipe,
    });
  };

  for (let qIdx = 0; qIdx < workQueue.length; qIdx++) {
    const item = workQueue[qIdx];

    // Bash array literals `arr=(...)` and confirmed arithmetic `$((...))` / `$[...]` do not execute
    // their bare tokens as commands, but any nested `$(...)` / `` `...` `` markers MUST still be checked!
    if (item.kind === 'array' || item.kind === 'arith') {
      for (const gid of extractMarkerIds(item.buf, markerPrefix, markerRe)) {
        enqueueGroup(gid, item.disabledSet, null);
      }
      continue;
    }

    // Fast-path for pure wrapper chains (`{{{{...}}}}`, `((((...))))`): skip tokenization when a frame
    // holds only a single child marker with optional surrounding whitespace.
    if (item.heredocs.length === 0) {
      const trimmedBuf = item.buf.trim();
      if (trimmedBuf.startsWith(markerPrefix) && trimmedBuf.endsWith(markerSuffix)) {
        const mid = trimmedBuf.slice(markerPrefix.length, trimmedBuf.length - markerSuffix.length);
        if (/^\d+$/.test(mid)) {
          enqueueGroup(Number(mid), item.disabledSet, item.pipeContext);
          continue;
        }
      }
    }

    const segments = tokenizeFrameSegments(item.buf, shell, item.heredocs, parseOptions);
    const ps = shell === 'powershell';

    for (let idx = 0; idx < segments.length; idx++) {
      const seg = segments[idx];
      const prevSeg = idx > 0 ? segments[idx - 1] : null;
      const { head, headRaw, args, inputRedirTargets, isAssignment } = unwrapCommandTokens(
        seg.tokens,
        shell,
        markerPrefix,
      );

      if (passMode === 'builtin') {
        // 1. Git rules
        if (head === 'git') {
          const gitHit = checkGitSegment(args, item.disabledSet, config);
          if (gitHit) return gitHit;
        }

        // 2. Destructive recursive delete (direct, `find -delete`/`-exec rm`, piped, upstream `-Recurse`, or piped ForEach-Object)
        if (!item.disabledSet.has('destructive-rm') && head === 'find') {
          if (isDestructiveFindCommand(args, groups, markerPrefix, markerRe)) {
            return {
              rule: 'destructive-rm',
              reason:
                'Unfiltered `find -delete` / `find -exec rm -rf` targeting root, home directory, or entire cwd is blocked. Narrow with `-name` or target a specific subdirectory instead.',
            };
          }
        }
        if (!item.disabledSet.has('destructive-rm') && head && RM_HEADS.has(head)) {
          const isCmdDelete = head === 'rd' || head === 'rmdir' || head === 'del' || head === 'erase';
          const rmArgs = isCmdDelete ? expandCmdDeleteArgs(args, markerPrefix) : args;
          const isRecursiveRm = hasRecursiveRmFlag(head, rmArgs, markerPrefix);
          const upstream = getUpstreamPipeContext(segments, idx, shell, null, groups, markerPrefix, markerRe);
          const candidateArgs = [];
          for (const t of stripRedirectionArgs(rmArgs)) {
            if (/^-(?:path|literalpath)[:=]/i.test(t.value)) {
              candidateArgs.push(t);
              continue;
            }
            if (t.value.startsWith('-')) continue;
            if (isCmdDelete && /^(?:\/[a-zA-Z])+$/.test(t.value)) continue;
            candidateArgs.push(t);
          }

          if (isRecursiveRm && candidateArgs.some((t) => isDangerousRmTarget(t.value, groups, markerPrefix, markerRe))) {
            return {
              rule: 'destructive-rm',
              reason:
                'Recursive deletion of filesystem root, home directory, or the entire working directory is blocked. Target a specific subdirectory instead.',
            };
          }
          if (
            (isRecursiveRm ? item.pipeContext?.dangerousRmPipe : item.pipeContext?.dangerousRmPipeRecursive) &&
            (candidateArgs.length === 0 || candidateArgs.some((t) => isPipeItemVar(t.value)))
          ) {
            return {
              rule: 'destructive-rm',
              reason:
                'Piping directory listing of cwd/root/home into recursive deletion is blocked. Target a specific subdirectory instead.',
            };
          }
          if (isRecursiveRm ? upstream?.dangerousRmPipe : upstream?.dangerousRmPipeRecursive) {
            return {
              rule: 'destructive-rm',
              reason:
                'Piping directory listing of cwd/root/home into recursive deletion is blocked. Target a specific subdirectory instead.',
            };
          }
        }

        // 3. Protected processes (direct arg, piped Get-Process/Where-Object/pgrep/ps+grep+awk, or inline `$(pgrep)` / `(Get-Process).Id`)
        if (!item.disabledSet.has('protected-process') && protectedRegex && head && KILL_HEADS.has(head)) {
          for (const t of args) {
            if (protectedRegex.test(t.value)) {
              return {
                rule: 'protected-process',
                reason: `Stopping protected processes (${config.protectedProcesses.join(', ')}) is blocked by agent-guard config.`,
              };
            }
          }
          const argGroupIds = extractMarkerIds(seg.raw, markerPrefix, markerRe);
          if (
            groupTargetsProtectedProcess(
              argGroupIds,
              groups,
              shell,
              protectedRegex,
              markerPrefix,
              markerRe,
              protectedGroupMemo,
            )
          ) {
            return {
              rule: 'protected-process',
              reason: `Stopping protected processes (${config.protectedProcesses.join(', ')}) is blocked by agent-guard config.`,
            };
          }
          const upstream = getUpstreamPipeContext(
            segments,
            idx,
            shell,
            protectedRegex,
            groups,
            markerPrefix,
            markerRe,
          );
          if (upstream?.protectedProcessPipe || item.pipeContext?.protectedProcessPipe) {
            return {
              rule: 'protected-process',
              reason: `Stopping protected processes (${config.protectedProcesses.join(', ')}) is blocked by agent-guard config.`,
            };
          }
        }

        // 4. Built-in secret-print (linear DEFAULT_SECRET_REGEXES only; skips search patterns & `sed -i`)
        if (!item.disabledSet.has('secret-print') && !isAssignment) {
          if (head && PRINT_HEADS.has(head)) {
            const isSedInPlace =
              head === 'sed' &&
              args.some((t) => t.value === '-i' || t.value.startsWith('-i') || t.value.startsWith('--in-place'));
            if (!isSedInPlace) {
              const fileCandidates = extractPrintFileCandidates(head, args, inputRedirTargets, markerPrefix);
              for (const cand of fileCandidates) {
                if (isSecretToken(cand, DEFAULT_SECRET_REGEXES, config.allowReadPatterns)) {
                  return {
                    rule: 'secret-print',
                    reason:
                      'Printing or grepping secret/credential files directly to stdout is blocked. Read the value into a variable and pass it straight to the consuming command without echoing it.',
                  };
                }
              }
            }
          } else if (head === 'git') {
            const gitDiffHit = checkGitDiffNoIndexSecret(args, DEFAULT_SECRET_REGEXES, config.allowReadPatterns);
            if (gitDiffHit) return gitDiffHit;
          } else if (
            !head &&
            inputRedirTargets.length > 0 &&
            (item.kind === 'subst' || item.kind === 'backtick')
          ) {
            // Bash `$(<.env)` and `` `<.env` `` built-in file-read shorthands
            for (const cand of inputRedirTargets) {
              if (isSecretToken(cand, DEFAULT_SECRET_REGEXES, config.allowReadPatterns)) {
                return {
                  rule: 'secret-print',
                  reason:
                    'Printing secret/credential files via `$(<file)` or `` `<file` `` redirection is blocked. Assign to a variable first and pass it directly without echoing.',
                };
              }
            }
          }
          // cmd `for /f ... in (.env) do ...` file-reading loop (only allow silent `@set VAR=...` capture with no follow-up echo/print)
          if (shell === 'cmd' && !isSafeCmdForFSetOnly(seg, segments, idx, head, args, markerPrefix)) {
            for (const cand of extractCmdForFReadFiles(seg, shell, groups, markerPrefix, markerSuffix)) {
              if (isSecretToken(cand, DEFAULT_SECRET_REGEXES, config.allowReadPatterns)) {
                return {
                  rule: 'secret-print',
                  reason:
                    'Reading secret/credential files through `for /f` into command output is blocked. Read into a variable without printing it.',
                };
              }
            }
          }
        }

        // 5. PowerShell 5.1 encoding and non-ASCII redirect traps (never fires on `bash` or `cmd`)
        if (ps) {
          if (!item.disabledSet.has('ps-encoding') && head) {
            const encHit = checkPowerShellEncodingSegment(
              head,
              headRaw,
              args,
              prevSeg,
              groups,
              markerPrefix,
              markerRe,
            );
            if (encHit) return encHit;
          }

          if (!item.disabledSet.has('ps-redirect') && hasNonNullPowerShellRedirect(seg.unquotedRaw)) {
            const segHasNonAscii =
              /[^\x00-\x7F]/.test(seg.raw) ||
              extractMarkerIds(seg.raw, markerPrefix, markerRe).some((gid) => groups[gid]?.hasNonAscii);
            if (segHasNonAscii) {
              return {
                rule: 'ps-redirect',
                reason:
                  'PowerShell `>` / `>>` writes UTF-16LE on Windows PowerShell 5.1 and breaks non-ASCII files. Use a file tool or `Out-File -Encoding utf8`.',
              };
            }
          }
        }
      } else {
        // User / project pass (Pass 2 = trusted user config, Pass 3 = untrusted project config)
        if (!item.disabledSet.has('secret-print') && !isAssignment && secretRegexes.length > 0) {
          if (head && PRINT_HEADS.has(head)) {
            const isSedInPlace =
              head === 'sed' &&
              args.some((t) => t.value === '-i' || t.value.startsWith('-i') || t.value.startsWith('--in-place'));
            if (!isSedInPlace) {
              const fileCandidates = extractPrintFileCandidates(head, args, inputRedirTargets, markerPrefix);
              for (const cand of fileCandidates) {
                if (isSecretToken(cand, secretRegexes, config.allowReadPatterns)) {
                  return {
                    rule: 'secret-print',
                    reason:
                      'Printing or grepping secret/credential files directly to stdout is blocked. Read the value into a variable and pass it straight to the consuming command without echoing it.',
                  };
                }
              }
            }
          } else if (head === 'git') {
            const gitDiffHit = checkGitDiffNoIndexSecret(args, secretRegexes, config.allowReadPatterns);
            if (gitDiffHit) return gitDiffHit;
          } else if (
            !head &&
            inputRedirTargets.length > 0 &&
            (item.kind === 'subst' || item.kind === 'backtick')
          ) {
            for (const cand of inputRedirTargets) {
              if (isSecretToken(cand, secretRegexes, config.allowReadPatterns)) {
                return {
                  rule: 'secret-print',
                  reason:
                    'Printing secret/credential files via `$(<file)` or `` `<file` `` redirection is blocked. Assign to a variable first and pass it directly without echoing.',
                };
              }
            }
          }
          if (shell === 'cmd' && !isSafeCmdForFSetOnly(seg, segments, idx, head, args, markerPrefix)) {
            for (const cand of extractCmdForFReadFiles(seg, shell, groups, markerPrefix, markerSuffix)) {
              if (isSecretToken(cand, secretRegexes, config.allowReadPatterns)) {
                return {
                  rule: 'secret-print',
                  reason:
                    'Reading secret/credential files through `for /f` into command output is blocked. Read into a variable without printing it.',
                };
              }
            }
          }
        }

        for (const custom of customCommandRules) {
          if (item.disabledSet.has(custom.id)) continue;
          if (Array.isArray(custom.shells) && custom.shells.length > 0 && !custom.shells.includes(shell)) continue;
          const re = safeRegex(custom.pattern, typeof custom.flags === 'string' ? custom.flags : 'i');
          if (!re) continue;
          if (custom.ignoreInSearch && head && SEARCH_HEADS.has(head)) continue;
          const target = custom.matchRaw ? seg.raw : seg.unquotedRaw;
          if (re.test(target)) {
            return { rule: custom.id, reason: custom.reason };
          }
        }
      }

      // Enqueue nested shells (`bash -xc`, `bash <<<`, `bash <<EOF`, `cat <<EOF | tee ... | bash`, `echo "..." | bash`, `'...' | iex`, `powershell`, `cmd /c`, `wsl`, `env -S`, `su -c`, `trap`, `find -exec`, `watch`, `eval`, `iex`)
      let effectiveHeredocs = seg.heredocs;
      const extraPipedNested = [];
      if (
        prevSeg &&
        prevSeg.nextOp === '|' &&
        head &&
        ['bash', 'sh', 'zsh', 'dash', 'ash', 'ksh', 'powershell', 'pwsh', 'iex', 'invoke-expression'].includes(head)
      ) {
        const targetShell =
          head === 'powershell' || head === 'pwsh' || head === 'iex' || head === 'invoke-expression'
            ? 'powershell'
            : 'bash';
        const isPosixSh = head === 'sh' || head === 'dash' || head === 'ash';
        let pCur = idx - 1;
        while (pCur >= 0 && segments[pCur].nextOp === '|') {
          const pSeg = segments[pCur];
          const pU = unwrapCommandTokens(pSeg.tokens, shell, markerPrefix);
          if (pSeg.heredocs.length > 0 && (pU.head === 'cat' || pU.head === 'tee')) {
            effectiveHeredocs = [...effectiveHeredocs, ...pSeg.heredocs];
          }
          if (
            (pU.head === 'echo' || pU.head === 'printf' || pU.head === 'write-output') &&
            pU.args.length > 0
          ) {
            const decoded = decodePipedEchoOrPrintf(pU.head, pU.args);
            if (decoded && decoded.trim()) {
              extraPipedNested.push({ command: decoded, shell: targetShell });
              if (isPosixSh) {
                extraPipedNested.push({ command: decoded, shell: targetShell, parseOptions: { posixShell: true } });
              }
            }
            break;
          }
          // PowerShell string literal or parenthesized string piped into `iex` / `powershell` / `bash`
          // (e.g. `'git reset --hard' | iex`, `("git reset --hard") | iex`, `@"..."@ | bash`)
          if (
            (head === 'iex' || head === 'invoke-expression' || shell === 'powershell') &&
            pSeg.tokens.length === 1
          ) {
            const litVal = pSeg.tokens[0].quoted
              ? pSeg.tokens[0].value
              : resolveParenStringArg(pSeg.tokens[0].value, groups, markerPrefix, markerSuffix);
            if (litVal && litVal.trim()) {
              extraPipedNested.push({ command: litVal, shell: targetShell });
              if (isPosixSh) {
                extraPipedNested.push({ command: litVal, shell: targetShell, parseOptions: { posixShell: true } });
              }
              break;
            }
          }
          if (pU.head && SHELL_PIPE_RELAY_HEADS.has(pU.head)) {
            pCur--;
            continue;
          }
          break;
        }
      }

      const cmdForFNested = extractCmdForFCommands(seg, shell, groups, markerPrefix, markerSuffix);
      for (const nested of [
        ...extractNestedCommands(head, args, effectiveHeredocs, groups, markerPrefix, markerRe, markerSuffix),
        ...extraPipedNested,
        ...cmdForFNested,
      ]) {
        const nestedHit = evaluateCommandPass(
          nested.command,
          nested.shell,
          config,
          item.disabledSet,
          secretRegexes,
          customCommandRules,
          protectedRegex,
          depth + 1,
          passMode,
          nested.parseOptions ?? {},
          budget,
          null,
        );
        if (nestedHit) return nestedHit;
      }

      // Enqueue unquoted heredoc `$(...)` / `` `...` `` substitutions attached to this segment
      for (const hd of seg.heredocs) {
        for (const gid of hd.substGroupIds ?? []) {
          enqueueGroup(gid, item.disabledSet, null);
        }
      }

      // Enqueue child inline groups referenced in this segment
      const childPipeCtx =
        head && FOREACH_HEADS.has(head)
          ? getUpstreamPipeContext(segments, idx, shell, protectedRegex, groups, markerPrefix, markerRe)
          : null;
      const segAllowsAssignCapture = !head || !OUTPUT_ECHO_HEADS.has(head);

      for (const gid of extractMarkerIds(seg.raw, markerPrefix, markerRe)) {
        enqueueGroup(gid, item.disabledSet, childPipeCtx, segAllowsAssignCapture);
      }
    }
  }

  // Git Bash / MSYS2 and cmd.exe strip CR (`\r`) bytes before command execution
  // (`g\rit reset --hard`, `git push --for\rce`, `EOF\r\r\n`, `\\\r`, `cmd /c "g`rit ..."`).
  // Re-evaluate once with CR removed.
  if ((shell === 'bash' || shell === 'cmd' || shell === 'unknown') && !parseOptions.stripCr && raw.includes('\r')) {
    const stripOpts = { ...parseOptions, stripCr: true };
    const stripKey = altKeyOf(stripOpts);
    if (!seenKeys.has(stripKey)) {
      seenKeys.add(stripKey);
      const stripped = raw.replace(/\r/g, '');
      const stripHit = evaluateCommandPass(
        stripped,
        shell,
        config,
        disabled,
        secretRegexes,
        customCommandRules,
        protectedRegex,
        depth,
        passMode,
        stripOpts,
        budget,
        seenKeys,
      );
      if (stripHit) return stripHit;
    }
  }

  // When lexical ambiguities were encountered, evaluate unseen alternate shell interpretations
  // (including chained ambiguities revealed only after flipping an earlier axis) within a strict
  // per-command budget, denying if any interpretation matches.
  if (ambiguities) {
    const altSpecs = [];
    if (ambiguities.dquoteParamSingleQuote && !parseOptions.posixShell && !parseOptions.posixParamQuotes) {
      altSpecs.push({ ...parseOptions, posixParamQuotes: true });
    }
    if (ambiguities.posixCrLfContinue && !parseOptions.posixCrLfContinue && !parseOptions.stripCr && shell !== 'bash' && shell !== 'unknown') {
      altSpecs.push({ ...parseOptions, posixCrLfContinue: true });
    }
    if (ambiguities.bangExtglob && !parseOptions.posixShell && !parseOptions.extglobBang) {
      altSpecs.push({ ...parseOptions, extglobBang: true });
    }
    if (!parseOptions.psMidHashMode || parseOptions.psMidHashMode === 'exact') {
      if (ambiguities.psMidHashQuote) {
        altSpecs.push({ ...parseOptions, psMidHashMode: 'comment', skipPsEncoding: true });
      }
      if (ambiguities.psMidHashExec) {
        altSpecs.push({ ...parseOptions, psMidHashMode: 'literal' });
      }
    }
    if (!parseOptions.psHereStringMode || parseOptions.psHereStringMode === 'exact') {
      if (ambiguities.psHereStringAsHere) {
        altSpecs.push({ ...parseOptions, psHereStringMode: 'here' });
      }
      if (ambiguities.psHereStringAsLiteral) {
        altSpecs.push({ ...parseOptions, psHereStringMode: 'literal' });
      }
    }
    if (!parseOptions.psStopParseMode || parseOptions.psStopParseMode === 'exact') {
      if (ambiguities.psStopParseActive) {
        altSpecs.push({ ...parseOptions, psStopParseMode: 'stop' });
      }
      if (ambiguities.psStopParseLiteral) {
        altSpecs.push({ ...parseOptions, psStopParseMode: 'literal' });
      }
    }
    if (!parseOptions.psBacktickNlMode || parseOptions.psBacktickNlMode === 'exact') {
      if (ambiguities.psBacktickNlBreak) {
        altSpecs.push({ ...parseOptions, psBacktickNlMode: 'break' });
      }
      if (ambiguities.psBacktickNlContinue) {
        altSpecs.push({ ...parseOptions, psBacktickNlMode: 'continue' });
      }
      if (ambiguities.psBacktickNlEscape) {
        altSpecs.push({ ...parseOptions, psBacktickNlMode: 'escape' });
      }
    }
    for (const altOpts of altSpecs) {
      const key = altKeyOf(altOpts);
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      budget.used++;
      budget.chars += raw.length;
      if (seenKeys.size > MAX_FRAME_ALT_PASSES + 1 || budget.used > MAX_ALT_PARSE_PASSES || budget.chars > budget.maxChars) {
        return {
          rule: 'nested-shell-depth',
          reason:
            'Shell parser reparse budget exceeded due to ambiguous nested constructs; command blocked for safety.',
        };
      }
      const altHit = evaluateCommandPass(
        raw,
        shell,
        config,
        disabled,
        secretRegexes,
        customCommandRules,
        protectedRegex,
        depth,
        passMode,
        altOpts,
        budget,
        seenKeys,
      );
      if (altHit) return altHit;
    }
  }

  if (depth > 0 && budget.allowedCache.size < 4096) {
    budget.allowedCache.add(cacheKey);
  }

  return null;
}

function splitTrustedAndProject(config) {
  const tc = config._trustedCounts;
  if (!tc) {
    return {
      trustedSecrets: config.extraSecretPatterns,
      projectSecrets: [],
      trustedCmdRules: config.customCommandRules,
      projectCmdRules: [],
      trustedReadRules: config.customReadRules,
      projectReadRules: [],
    };
  }
  return {
    trustedSecrets: config.extraSecretPatterns.slice(0, tc.extraSecretPatterns),
    projectSecrets: config.extraSecretPatterns.slice(tc.extraSecretPatterns),
    trustedCmdRules: config.customCommandRules.slice(0, tc.customCommandRules),
    projectCmdRules: config.customCommandRules.slice(tc.customCommandRules),
    trustedReadRules: config.customReadRules.slice(0, tc.customReadRules),
    projectReadRules: config.customReadRules.slice(tc.customReadRules),
  };
}

/**
 * Evaluate a shell command against built-in, trusted user, and optional project rules in strict
 * priority order:
 * 1. Built-in rules & built-in secret patterns (all segments, nested shells, heredocs, groups)
 * 2. Trusted user config (`extraSecretPatterns` + `customCommandRules`)
 * 3. Optional untrusted project config (`extraSecretPatterns` + `customCommandRules`)
 *
 * @param {string} rawCommand
 * @param {'bash'|'powershell'|'pwsh'|'cmd'|'unknown'} [shell='unknown']
 * @param {object} [rawConfig]
 * @returns {{ rule: string, reason: string } | null}
 */
export function checkCommand(rawCommand, shell = 'unknown', rawConfig = undefined) {
  const config = normalizeConfig(rawConfig);
  const disabled = new Set(config.disabledRules);
  const protectedRegex = buildProtectedProcessRegex(config.protectedProcesses);
  const isExplicitPosix = shell === 'sh' || shell === 'dash' || shell === 'ash';
  const effectiveShell = shell === 'pwsh' ? 'powershell' : isExplicitPosix ? 'bash' : shell;
  const passOptsList = isExplicitPosix ? [{}, { posixShell: true }] : [{}];

  // Pass 1: Built-in rules
  for (const opts of passOptsList) {
    const builtinHit = evaluateCommandPass(
      rawCommand,
      effectiveShell,
      config,
      disabled,
      [],
      [],
      protectedRegex,
      0,
      'builtin',
      opts,
      null,
    );
    if (builtinHit) return builtinHit;
  }

  const { trustedSecrets, projectSecrets, trustedCmdRules, projectCmdRules } = splitTrustedAndProject(config);

  // Pass 2: Trusted user config rules (strictly before untrusted project config)
  if (trustedSecrets.length > 0 || trustedCmdRules.length > 0) {
    const trustedSecretRegexes = buildRegexList(trustedSecrets);
    for (const opts of passOptsList) {
      const trustedHit = evaluateCommandPass(
        rawCommand,
        effectiveShell,
        config,
        disabled,
        trustedSecretRegexes,
        trustedCmdRules,
        protectedRegex,
        0,
        'user',
        opts,
        null,
      );
      if (trustedHit) return trustedHit;
    }
  }

  // Pass 3: Untrusted project config rules
  if (projectSecrets.length > 0 || projectCmdRules.length > 0) {
    const projectSecretRegexes = buildRegexList(projectSecrets);
    for (const opts of passOptsList) {
      const projectHit = evaluateCommandPass(
        rawCommand,
        effectiveShell,
        config,
        disabled,
        projectSecretRegexes,
        projectCmdRules,
        protectedRegex,
        0,
        'user',
        opts,
        null,
      );
      if (projectHit) return projectHit;
    }
  }

  return null;
}

/**
 * Evaluate a file-read or file-search target path or glob pattern.
 * Runs built-in secret patterns -> trusted user patterns/rules -> optional project patterns/rules.
 * @param {string} filePath
 * @param {object} [rawConfig]
 * @returns {{ rule: string, reason: string } | null}
 */
export function checkRead(filePath, rawConfig = undefined) {
  const config = normalizeConfig(rawConfig);
  const disabled = new Set(config.disabledRules);
  const target = String(filePath ?? '').trim();
  if (!target) return null;

  if (isAllowedPath(target, config.allowReadPatterns)) return null;

  const { trustedSecrets, projectSecrets, trustedReadRules, projectReadRules } = splitTrustedAndProject(config);
  const secretReason =
    'Opening or globbing secret/credential files with a file-read or search tool puts their contents into the conversation transcript. Load the value inside a shell variable and pass it directly to the target command instead.';

  // Pass 1: Built-in secret patterns
  if (!disabled.has('secret-read') && DEFAULT_SECRET_REGEXES.some((re) => re.test(target))) {
    return { rule: 'secret-read', reason: secretReason };
  }

  // Pass 2: Trusted user config
  if (!disabled.has('secret-read') && buildRegexList(trustedSecrets).some((re) => re.test(target))) {
    return { rule: 'secret-read', reason: secretReason };
  }
  for (const custom of trustedReadRules) {
    if (disabled.has(custom.id)) continue;
    const re = safeRegex(custom.pattern, typeof custom.flags === 'string' ? custom.flags : 'i');
    if (re && re.test(target)) {
      return { rule: custom.id, reason: custom.reason };
    }
  }

  // Pass 3: Untrusted project config
  if (!disabled.has('secret-read') && buildRegexList(projectSecrets).some((re) => re.test(target))) {
    return { rule: 'secret-read', reason: secretReason };
  }
  for (const custom of projectReadRules) {
    if (disabled.has(custom.id)) continue;
    const re = safeRegex(custom.pattern, typeof custom.flags === 'string' ? custom.flags : 'i');
    if (re && re.test(target)) {
      return { rule: custom.id, reason: custom.reason };
    }
  }

  return null;
}
