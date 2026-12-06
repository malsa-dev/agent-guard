/**
 * Single-pass O(N) stack-based shell lexer and structural parser for Bash, PowerShell, and cmd.
 *
 * Key properties:
 * - Tracks an explicit context stack (no JS call-stack recursion) across double quotes, single
 *   quotes, Bash ANSI-C $'...' quotes, PowerShell @'...'@ / @"..."@ here-strings, nested $(...) /
 *   `...` command substitutions, $((...)) / $[...] arithmetic vs $((cmd); ...) fallback, unquoted
 *   (...) / @(...) subshells, { ... } blocks (preserving ${var} / {a,b} braces), Bash case ... esac
 *   pattern arms, Bash heredocs (single-pass stack frames, O(N) even at nesting depth 3000+), and
 *   cmd parentheses / ^ escapes.
 * - Uses parser lexical state (`atWordStart`, `atCmdStart`, `caseStack`, `paramBraceDepth`,
 *   `arraySubscriptDepth`) instead of raw-character lookbehind, preventing comment-truncation and
 *   early-close fail-opens.
 * - Uses per-parse unique sentinel markers that cannot collide with literal user input.
 */

export const GROUP_MARKER_PREFIX = '__AG_GRP_';
export const GROUP_MARKER_SUFFIX = '__';
export const GROUP_MARKER_RE = /__AG_GRP_(\d+)__/g;

const MAX_BACKTICK_NEST_DEPTH = 24;
const MAX_ARITH_REPARSE_PASSES = 4;
const ARITH_REPARSE_BUDGET_FACTOR = 4;
const EMPTY_ARR = Object.freeze([]);

/**
 * Decode a single Bash ANSI-C `$'...'` backslash escape starting at `src[idx] === '\\'`.
 * Matches Bash behavior including `\xHH`, `\uHHHH`, `\UHHHHHHHH`, octal `\NNN`, `\cX`
 * (with `\c\\`), NUL truncation (`\0`, `\x00`, `\u0000`, `\c@`), and preserving `\` for
 * unrecognized escapes (`\z` -> `\z`).
 */
function decodeAnsiCEscape(src, idx) {
  const next = src[idx + 1];
  if (next === undefined) return { text: '\\', isNul: false, nextIdx: idx };
  switch (next) {
    case 'a':
      return { text: '\x07', isNul: false, nextIdx: idx + 1 };
    case 'b':
      return { text: '\b', isNul: false, nextIdx: idx + 1 };
    case 'e':
    case 'E':
      return { text: '\x1b', isNul: false, nextIdx: idx + 1 };
    case 'f':
      return { text: '\f', isNul: false, nextIdx: idx + 1 };
    case 'n':
      return { text: '\n', isNul: false, nextIdx: idx + 1 };
    case 'r':
      return { text: '\r', isNul: false, nextIdx: idx + 1 };
    case 't':
      return { text: '\t', isNul: false, nextIdx: idx + 1 };
    case 'v':
      return { text: '\v', isNul: false, nextIdx: idx + 1 };
    case '\\':
      return { text: '\\', isNul: false, nextIdx: idx + 1 };
    case "'":
      return { text: "'", isNul: false, nextIdx: idx + 1 };
    case '"':
      return { text: '"', isNul: false, nextIdx: idx + 1 };
    case '?':
      return { text: '?', isNul: false, nextIdx: idx + 1 };
    case 'x': {
      let end = idx + 2;
      while (end < src.length && end < idx + 4 && /[0-9a-fA-F]/.test(src[end])) end++;
      if (end > idx + 2) {
        const code = parseInt(src.slice(idx + 2, end), 16);
        return code === 0
          ? { text: '', isNul: true, nextIdx: end - 1 }
          : { text: String.fromCharCode(code), isNul: false, nextIdx: end - 1 };
      }
      return { text: '\\x', isNul: false, nextIdx: idx + 1 };
    }
    case 'u':
    case 'U': {
      const maxDigits = next === 'u' ? 4 : 8;
      let end = idx + 2;
      while (end < src.length && end < idx + 2 + maxDigits && /[0-9a-fA-F]/.test(src[end])) end++;
      if (end > idx + 2) {
        const cp = parseInt(src.slice(idx + 2, end), 16);
        if (cp === 0) return { text: '', isNul: true, nextIdx: end - 1 };
        if (cp <= 0x10ffff) return { text: String.fromCodePoint(cp), isNul: false, nextIdx: end - 1 };
      }
      return { text: '\\' + next, isNul: false, nextIdx: idx + 1 };
    }
    case 'c': {
      if (idx + 2 < src.length) {
        let ctrlCh = src[idx + 2];
        let endIdx = idx + 2;
        if (ctrlCh === '\\' && idx + 3 < src.length && src[idx + 3] === '\\') {
          endIdx = idx + 3;
        }
        const code = ctrlCh === '?' ? 0x7f : (ctrlCh.toUpperCase().charCodeAt(0) ^ 0x40) & 0x7f;
        return code === 0
          ? { text: '', isNul: true, nextIdx: endIdx }
          : { text: String.fromCharCode(code), isNul: false, nextIdx: endIdx };
      }
      return { text: '\\c', isNul: false, nextIdx: idx + 1 };
    }
    default: {
      if (next >= '0' && next <= '7') {
        let end = idx + 1;
        while (end < src.length && end < idx + 4 && src[end] >= '0' && src[end] <= '7') end++;
        const code = parseInt(src.slice(idx + 1, end), 8) & 0xff;
        return code === 0
          ? { text: '', isNul: true, nextIdx: end - 1 }
          : { text: String.fromCharCode(code), isNul: false, nextIdx: end - 1 };
      }
      return { text: '\\' + next, isNul: false, nextIdx: idx + 1 };
    }
  }
}

/**
 * Decode a PowerShell backtick escape sequence starting at `src[idx] === '\`'` inside double quotes
 * or unquoted arguments (`\`n`, `\`r`, `\`t`, `\`0`, `\`a`, `\`b`, `\`f`, `\`v`, PS 7 `\`u{hex}`).
 */
function decodePsBacktickEscape(src, idx) {
  const next = src[idx + 1];
  if (next === undefined) return { val: '`', raw: '`', nextIdx: idx };
  switch (next) {
    case 'n':
      return { val: '\n', raw: '`n', nextIdx: idx + 1 };
    case 'r':
      return { val: '\r', raw: '`r', nextIdx: idx + 1 };
    case 't':
      return { val: '\t', raw: '`t', nextIdx: idx + 1 };
    case '0':
      return { val: '\0', raw: '`0', nextIdx: idx + 1 };
    case 'a':
      return { val: '\x07', raw: '`a', nextIdx: idx + 1 };
    case 'b':
      return { val: '\b', raw: '`b', nextIdx: idx + 1 };
    case 'f':
      return { val: '\f', raw: '`f', nextIdx: idx + 1 };
    case 'v':
      return { val: '\v', raw: '`v', nextIdx: idx + 1 };
    case 'u': {
      if (src[idx + 2] === '{') {
        const closeBrace = src.indexOf('}', idx + 3);
        if (closeBrace > idx + 3 && closeBrace - (idx + 3) <= 6) {
          const hex = src.slice(idx + 3, closeBrace);
          if (/^[0-9a-fA-F]{1,6}$/.test(hex)) {
            const cp = parseInt(hex, 16);
            if (cp <= 0x10ffff) {
              return { val: String.fromCodePoint(cp), raw: src.slice(idx, closeBrace + 1), nextIdx: closeBrace };
            }
          }
        }
      }
      return { val: 'u', raw: '`u', nextIdx: idx + 1 };
    }
    default:
      return { val: next, raw: '`' + next, nextIdx: idx + 1 };
  }
}

function isPsSingleQuote(ch) {
  return ch === "'" || ch === '\u2018' || ch === '\u2019' || ch === '\u201A' || ch === '\u201B';
}

function isPsDoubleQuote(ch) {
  return ch === '"' || ch === '\u201C' || ch === '\u201D' || ch === '\u201E';
}

function isPsDash(ch) {
  return ch === '-' || ch === '\u2013' || ch === '\u2014' || ch === '\u2015';
}

// PowerShell 5.1 horizontal whitespace (exact .NET Char.IsWhiteSpace set minus `\r`/`\n`)
const PS_EXTRA_WS_RE = /[\v\f\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/;
function isPsWhitespace(ch) {
  return ch === ' ' || ch === '\t' || (ch !== undefined && ch !== '' && PS_EXTRA_WS_RE.test(ch));
}

// Windows cmd.exe horizontal whitespace (exact BMP set verified against cmd.exe: 24 chars, includes U+0085 & U+180E)
const CMD_EXTRA_WS_RE = /[\v\f\u0085\u00A0\u1680\u180E\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/;
const CMD_WS_TRIM_RE =
  /^[ \t\v\f\u0085\u00A0\u1680\u180E\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]+|[ \t\v\f\u0085\u00A0\u1680\u180E\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]+$/g;
export function isCmdWhitespace(ch) {
  return ch === ' ' || ch === '\t' || (ch !== undefined && ch !== '' && CMD_EXTRA_WS_RE.test(ch));
}
function trimCmdWs(s) {
  return String(s ?? '').replace(CMD_WS_TRIM_RE, '');
}
function isCmdSepOnlyChar(ch) {
  return isCmdWhitespace(ch) || ch === ',' || ch === ';' || ch === '=';
}
const CMD_INTERNAL_SPLIT_HEADS = new Set(['type', 'rd', 'rmdir', 'del', 'erase', 'dir', 'more']);
function isCmdInternalSepChar(ch) {
  return ch === '.' || ch === '\\' || ch === ':' || ch === '[' || ch === ']' || ch === '+';
}
function isPsStopParseAfter(ch) {
  return (
    ch === undefined ||
    ch === '' ||
    isPsWhitespace(ch) ||
    ch === '\n' ||
    ch === '\r' ||
    ch === '|' ||
    ch === ';' ||
    ch === '&' ||
    ch === '(' ||
    ch === ')' ||
    ch === ',' ||
    ch === '{' ||
    ch === '}'
  );
}

/**
 * Match PowerShell `--%` stop-parsing token at `start`, including backtick-escaped forms
 * (`--%`, `` `--% ``, `` -`-% ``, `` --`% ``, `` `-`-`% ``) that PowerShell 5.1 still activates.
 * Returns the index immediately after `%`, or -1 if not matched.
 */
function matchPsStopParseToken(src, start) {
  const first = src[start];
  if (first !== '-' && first !== '`') return -1;
  let p = start;
  for (let k = 0; k < 3; k++) {
    if (p >= src.length) return -1;
    if (src[p] === '`') {
      p++;
      if (p >= src.length) return -1;
    }
    const want = k < 2 ? '-' : '%';
    if (src[p] !== want) return -1;
    p++;
  }
  return isPsStopParseAfter(src[p]) ? p : -1;
}

const CONTROL_PREFIXES = new Set([
  'if',
  'then',
  'elif',
  'else',
  'do',
  'while',
  'until',
  '!',
  'nohup',
  'builtin',
  'exec',
  'setsid',
  'coproc',
]);

const BASH_CMD_START_KEYWORDS = new Set([
  'if',
  'then',
  'elif',
  'else',
  'do',
  'while',
  'until',
  '!',
  'time',
]);

// PowerShell keywords that restart a statement/pipeline (can start either command or expression mode)
const PS_RESTART_KEYWORDS = new Set([
  'return',
  'throw',
  'exit',
  'if',
  'while',
  'for',
  'foreach',
  'switch',
  'trap',
  'do',
  'try',
]);
// PowerShell keywords expecting a standalone label/expression token (`break foo#`, `continue foo@'`)
const PS_LABEL_KEYWORDS = new Set(['break', 'continue', 'data']);
// PowerShell keywords introducing compound statements whose closing `{...}` / `param(...)` / `do{}while(...)` ends a statement (not an expression)
const PS_COMPOUND_KEYWORDS = new Set([
  'param',
  'data',
  'if',
  'elseif',
  'else',
  'while',
  'until',
  'for',
  'foreach',
  'switch',
  'do',
  'try',
  'catch',
  'finally',
  'trap',
  'function',
  'filter',
  'workflow',
  'class',
  'enum',
]);
const PS_VALID_NUM_RE = /^(?:0x[0-9a-f]+|(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?)(?:d|l|kb|mb|gb|tb|pb)?$/i;
const PS_PARTIAL_NUM_RE = /^(?:0x[0-9a-f]*|(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d*)?)(?:d|l|[kmgtp]b?)?$/i;
const PS_VAR_START_RE = /^[A-Za-z0-9_{$^?]/;
const PS_IDENT_CH_RE = /^[A-Za-z0-9_]$/;
const PS_UNARY_FOLLOW_RE = /^[\s#;|&),}\]>@"'$([{!+\-0-9]/;
const PS_EXPR_OP_CH_RE = /^[+*/%=<>!,.]$/;

const SUDO_OPTS_WITH_ARG = new Set(['-u', '-g', '-C', '-h', '-p', '-r', '-t', '-U']);
const DOAS_OPTS_WITH_ARG = new Set(['-u', '-C']);
const ENV_OPTS_WITH_ARG = new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string', '-P']);
const TIMEOUT_OPTS_WITH_ARG = new Set(['-k', '--kill-after', '-s', '--signal']);
const STDBUF_OPTS_WITH_ARG = new Set(['-i', '--input', '-o', '--output', '-e', '--error']);
const IONICE_OPTS_WITH_ARG = new Set(['-c', '--class', '-n', '--classdata', '-p', '-P', '-u']);
const WSL_OPTS_WITH_ARG = new Set([
  '-d',
  '--distribution',
  '-u',
  '--user',
  '--cd',
  '--shell-type',
  '--system',
]);
const XARGS_OPTS_WITH_ARG = new Set([
  '-a',
  '--arg-file',
  '-d',
  '--delimiter',
  '-E',
  '-e',
  '--eof',
  '-I',
  '-i',
  '--replace',
  '-J',
  '-L',
  '-l',
  '--max-lines',
  '-n',
  '--max-args',
  '-P',
  '--max-procs',
  '-s',
  '--max-chars',
  '--process-slot-var',
]);
const WATCH_OPTS_WITH_ARG = new Set(['-n', '--interval', '-d', '--differences']);

const PS_NO_ARG_FLAGS = new Set([
  '-noprofile',
  '-nop',
  '-noninteractive',
  '-noni',
  '-nologo',
  '-nol',
  '-sta',
  '-mta',
  '-noexit',
  '-noe',
  '-login',
  '-l',
]);
const PS_ONE_ARG_FLAGS = new Set([
  '-executionpolicy',
  '-ep',
  '-ex',
  '-windowstyle',
  '-w',
  '-inputformat',
  '-if',
  '-outputformat',
  '-of',
  '-workingdirectory',
  '-wd',
  '-configurationname',
  '-settingsfile',
]);

const CMD_COND_ONE_ARG = new Set(['exist', 'defined', 'errorlevel', 'cmdextversion']);
const CMD_COMPARE_OPS = new Set(['==', 'equ', 'neq', 'lss', 'leq', 'gtr', 'geq']);

/**
 * Normalize an executable token (e.g. `/usr/bin/git`, `C:\Program Files\Git\cmd\git.exe`)
 * to its lowercase basename without `.exe`.
 */
export function commandBasename(tokenValue) {
  const normalized = String(tokenValue ?? '').replace(/\\/g, '/');
  const base = normalized.slice(normalized.lastIndexOf('/') + 1).toLowerCase();
  return base.replace(/\.exe$/i, '');
}

function escapeRegexLiteral(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function chooseUniqueMarker(src) {
  let prefix = '\x00AG_GRP_';
  while (src.includes(prefix)) prefix += '_';
  const suffix = '\x00';
  const re = new RegExp(`${escapeRegexLiteral(prefix)}(\\d+)${escapeRegexLiteral(suffix)}`, 'g');
  return { markerPrefix: prefix, markerSuffix: suffix, markerRe: re };
}

/**
 * O(1) backward check over an array of appended string chunks (avoids V8 ConsString flattening).
 * Returns true if the end of `chunks` is immediately on the RHS of a shell variable assignment
 * (e.g. `TOKEN=`, `export X="`, `$k = `).
 */
function isPrecededByAssignment(chunks) {
  let tail = '';
  for (let c = chunks.length - 1; c >= 0 && tail.length < 128; c--) {
    const part = chunks[c];
    tail = part.length + tail.length > 128 ? part.slice(-(128 - tail.length)) + tail : part + tail;
  }

  let k = tail.length - 1;
  if (k < 0) return false;
  if (tail[k] === '"' || tail[k] === "'") k--;
  while (k >= 0 && (tail[k] === ' ' || tail[k] === '\t')) k--;
  if (k < 0) return false;

  // Support `export $(...)` / `local $(...)` / `readonly $(...)` env-loading idioms
  if (tail[k] !== '=') {
    const kwEnd = k;
    while (k >= 0 && /[A-Za-z]/.test(tail[k])) k--;
    const kw = tail.slice(k + 1, kwEnd + 1);
    if (kw !== 'export' && kw !== 'local' && kw !== 'readonly') return false;
    while (k >= 0 && (tail[k] === ' ' || tail[k] === '\t')) k--;
    return k < 0 || /[;\n\r&|({]/.test(tail[k]);
  }

  if (k > 0 && /[=!<>]/.test(tail[k - 1])) return false;
  // Support PowerShell compound assignment (`+=`, `-=`, etc.)
  if (k > 0 && /[+\-*/%]/.test(tail[k - 1])) k--;
  k--;
  while (k >= 0 && (tail[k] === ' ' || tail[k] === '\t')) k--;
  const varEnd = k;
  if (tail[k] === '}') {
    k--;
    while (k >= 0 && tail[k] !== '{') k--;
    if (k <= 0 || tail[k - 1] !== '$') return false;
    k -= 2;
  } else {
    while (k >= 0 && /[A-Za-z0-9_:$]/.test(tail[k])) k--;
    const varStart = k + 1;
    if (varStart > varEnd) return false;
    const varName = tail.slice(varStart, varEnd + 1);
    if (!/^\$?[A-Za-z_][\w:]*$/.test(varName)) return false;
  }

  while (k >= 0 && (tail[k] === ' ' || tail[k] === '\t')) k--;
  if (k < 0 || /[;\n\r&|({]/.test(tail[k])) return true;

  const kwEnd = k;
  while (k >= 0 && /[A-Za-z]/.test(tail[k])) k--;
  const kw = tail.slice(k + 1, kwEnd + 1);
  if (kw !== 'export' && kw !== 'local' && kw !== 'readonly') return false;
  while (k >= 0 && (tail[k] === ' ' || tail[k] === '\t')) k--;
  return k < 0 || /[;\n\r&|({]/.test(tail[k]);
}

function isBlockBraceOpen(src, idx, shell, atWordStart, atCmdStartOrFunc = atWordStart) {
  if (shell === 'cmd') return false;
  if (shell === 'powershell') return true;
  // In Bash, `{` opens a command group when standalone at word start followed by whitespace/newline,
  // or immediately before a metacharacter `(` at command start / after function `()` (e.g. `{(echo a);}`).
  return (
    atWordStart &&
    idx + 1 < src.length &&
    (/[\s\n]/.test(src[idx + 1]) || (atCmdStartOrFunc && src[idx + 1] === '('))
  );
}

/**
 * Consume a Bash heredoc header starting at `<<` (`idx` points to the first `<`).
 * Returns `{ delim, stripTabs, quoted, endIdx, headerText }` or `null` if no valid delimiter.
 */
function readHeredocHeader(src, idx) {
  let k = idx + 2;
  let stripTabs = false;
  if (src[k] === '-') {
    stripTabs = true;
    k++;
  }
  while (k < src.length && (src[k] === ' ' || src[k] === '\t')) k++;

  let delim = '';
  let quoted = false;
  let dq = null;
  while (k < src.length) {
    const c = src[k];
    if (dq) {
      if (c === dq) {
        dq = null;
      } else {
        delim += c;
      }
      k++;
      continue;
    }
    if (/[\s;&|()<>]/.test(c)) break;
    if (c === '\\' && k + 1 < src.length) {
      quoted = true;
      delim += src[k + 1];
      k += 2;
      continue;
    }
    if (c === '"' || c === "'") {
      quoted = true;
      dq = c;
      k++;
      continue;
    }
    delim += c;
    k++;
  }
  if (!delim) return null;
  return { delim, stripTabs, quoted, endIdx: k, headerText: src.slice(idx, k) };
}

function isSimpleBashAssignmentWord(word) {
  const eq = word.indexOf('=');
  if (eq <= 0) return false;
  const lhsEnd = word[eq - 1] === '+' ? eq - 1 : eq;
  return lhsEnd > 0 && /^[A-Za-z_]\w*$/.test(word.slice(0, lhsEnd));
}

function isBashPrefixAssignmentToken(val) {
  if (!val || !/[A-Za-z_]/.test(val[0])) return false;
  let k = 1;
  while (k < val.length && /\w/.test(val[k])) k++;
  if (val[k] === '[') {
    let depth = 1;
    k++;
    while (k < val.length && depth > 0) {
      if (val[k] === '[') depth++;
      else if (val[k] === ']') depth--;
      k++;
    }
    if (depth !== 0) return false;
  }
  if (val[k] === '+') k++;
  return val[k] === '=';
}

/**
 * Single-pass O(N) iterative structural parser (zero JS call-stack recursion).
 *
 * Produces `{ rootBuf, rootHeredocs, groups, markerPrefix, markerSuffix, markerRe, depthExceeded }` where:
 * - `rootBuf` is the top-level preprocessed command text with child groups replaced by unique
 *   per-parse sentinel markers (`${markerPrefix}<id>${markerSuffix}`).
 * - `groups` is an array indexed by `<id>` of `{ id, kind, buf, raw, isAssignmentRhs, heredocs,
 *   hasNonAscii, closed }`.
 * - Each heredoc entry holds `{ sourceText, bodyStart, bodyEnd, quoted, offset, substGroupIds }`,
 *   storing O(1) index bounds into `sourceText` so deeply nested heredocs never slice O(N^2) strings.
 */
export function parseShellStructure(rawCommand, shell = 'bash', options = {}) {
  const topSrc = String(rawCommand ?? '');
  const ps = shell === 'powershell';
  const isCmd = shell === 'cmd';
  const posixShell = Boolean(options.posixShell);
  const posixParamQuotes = Boolean(options.posixParamQuotes || posixShell);
  const posixCrLfContinue = Boolean(options.posixCrLfContinue);
  const extglobBang = Boolean(options.extglobBang && !posixShell);
  const psMidHashMode = options.psMidHashMode ?? 'exact';
  const psHereStringMode = options.psHereStringMode ?? 'exact';
  const psStopParseMode = options.psStopParseMode ?? 'exact';
  const psBacktickNlMode = options.psBacktickNlMode ?? 'exact';
  const { markerPrefix, markerSuffix, markerRe } = chooseUniqueMarker(topSrc);

  const groups = [];
  let rootBuf = '';
  let rootHeredocs = [];
  let depthExceeded = false;
  let parseBudgetExceeded = false;
  let totalReparseChars = 0;
  const maxReparseChars = Math.max(256, topSrc.length * ARITH_REPARSE_BUDGET_FACTOR);
  const ambiguities = {
    dquoteParamSingleQuote: false,
    bangExtglob: false,
    posixCrLfContinue: false,
    psMidHashQuote: false,
    psMidHashExec: false,
    psHereStringAsHere: false,
    psHereStringAsLiteral: false,
    psStopParseActive: false,
    psStopParseLiteral: false,
    psBacktickNlBreak: false,
    psBacktickNlContinue: false,
    psBacktickNlEscape: false,
  };

  // Iterative queue for POSIX backtick unescaped sub-parses (avoids JS recursion)
  const parseQueue = [{ text: topSrc, targetGroupId: null, depth: 0 }];
  // Memoization cache for repeated simple backtick bodies (e.g. `` `a` `` x 40,000)
  const simpleBacktickCache = new Map();

  for (let pqIdx = 0; pqIdx < parseQueue.length; pqIdx++) {
    if (parseBudgetExceeded) break;
    const task = parseQueue[pqIdx];
    const src = task.text;

    if (task.depth > MAX_BACKTICK_NEST_DEPTH) {
      depthExceeded = true;
      if (task.targetGroupId !== null) {
        groups[task.targetGroupId].buf = src;
      }
      continue;
    }

    if (
      task.targetGroupId !== null &&
      src.length <= 64 &&
      !src.includes('$(') &&
      !src.includes('`') &&
      !src.includes('<<') &&
      simpleBacktickCache.has(src)
    ) {
      const cached = simpleBacktickCache.get(src);
      const rec = groups[task.targetGroupId];
      rec.buf = cached.buf;
      rec.heredocs = [];
      rec.hasNonAscii = cached.hasNonAscii;
      continue;
    }

    const disprovedArithStarts = new Set();
    let arithPass = 0;

    for (;;) {
      const savedGroupsLen = groups.length;
      const savedQueueLen = parseQueue.length;
      const newlyDisproved = [];

    const makeFrame = (type, extra = {}) => ({
      type, // 'top' | 'subst' | 'backtick_raw' | 'group' | 'block' | 'array' | 'arith_bracket' | 'heredoc_body'
      id: null,
      chunks: [],
      bufLen: 0,
      startIdx: 0,
      isAssignmentRhs: false,
      maybeArithOuter: false,
      isArithCandidate: false,
      isForArith: false,
      arithOuterId: null,
      arithOpenIdx: -1,
      suppressedArithSyntax: false,
      inDoubleQuote: false,
      inDoubleBracket: false,
      restoreWordStartOnClose: false,
      heredocs: ps || isCmd ? EMPTY_ARR : [],
      quote: null, // null | '"' | "'" | 'ansic' | 'ps_here_dquote' | 'ps_dquote_brace_var' | 'ps_brace_var'
      ansicTruncated: false,
      psHereHasNonAscii: false,
      hasNonAscii: false,
      atWordStart: true,
      atCmdStart: true,
      afterForKeyword: false,
      afterFuncParens: false,
      wordBuf: '',
      wordHasContent: false,
      wordIsPlain: true,
      caseStack: ps || isCmd ? EMPTY_ARR : [], // Bash: 'expect_word' | 'expect_in' | 'in_pattern' | 'in_body'
      casePatternParenDepth: 0,
      doubleBracketDepth: 0,
      paramBraceStack: ps || isCmd ? EMPTY_ARR : [], // Bash `${...}` stack of `{ outerDquote: boolean }`
      dquoteParamBraceCount: 0,
      plainBraceDepth: 0,
      arraySubscriptDepth: 0,
      sawClosedArraySubscript: false,
      isArrayAssignWord: false,
      // PowerShell comment / expression-mode tracking
      psStmtMode: 'start', // 'start' | 'expr' | 'cmd'
      psInLabelMode: false,
      psInCompoundStmt: false,
      psLastCompoundKw: '',
      psSawDoBlock: false,
      psClosesStmt: false,
      psInNumberCandidate: false,
      psWordIsVar: false,
      psWordIsParam: false,
      psParamAtStmtStart: false,
      psWordIsLabelDef: false,
      psCanDotOrIndex: false,
      psAfterDot: false,
      psInMemberIdent: false,
      psIndexDepth: 0,
      psAfterParamColon: false,
      psAfterRedir: false,
      psAfterCloseDelim: false,
      psAfterTypeLiteral: false,
      psWordStartedBracket: false,
      psBracketDepth: 0,
      psAfterComma: false,
      psQuoteStartedAtWordStart: false,
      psStartedAtWordStart: true,
      // Fields for 'heredoc_body' frames
      ownerFrame: null,
      delim: '',
      stripTabs: false,
      quoted: false,
      offset: 0,
      bodyStart: 0,
      substGroupIds: type === 'heredoc_body' ? [] : EMPTY_ARR,
      ...extra,
    });

    const pendingHeredocs = [];
    let psLastScannedHashLineEnd = -1;
    let psLastHashLineHasQuote = false;
    let psLastHashLineHasExec = false;
    let psLastHashLineHasNextLine = false;

    const resetPsWordFlags = (frame) => {
      frame.psInNumberCandidate = false;
      frame.psWordIsVar = false;
      frame.psWordIsParam = false;
      frame.psParamAtStmtStart = false;
      frame.psWordIsLabelDef = false;
      frame.psCanDotOrIndex = false;
      frame.psAfterDot = false;
      frame.psInMemberIdent = false;
      frame.psWordStartedBracket = false;
      frame.psAfterTypeLiteral = false;
      frame.psBracketDepth = 0;
    };

    const isPsExprTokenComplete = (
      frame,
      { allowNumber = true, forHereString = false, forBacktick = false } = {},
    ) => {
      if (frame.atWordStart) return true;
      if (frame.psInMemberIdent) return true;
      if (frame.psWordIsVar && (frame.psStmtMode === 'expr' || frame.psIndexDepth > 0 || frame.psBracketDepth > 0)) {
        return true;
      }
      if (allowNumber && frame.psInNumberCandidate) {
        if (forBacktick) return false;
        if (forHereString && frame.wordBuf.endsWith('.')) return false;
        return PS_VALID_NUM_RE.test(frame.wordBuf);
      }
      return false;
    };

    const isPsCommentPosition = (frame) => isPsExprTokenComplete(frame, { allowNumber: true });

    const isPsHereStringGuaranteed = (frame) =>
      isPsExprTokenComplete(frame, { allowNumber: false, forHereString: true });

    const isPsStopParseGuaranteed = (frame) =>
      (frame.atWordStart || frame.psInMemberIdent) &&
      (frame.psStmtMode === 'cmd' || frame.psStmtMode === 'start') &&
      frame.psIndexDepth === 0 &&
      !frame.psAfterComma &&
      !frame.psAfterParamColon &&
      !frame.psAfterRedir &&
      !frame.psAfterCloseDelim;

    const emit = (frame, text) => {
      if (!text) return;
      frame.chunks.push(text);
      frame.bufLen += text.length;
      if (!frame.hasNonAscii && /[^\x00-\x7F]/.test(text)) {
        frame.hasNonAscii = true;
      }
    };

    const resetWord = (frame) => {
      frame.wordBuf = '';
      frame.wordHasContent = false;
      frame.wordIsPlain = true;
      frame.sawClosedArraySubscript = false;
      frame.isArrayAssignWord = false;
    };

    const finalizeWord = (frame) => {
      if (!frame.wordHasContent) return;
      const w = frame.wordBuf;
      const plain = frame.wordIsPlain;
      const arrayAssign = frame.isArrayAssignWord;
      const wasNumCand = frame.psInNumberCandidate;
      resetWord(frame);

      if (ps) {
        const low = plain ? w.toLowerCase() : '';
        if (plain && PS_COMPOUND_KEYWORDS.has(low)) {
          if (frame.psStmtMode === 'start' || low === 'elseif' || low === 'else' || low === 'catch' || low === 'finally' || low === 'while' || low === 'until') {
            frame.psInCompoundStmt = true;
            frame.psLastCompoundKw = low;
          }
        }
        if (frame.psStmtMode === 'start') {
          if (plain && PS_RESTART_KEYWORDS.has(low)) {
            frame.psStmtMode = 'start';
          } else if (plain && PS_LABEL_KEYWORDS.has(low)) {
            frame.psStmtMode = 'start';
            frame.psInLabelMode = true;
          } else if (wasNumCand && PS_VALID_NUM_RE.test(w)) {
            frame.psStmtMode = 'expr';
          } else {
            frame.psStmtMode = 'cmd';
          }
        }
        frame.psInNumberCandidate = false;
        return;
      }
      if (isCmd) return;

      if (plain && w === ']]' && frame.doubleBracketDepth > 0) {
        frame.doubleBracketDepth--;
        frame.atCmdStart = false;
        return;
      }

      const cs = frame.caseStack;
      const topState = cs.length > 0 ? cs[cs.length - 1] : null;

      if (topState === 'expect_word') {
        cs[cs.length - 1] = 'expect_in';
        frame.atCmdStart = false;
        return;
      }
      if (topState === 'expect_in') {
        if (plain && w === 'in') {
          cs[cs.length - 1] = 'in_pattern';
          frame.atCmdStart = true;
        } else {
          cs.pop();
          frame.atCmdStart = false;
        }
        return;
      }
      if (plain && w === 'esac' && frame.atCmdStart && cs.length > 0) {
        cs.pop();
        frame.atCmdStart = false;
        return;
      }
      if (topState === 'in_pattern') {
        frame.atCmdStart = false;
        return;
      }
      if (frame.atCmdStart) {
        if (!posixShell && plain && w === '[[') {
          frame.doubleBracketDepth++;
          frame.atCmdStart = false;
          return;
        }
        if (plain && w === 'for') {
          frame.afterForKeyword = true;
          frame.atCmdStart = false;
          return;
        }
        if (plain && w === 'case') {
          cs.push('expect_word');
          frame.atCmdStart = false;
          return;
        }
        if (arrayAssign || (plain && (BASH_CMD_START_KEYWORDS.has(w) || isSimpleBashAssignmentWord(w)))) {
          // Stay at command start
          return;
        }
        frame.atCmdStart = false;
      }
      frame.afterForKeyword = false;
    };

    const root = makeFrame('top');
    const stack = [root];

    // Map<delim, Array<stackIndex>> for O(1) active heredoc delimiter lookup at line starts
    const activeHeredocDelims = new Map();
    let activeStripTabHeredocs = 0;

    const registerHeredocDelim = (hdFrame, stackIdx) => {
      let list = activeHeredocDelims.get(hdFrame.delim);
      if (!list) {
        list = [];
        activeHeredocDelims.set(hdFrame.delim, list);
      }
      list.push(stackIdx);
      if (hdFrame.stripTabs) activeStripTabHeredocs++;
    };

    const unregisterHeredocDelim = (hdFrame, stackIdx) => {
      const list = activeHeredocDelims.get(hdFrame.delim);
      if (list) {
        const pos = list.lastIndexOf(stackIdx);
        if (pos !== -1) list.splice(pos, 1);
        if (list.length === 0) activeHeredocDelims.delete(hdFrame.delim);
      }
      if (hdFrame.stripTabs) activeStripTabHeredocs--;
    };

    const findMatchingHeredocStackIdx = (line) => {
      const exact = activeHeredocDelims.get(line);
      if (exact && exact.length > 0) {
        return exact[exact.length - 1];
      }
      if (activeStripTabHeredocs > 0 && line.startsWith('\t')) {
        const stripped = line.replace(/^\t+/, '');
        const list = activeHeredocDelims.get(stripped);
        if (list && list.length > 0) {
          for (let k = list.length - 1; k >= 0; k--) {
            if (stack[list[k]]?.stripTabs) return list[k];
          }
        }
      }
      return -1;
    };

    const pushChild = (type, openIdx, extra = {}, { emitMarkerToParent = true } = {}) => {
      const parent = stack[stack.length - 1];
      const id = groups.length;
      const recordKind = type === 'backtick_raw' ? 'backtick' : type === 'arith_bracket' ? 'arith' : type;
      const child = makeFrame(type, {
        id,
        startIdx: openIdx,
        ...extra,
      });
      groups.push({
        id,
        kind: recordKind,
        buf: '',
        raw: '',
        isAssignmentRhs: Boolean(child.isAssignmentRhs),
        heredocs: [],
        hasNonAscii: false,
        closed: false,
      });
      if (emitMarkerToParent && parent.type !== 'heredoc_body') {
        if (ps && parent.quote === null && (type === 'block' || type === 'group') && parent.bufLen > 0) {
          const prevChunk = parent.chunks[parent.chunks.length - 1];
          const prevLast = prevChunk[prevChunk.length - 1];
          if (
            prevLast &&
            !isPsWhitespace(prevLast) &&
            prevLast !== '\n' &&
            prevLast !== '\r' &&
            prevLast !== ';' &&
            prevLast !== '|' &&
            prevLast !== '&' &&
            prevLast !== '(' &&
            prevLast !== '{' &&
            prevLast !== '[' &&
            prevLast !== '.' &&
            prevLast !== ','
          ) {
            emit(parent, ' ');
          }
        }
        emit(parent, `${markerPrefix}${id}${markerSuffix}`);
        parent.atWordStart = false;
        parent.wordHasContent = true;
        parent.wordIsPlain = false;
      } else if (parent.type === 'heredoc_body') {
        parent.substGroupIds.push(id);
      }
      stack.push(child);
      return child;
    };

    const popChild = (rawEndIdx, closed = true) => {
      const child = stack.pop();
      const parent = stack[stack.length - 1];
      if (child.type === 'heredoc_body') {
        unregisterHeredocDelim(child, stack.length);
        child.ownerFrame.heredocs.push({
          sourceText: src,
          bodyStart: child.bodyStart,
          bodyEnd: rawEndIdx,
          quoted: child.quoted,
          offset: child.offset,
          substGroupIds: child.substGroupIds,
        });
        return null;
      }

      const rec = groups[child.id];
      const joined = child.chunks.join('');
      rec.hasNonAscii = child.hasNonAscii;
      rec.heredocs = child.heredocs;
      rec.closed = closed;
      rec.raw = closed && rawEndIdx - child.startIdx <= 64 ? src.slice(child.startIdx, rawEndIdx) : '';

      if (child.type === 'backtick_raw') {
        // Queue POSIX-unescaped backtick body for iterative parsing (no recursion)
        parseQueue.push({ text: joined, targetGroupId: child.id, depth: task.depth + 1 });
        rec.buf = joined;
      } else {
        rec.buf = joined;
      }

      if (parent) {
        if (child.hasNonAscii) parent.hasNonAscii = true;
        if (!ps && !isCmd && child.type === 'group' && closed && joined.trim() === '') {
          parent.afterFuncParens = true;
        }
        if (closed && parent.quote === null) {
          // Bash: `)` closing a standalone subshell/arithmetic `(...)`/`((...))` opened at word start
          // outside `[[ ... ]]` starts a new word (next `#` begins a comment). Groups inside `[[ ... ]]`,
          // extglobs `@(...)`, process substitutions `<(...)`, and `$(...)` stay inside the current word.
          // PowerShell: `(...)`, `@(...)`, `{...}` always terminate a token on close;
          // `$(...)` terminates a token ONLY when opened at a word/expr boundary (not mid-word like `1$(1)#` or `echo a$(1)#`).
          if (ps) {
            if (child.type === 'group' || child.type === 'block') {
              parent.atWordStart = true;
              resetWord(parent);
              if (child.psClosesStmt) {
                parent.psCanDotOrIndex = false;
                parent.psStmtMode = 'start';
                parent.psInLabelMode = false;
                parent.psInCompoundStmt = false;
                parent.psLastCompoundKw = '';
              } else {
                parent.psCanDotOrIndex = true;
              }
              const afterCh = src[rawEndIdx];
              if (
                afterCh !== undefined &&
                (child.psClosesStmt || (afterCh !== '.' && afterCh !== '[')) &&
                !isPsWhitespace(afterCh) &&
                afterCh !== '\n' &&
                afterCh !== '\r' &&
                afterCh !== ';' &&
                afterCh !== '|' &&
                afterCh !== '&' &&
                afterCh !== ')' &&
                afterCh !== '}'
              ) {
                emit(parent, ' ');
              }
            } else if (child.type === 'subst') {
              if (child.psStartedAtWordStart) {
                parent.atWordStart = true;
                parent.psCanDotOrIndex = true;
              } else {
                parent.atWordStart = false;
                parent.psCanDotOrIndex = false;
              }
            }
          } else if (!isCmd) {
            if (child.type === 'group' && child.restoreWordStartOnClose) {
              parent.atWordStart = true;
            }
          }
        }
      }
      return rec;
    };

    const openDoubleParen = (openIdx, isSubst, assignRhs, isForArith = false, restoreWordStartOnClose = false) => {
      if (disprovedArithStarts.has(openIdx)) {
        pushChild(
          isSubst ? 'subst' : 'group',
          openIdx,
          { isAssignmentRhs: assignRhs, restoreWordStartOnClose },
          { emitMarkerToParent: true },
        );
        pushChild(
          'group',
          openIdx + (isSubst ? 2 : 1),
          { isAssignmentRhs: false, isArithCandidate: false, restoreWordStartOnClose: true },
          { emitMarkerToParent: true },
        );
        return;
      }
      const outer = pushChild(
        isSubst ? 'subst' : 'group',
        openIdx,
        { isAssignmentRhs: assignRhs, maybeArithOuter: true, restoreWordStartOnClose },
        { emitMarkerToParent: true },
      );
      pushChild(
        'group',
        openIdx + (isSubst ? 2 : 1),
        {
          isAssignmentRhs: false,
          isArithCandidate: true,
          isForArith,
          arithOuterId: outer.id,
          arithOpenIdx: openIdx,
          restoreWordStartOnClose: true,
        },
        { emitMarkerToParent: true },
      );
    };

    for (let i = 0; i < src.length; i++) {
      // 0. Check active Bash heredoc delimiters at every line start in O(1)
      if (activeHeredocDelims.size > 0 && (i === 0 || src[i - 1] === '\n')) {
        let lineEnd = src.indexOf('\n', i);
        if (lineEnd === -1) lineEnd = src.length;
        const line = src.slice(i, lineEnd).replace(/\r$/, '');
        const matchIdx = findMatchingHeredocStackIdx(line);
        if (matchIdx !== -1) {
          // Close any unclosed frames nested inside this heredoc body before closing the heredoc itself
          while (stack.length - 1 > matchIdx) {
            popChild(i, false);
          }
          popChild(i, true);
          // If another queued heredoc sits directly beneath on the stack, its body starts on the next line
          const newTop = stack[stack.length - 1];
          if (newTop && newTop.type === 'heredoc_body') {
            newTop.bodyStart = lineEnd < src.length ? lineEnd + 1 : src.length;
          }
          i = lineEnd;
          continue;
        }
        // Quoted heredoc body: skip the entire non-delimiter line in O(lineLen)
        const curTop = stack[stack.length - 1];
        if (curTop.type === 'heredoc_body' && curTop.quoted) {
          i = lineEnd;
          continue;
        }
      }

      const frame = stack[stack.length - 1];
      const ch = src[i];
      const next = src[i + 1];

      // 1a. Inside unquoted Bash heredoc body: extract nested `$(...)`, `$((...))`, `$[...]`, `` `...` ``
      if (frame.type === 'heredoc_body') {
        if (ch === '\\' && i + 1 < src.length) {
          i++;
          continue;
        }
        if (ch === '$' && next === '(') {
          if (src[i + 2] === '(') {
            openDoubleParen(i, true, false);
            i += 2;
          } else {
            pushChild('subst', i, { isAssignmentRhs: false });
            i++;
          }
          continue;
        }
        if (!posixShell && ch === '$' && next === '[') {
          pushChild('arith_bracket', i, { isArithCandidate: true });
          i++;
          continue;
        }
        if (ch === '`') {
          pushChild('backtick_raw', i, { isAssignmentRhs: false, inDoubleQuote: false });
          continue;
        }
        continue;
      }

      // 1b. Inside raw Bash backtick `` `...` ``: apply POSIX backtick unescaping until unescaped `` ` ``
      if (frame.type === 'backtick_raw') {
        if (ch === '\\' && i + 1 < src.length) {
          if (next === '\\' || next === '`' || next === '$' || (frame.inDoubleQuote && next === '"')) {
            emit(frame, next);
          } else {
            emit(frame, ch + next);
          }
          i++;
          continue;
        }
        if (ch === '`') {
          popChild(i + 1, true);
          continue;
        }
        emit(frame, ch);
        continue;
      }

      // 1c. Inside PowerShell double-quoted here-string `@"\n...\n"@` (preserves body for nested iex/exec inspection)
      if (frame.quote === 'ps_here_dquote') {
        const atLineStart = i === 0 || src[i - 1] === '\n' || src[i - 1] === '\r';
        if (atLineStart && isPsDoubleQuote(ch) && next === '@') {
          frame.quote = null;
          frame.atWordStart = true;
          frame.psCanDotOrIndex = true;
          emit(frame, '"');
          i++;
          continue;
        }
        if (ch === '`' && i + 1 < src.length) {
          emit(frame, isPsDoubleQuote(next) ? '`"' : ch + next);
          i++;
          continue;
        }
        if (ch === '$' && next === '(') {
          pushChild('subst', i, { isAssignmentRhs: false });
          i++;
          continue;
        }
        if (isPsDoubleQuote(ch)) {
          emit(frame, '`"');
          continue;
        }
        emit(frame, ch);
        continue;
      }

      // 1d. Inside PowerShell double-quoted braced variable `"${var}"` (closes on unescaped `}`)
      if (frame.quote === 'ps_dquote_brace_var') {
        if (ch === '`' && i + 1 < src.length) {
          emit(frame, isPsDoubleQuote(next) ? '`"' : ch + next);
          i++;
          continue;
        }
        if (ch === '}') {
          emit(frame, '}');
          frame.quote = '"';
          continue;
        }
        if (isPsDoubleQuote(ch)) {
          emit(frame, '`"');
          continue;
        }
        emit(frame, ch);
        continue;
      }

      // 1e. Inside PowerShell unquoted braced variable `${var}` (closes on unescaped `}`)
      if (frame.quote === 'ps_brace_var') {
        if (ch === '`' && i + 1 < src.length) {
          emit(frame, ch + next);
          i++;
          continue;
        }
        if (ch === '}') {
          emit(frame, '}');
          frame.quote = null;
          frame.atWordStart = false;
          frame.psWordIsVar = true;
          frame.psCanDotOrIndex = true;
          frame.wordHasContent = true;
          frame.wordIsPlain = false;
          continue;
        }
        if (isPsDoubleQuote(ch)) {
          emit(frame, '`"');
          continue;
        }
        if (isPsSingleQuote(ch)) {
          emit(frame, "`'");
          continue;
        }
        emit(frame, ch);
        continue;
      }

      // 2. Inside Bash ANSI-C single quotes `$'...'` (decoded per Bash rules and normalized to `"..."`)
      // Inside `"${...}"`, Bash still evaluates command substitutions (`$(...)`, `$((...))`, `$[...]`, backticks)
      if (frame.quote === 'ansic') {
        if (ch === '\\' && i + 1 < src.length) {
          const dec = decodeAnsiCEscape(src, i);
          if (dec.isNul) {
            frame.ansicTruncated = true;
          } else if (!frame.ansicTruncated) {
            let out = '';
            for (let k = 0; k < dec.text.length; k++) {
              const dc = dec.text[k];
              out += dc === '"' || dc === '\\' || dc === '$' || dc === '`' ? `\\${dc}` : dc;
            }
            emit(frame, out);
          }
          i = dec.nextIdx;
          continue;
        }
        if (ch === "'") {
          emit(frame, frame.dquoteParamBraceCount > 0 ? '\\"' : '"');
          frame.quote = null;
          frame.ansicTruncated = false;
          frame.atWordStart = false;
          frame.wordHasContent = true;
          frame.wordIsPlain = false;
          continue;
        }
        if (frame.dquoteParamBraceCount > 0) {
          if (ch === '$' && next === '$') {
            if (!frame.ansicTruncated) emit(frame, '\\$\\$');
            i++;
            continue;
          }
          if (ch === '$' && next === '(') {
            const assignRhs = isPrecededByAssignment(frame.chunks);
            if (src[i + 2] === '(') {
              openDoubleParen(i, true, assignRhs);
              i += 2;
            } else {
              pushChild('subst', i, { isAssignmentRhs: assignRhs });
              i++;
            }
            continue;
          }
          if (!posixShell && ch === '$' && next === '[') {
            pushChild('arith_bracket', i, { isArithCandidate: true });
            i++;
            continue;
          }
          if (ch === '`') {
            const assignRhs = isPrecededByAssignment(frame.chunks);
            pushChild('backtick_raw', i, { isAssignmentRhs: assignRhs, inDoubleQuote: true });
            continue;
          }
        }
        if (!frame.ansicTruncated) {
          emit(frame, ch === '"' || ch === '$' || ch === '`' ? `\\${ch}` : ch);
        }
        continue;
      }

      // 3. Inside single quotes `'...'` (PowerShell also accepts U+2018..U+201B and doubled single-quote escapes)
      if (frame.quote === "'") {
        if (ps) {
          if (isPsSingleQuote(ch)) {
            if (isPsSingleQuote(next)) {
              emit(frame, "''");
              i++;
              continue;
            }
            emit(frame, "'");
            frame.quote = null;
            const endTok = frame.psQuoteStartedAtWordStart;
            frame.atWordStart = endTok;
            frame.psCanDotOrIndex = endTok;
            continue;
          }
          emit(frame, ch);
          continue;
        }
        if (!isCmd && frame.dquoteParamBraceCount > 0) {
          // Inside `"${...}"`, Bash keeps `'` as literal characters for `:-`/`+`/`=`/`%`/`#` while
          // still evaluating command substitutions and double-quote escapes (`\\`, `\"`, `\$`, `` \` ``, `\<newline>`).
          if (ch === '\\' && (next === '\n' || (next === '\r' && src[i + 2] === '\n'))) {
            i += next === '\r' ? 2 : 1;
            continue;
          }
          if (ch === '\\' && i + 1 < src.length && (next === '\\' || next === '"' || next === '$' || next === '`')) {
            emit(frame, ch + next);
            i++;
            continue;
          }
          if (ch === '$' && next === '(') {
            const assignRhs = isPrecededByAssignment(frame.chunks);
            if (src[i + 2] === '(') {
              openDoubleParen(i, true, assignRhs);
              i += 2;
            } else {
              pushChild('subst', i, { isAssignmentRhs: assignRhs });
              i++;
            }
            continue;
          }
          if (!posixShell && ch === '$' && next === '[') {
            pushChild('arith_bracket', i, { isArithCandidate: true });
            i++;
            continue;
          }
          if (ch === '`') {
            const assignRhs = isPrecededByAssignment(frame.chunks);
            pushChild('backtick_raw', i, { isAssignmentRhs: assignRhs, inDoubleQuote: true });
            continue;
          }
        }
        if (ch === "'") {
          emit(frame, "'");
          frame.quote = null;
          frame.atWordStart = false;
          frame.wordHasContent = true;
          frame.wordIsPlain = false;
          continue;
        }
        if (!isCmd && frame.dquoteParamBraceCount > 0 && (ch === '"' || ch === '\\')) {
          emit(frame, `\\${ch}`);
        } else {
          emit(frame, ch);
        }
        continue;
      }

      // 4. Inside double quotes `"..."` (PowerShell also accepts U+201C..U+201E and doubled double-quote escapes)
      if (frame.quote === '"') {
        if (!ps && !isCmd && ch === '\\' && next === '\n') {
          i += 1;
          continue;
        }
        if (!ps && !isCmd && ch === '\\' && next === '\r' && src[i + 2] === '\n') {
          ambiguities.posixCrLfContinue = true;
          if (posixCrLfContinue) {
            i += 2;
            continue;
          }
          emit(frame, '\\\r');
          i++;
          continue;
        }
        if (ps && ch === '`' && i + 1 < src.length) {
          emit(frame, isPsDoubleQuote(next) ? '`"' : ch + next);
          i++;
          continue;
        }
        if (!ps && !isCmd && ch === '\\' && i + 1 < src.length) {
          emit(frame, ch + next);
          i++;
          continue;
        }
        if (ps ? isPsDoubleQuote(ch) : ch === '"') {
          if (ps && isPsDoubleQuote(next)) {
            emit(frame, '`"');
            i++;
            continue;
          }
          emit(frame, !ps && !isCmd && frame.dquoteParamBraceCount > 0 ? '\\"' : '"');
          frame.quote = null;
          if (ps) {
            const endTok = frame.psQuoteStartedAtWordStart;
            frame.atWordStart = endTok;
            frame.psCanDotOrIndex = endTok;
          } else {
            frame.atWordStart = false;
          }
          frame.wordHasContent = true;
          frame.wordIsPlain = false;
          continue;
        }
        // Inside double quotes, Bash `$$` is the PID parameter (never combines with following `(`/`{`/`[`/`'`)
        if (!ps && !isCmd && ch === '$' && next === '$') {
          emit(frame, '$$');
          i++;
          continue;
        }
        // Inside double quotes, `${...}` tracks inner quotes (Bash) or braced variable names (PowerShell)
        if (ps && ch === '$' && next === '{') {
          emit(frame, '${');
          frame.quote = 'ps_dquote_brace_var';
          i++;
          continue;
        }
        if (!ps && !isCmd && ch === '$' && next === '{') {
          emit(frame, '${');
          frame.paramBraceStack.push({ outerDquote: true });
          frame.dquoteParamBraceCount++;
          frame.quote = null;
          i++;
          continue;
        }
        // Inside double quotes, `$(...)` / `$((...))` / `$[...]` (Bash & PS) and `` `...` `` (Bash) execute!
        if (!isCmd && ch === '$' && next === '(') {
          const assignRhs = isPrecededByAssignment(frame.chunks);
          if (!ps && src[i + 2] === '(') {
            openDoubleParen(i, true, assignRhs);
            i += 2;
          } else {
            pushChild('subst', i, { isAssignmentRhs: assignRhs });
            i++;
          }
          continue;
        }
        if (!ps && !isCmd && !posixShell && ch === '$' && next === '[') {
          pushChild('arith_bracket', i, { isArithCandidate: true });
          i++;
          continue;
        }
        if (!ps && !isCmd && ch === '`') {
          const assignRhs = isPrecededByAssignment(frame.chunks);
          pushChild('backtick_raw', i, { isAssignmentRhs: assignRhs, inDoubleQuote: true });
          continue;
        }
        emit(frame, ch);
        continue;
      }

      // 5. Outside quotes: check closing delimiters for current non-top frame

      // 5a. Legacy Bash `$[ ... ]` arithmetic bracket
      if (frame.type === 'arith_bracket' && ch === ']') {
        popChild(i + 1, true);
        continue;
      }

      // 5b. Bash `case ... in <pat>)` pattern-arm terminator vs closing `)`
      if (ch === ')') {
        // Handle `esac)` where `esac` immediately precedes closing `)` of `$(...)` / `(...)`
        if (!ps && !isCmd && frame.wordHasContent) {
          finalizeWord(frame);
        }
        if (!ps && !isCmd && frame.caseStack.length > 0 && frame.caseStack[frame.caseStack.length - 1] === 'in_pattern') {
          if (frame.casePatternParenDepth > 0) {
            frame.casePatternParenDepth--;
            emit(frame, ')');
            frame.atWordStart = false;
            continue;
          }
          frame.caseStack[frame.caseStack.length - 1] = 'in_body';
          emit(frame, ') ; ');
          frame.atWordStart = true;
          frame.atCmdStart = true;
          resetWord(frame);
          continue;
        }
        if (frame.type === 'subst' || frame.type === 'group' || frame.type === 'array') {
          const parent = stack[stack.length - 2];
          // Check if closing inner group of `$(( ... ))` or `(( ... ))` with immediate second `)`
          if (
            !ps &&
            !isCmd &&
            frame.type === 'group' &&
            frame.arithOuterId !== null &&
            frame.isArithCandidate &&
            next === ')' &&
            parent &&
            parent.id === frame.arithOuterId &&
            parent.maybeArithOuter &&
            parent.chunks.length === 1
          ) {
            const innerRec = popChild(i + 1, true);
            innerRec.kind = 'arith';
            const outerRec = popChild(i + 2, true);
            outerRec.kind = 'arith';
            i++;
            continue;
          }
          // Otherwise, if this was the inner group of `$((...` or `((...`, disprove outer arithmetic.
          // Record its opening offset so this task can reparse disproved spans in O(N) without subtree duplication.
          if (parent && frame.arithOuterId !== null && parent.id === frame.arithOuterId) {
            parent.maybeArithOuter = false;
            if (frame.suppressedArithSyntax && frame.arithOpenIdx >= 0 && !disprovedArithStarts.has(frame.arithOpenIdx)) {
              newlyDisproved.push(frame.arithOpenIdx);
            }
          }
          popChild(i + 1, true);

          // In `cmd`, `)` closes a parenthesized group and separates adjacent keywords such as `)do` / `)else`
          if (isCmd) {
            let k = i + 1;
            while (k < src.length && isCmdWhitespace(src[k])) k++;
            const afterElse = src[k + 4];
            if (
              src.slice(k, k + 4).toLowerCase() === 'else' &&
              (afterElse === undefined ||
                isCmdWhitespace(afterElse) ||
                afterElse === ',' ||
                afterElse === ';' ||
                afterElse === '=' ||
                afterElse === '(')
            ) {
              emit(stack[stack.length - 1], ' & ');
            } else {
              emit(stack[stack.length - 1], ' ');
            }
          }
          continue;
        }
      }

      // 5c. Closing `}` — in Bash, `${...}` parameter expansion closes first (bare `{` inside `${...}` never nests),
      // then plain brace expansions `{a,b}`, then `block` frames
      if (ch === '}') {
        if (frame.paramBraceStack.length > 0) {
          const pb = frame.paramBraceStack.pop();
          emit(frame, '}');
          if (pb.outerDquote) {
            frame.dquoteParamBraceCount--;
            frame.quote = '"';
          } else {
            frame.atWordStart = false;
            frame.wordHasContent = true;
            frame.wordIsPlain = false;
          }
          continue;
        }
        if (frame.plainBraceDepth > 0) {
          frame.plainBraceDepth--;
          emit(frame, '}');
          frame.atWordStart = false;
          frame.wordHasContent = true;
          frame.wordIsPlain = false;
          continue;
        }
        if (frame.type === 'block') {
          finalizeWord(frame);
          popChild(i + 1, true);
          continue;
        }
      }

      // 5d. PowerShell label-to-Generic fallback (`:x'`, `:x"`, `:x\``, `:x#`, `:x<`):
      // When a `:label` candidate hits a non-identifier, non-delimiter character, PowerShell 5.1
      // degrades it to a Generic token and consumes that single character literally (never opening
      // a quote/backtick escape or comment on that first character).
      if (ps && frame.psWordIsLabelDef && !PS_IDENT_CH_RE.test(ch)) {
        const isLabelTerm =
          isPsWhitespace(ch) ||
          ch === '\n' ||
          ch === '\r' ||
          ch === ';' ||
          ch === '|' ||
          ch === '&' ||
          ch === '(' ||
          ch === ')' ||
          ch === '{' ||
          ch === '}' ||
          ch === ',' ||
          ch === '>';
        frame.psWordIsLabelDef = false;
        if (!isLabelTerm) {
          if (isPsSingleQuote(ch)) emit(frame, "`'");
          else if (isPsDoubleQuote(ch)) emit(frame, '`"');
          else if (ch === '`') emit(frame, '``');
          else emit(frame, ch);
          if (frame.psStmtMode === 'start') frame.psStmtMode = 'cmd';
          frame.atWordStart = false;
          frame.wordHasContent = true;
          frame.wordIsPlain = false;
          continue;
        }
      }

      // 6. PowerShell here-strings `@'\n...\n'@` and `@"\n...\n"@`
      // Guaranteed boundaries (`atWordStart`, `-Param:@'`, confirmed expr operators/type casts) parse as here-strings;
      // any attached non-guaranteed `@'`/`@"` evaluates BOTH literal and here-string interpretations so neither
      // direction (swallowing vs quote-trap) can bypass the guard.
      if (ps && ch === '@' && (isPsSingleQuote(next) || isPsDoubleQuote(next))) {
        let k = i + 2;
        while (k < src.length && isPsWhitespace(src[k])) k++;
        if (src[k] === '\n' || src[k] === '\r') {
          const guaranteed = isPsHereStringGuaranteed(frame);
          let parseAsHere = guaranteed;
          if (psHereStringMode === 'here') {
            parseAsHere = true;
          } else if (psHereStringMode === 'literal') {
            parseAsHere = frame.atWordStart;
          } else if (!guaranteed) {
            ambiguities.psHereStringAsHere = true;
          }
          if (parseAsHere) {
            if (frame.psStmtMode === 'start') frame.psStmtMode = 'expr';
            frame.psAfterComma = false;
            frame.psAfterParamColon = false;
            frame.psAfterRedir = false;
            frame.psAfterCloseDelim = false;
            resetPsWordFlags(frame);
            const bodyStart = src[k] === '\r' && src[k + 1] === '\n' ? k + 2 : k + 1;
            frame.atWordStart = false;
            if (isPsSingleQuote(next)) {
              let j = bodyStart;
              let closed = false;
              let bodyEnd = src.length;
              while (j < src.length) {
                let lineEnd = j;
                while (lineEnd < src.length && src[lineEnd] !== '\n' && src[lineEnd] !== '\r') lineEnd++;
                if (lineEnd - j >= 2 && isPsSingleQuote(src[j]) && src[j + 1] === '@') {
                  // Strip the single line break immediately preceding the closing `'@`
                  bodyEnd = j;
                  if (bodyEnd > bodyStart && src[bodyEnd - 1] === '\n') bodyEnd--;
                  if (bodyEnd > bodyStart && src[bodyEnd - 1] === '\r') bodyEnd--;
                  i = j + 1;
                  closed = true;
                  break;
                }
                j = src[lineEnd] === '\r' && src[lineEnd + 1] === '\n' ? lineEnd + 2 : lineEnd + 1;
              }
              const rawBody = src.slice(bodyStart, bodyEnd);
              const escapedBody = rawBody.includes("'") ? rawBody.replace(/'/g, "''") : rawBody;
              emit(frame, `'${escapedBody}'`);
              frame.atWordStart = true;
              frame.psCanDotOrIndex = true;
              if (!closed) break;
              continue;
            } else {
              emit(frame, '"');
              frame.quote = 'ps_here_dquote';
              frame.psHereHasNonAscii = false;
              i = bodyStart - 1;
              continue;
            }
          }
        }
      }

      // 6b. PowerShell stop-parsing token `--%` (including backtick-escaped forms like `` `--% `` / `` --`% ``):
      // Guaranteed command-argument positions parse as stop-parsing; ambiguous contexts (e.g. after `-a:`, `,`, `>`, `<`,
      // expression mode, or attached tokens) evaluate BOTH stop-parsing and literal interpretations.
      const spEnd = ps ? matchPsStopParseToken(src, i) : -1;
      if (spEnd !== -1) {
        const guaranteed = isPsStopParseGuaranteed(frame);
        let active = guaranteed;
        if (psStopParseMode === 'stop') {
          active = true;
        } else if (psStopParseMode === 'literal') {
          active = false;
        } else {
          let scan = spEnd;
          let hasExec = false;
          let hasQuoteOrMeta = false;
          while (scan < src.length && src[scan] !== '\n' && src[scan] !== '\r') {
            const sc = src[scan];
            if (!hasExec && (sc === ';' || sc === '|' || sc === '&' || (sc === '$' && src[scan + 1] === '('))) {
              hasExec = true;
            }
            if (
              !hasQuoteOrMeta &&
              (isPsSingleQuote(sc) ||
                isPsDoubleQuote(sc) ||
                sc === '`' ||
                sc === '#' ||
                sc === '(' ||
                sc === '{' ||
                sc === ';' ||
                sc === '|' ||
                sc === '&')
            ) {
              hasQuoteOrMeta = true;
            }
            if (hasExec && hasQuoteOrMeta) break;
            scan++;
          }
          if (active && hasExec) {
            ambiguities.psStopParseLiteral = true;
          } else if (!active && hasQuoteOrMeta) {
            ambiguities.psStopParseActive = true;
          }
        }
        if (active) {
          let j = spEnd;
          let inDquote = false;
          let rawHasNonAscii = false;
          while (j < src.length && src[j] !== '\n' && src[j] !== '\r') {
            if (src.charCodeAt(j) > 127) rawHasNonAscii = true;
            if (isPsDoubleQuote(src[j])) {
              inDquote = !inDquote;
            } else if (src[j] === '|' && !inDquote) {
              break;
            }
            j++;
          }
          emit(frame, ' ');
          if (rawHasNonAscii) frame.hasNonAscii = true;
          let out = '';
          if (inDquote) {
            // Unbalanced double quote: escape every tokenizer metacharacter so nothing can swallow the next line
            for (let p = spEnd; p < j; p++) {
              const sc = src[p];
              if (isPsDoubleQuote(sc)) {
                out += '`"';
              } else if (isPsSingleQuote(sc)) {
                out += "`'";
              } else if (
                sc === '`' ||
                sc === ';' ||
                sc === '&' ||
                sc === '|' ||
                sc === '<' ||
                sc === '>'
              ) {
                out += '`' + sc;
              } else {
                out += sc;
              }
            }
          } else {
            // Balanced double quotes: normalize to ASCII `"` for nested wrappers (`cmd --% /c "..."`, `bash --% -c "..."`)
            let dq = false;
            for (let p = spEnd; p < j; p++) {
              const sc = src[p];
              if (isPsDoubleQuote(sc)) {
                dq = !dq;
                out += '"';
              } else if (dq) {
                out += sc === '`' ? '``' : sc;
              } else if (isPsSingleQuote(sc)) {
                out += "`'";
              } else if (
                sc === '`' ||
                sc === ';' ||
                sc === '&' ||
                sc === '<' ||
                sc === '>'
              ) {
                out += '`' + sc;
              } else {
                out += sc;
              }
            }
          }
          emit(frame, out);
          frame.atWordStart = true;
          resetPsWordFlags(frame);
          frame.psAfterParamColon = false;
          frame.psAfterRedir = false;
          frame.psAfterCloseDelim = false;
          i = j - 1;
          continue;
        }
      }

      // 7. PowerShell `<# ... #>` block comment (only valid at comment positions, not mid-word like `echo a<#`)
      if (ps && ch === '<' && next === '#') {
        const psExactComment = isPsCommentPosition(frame);
        let isBlockComment = psExactComment;
        if (psMidHashMode === 'comment') {
          isBlockComment = true;
        } else if (psMidHashMode === 'literal') {
          isBlockComment = frame.atWordStart;
        } else if (!frame.atWordStart) {
          if (!psExactComment) {
            ambiguities.psMidHashQuote = true;
          } else {
            ambiguities.psMidHashExec = true;
          }
        }
        if (isBlockComment) {
          const end = src.indexOf('#>', i + 2);
          if (end === -1) break;
          emit(frame, ' ');
          frame.atWordStart = true;
          resetPsWordFlags(frame);
          i = end + 1;
          continue;
        }
      }

      // 8. Unquoted line continuations & escapes
      if (!ps && !isCmd && ch === '\\' && next === '\n') {
        // POSIX/Bash LF line continuation splices seamlessly without creating a word boundary
        i += 1;
        continue;
      }
      if (!ps && !isCmd && ch === '\\' && next === '\r' && src[i + 2] === '\n') {
        // POSIX sh/dash and Linux bash treat `\` + `\r` as escaping `\r`, leaving `\n` as a statement
        // terminator; MSYS/Git Bash strips `\r` first and joins the line. Evaluate BOTH interpretations.
        ambiguities.posixCrLfContinue = true;
        if (posixCrLfContinue) {
          i += 2;
          continue;
        }
        emit(frame, '\\\r');
        frame.atWordStart = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        i++;
        continue;
      }
      if (ps && ch === '`') {
        // Inside a PowerShell `-Parameter` name, `` ` `` is literal (never escapes the following char),
        // so `-a`;#`, `-a` #`, `-a`:@'`, `-a`'#'`, `-a`.`\n#`, `-a`\n` never swallow the next delimiter.
        if (frame.psWordIsParam) {
          emit(frame, '``');
          frame.atWordStart = false;
          continue;
        }
        // In PowerShell 5.1, unquoted backtick + horizontal whitespace at word start acts as pure whitespace
        // (preserving `atWordStart = true` and preceding parameter/redirection state for `--%`, `@'`, `#`).
        if (frame.atWordStart && isPsWhitespace(next)) {
          emit(frame, ' ');
          i++;
          continue;
        }
        if (next === '\n' || next === '\r') {
          const isGuaranteedLineCont =
            isPsExprTokenComplete(frame, { allowNumber: false, forBacktick: true }) && !frame.psAfterCloseDelim;
          if (isGuaranteedLineCont) {
            const endsBreakLabel = frame.psInLabelMode && frame.psInMemberIdent;
            i += next === '\r' && src[i + 2] === '\n' ? 2 : 1;
            emit(frame, endsBreakLabel ? ' ; ' : ' ');
            if (endsBreakLabel) {
              frame.psStmtMode = 'start';
              frame.psInLabelMode = false;
            }
            frame.atWordStart = true;
            resetPsWordFlags(frame);
            continue;
          }
          if (psBacktickNlMode === 'exact') {
            ambiguities.psBacktickNlBreak = true;
            ambiguities.psBacktickNlContinue = true;
            if (!frame.atWordStart) ambiguities.psBacktickNlEscape = true;
          }
          if (psBacktickNlMode === 'continue') {
            i += next === '\r' && src[i + 2] === '\n' ? 2 : 1;
            emit(frame, ' ');
            frame.atWordStart = true;
            resetPsWordFlags(frame);
            continue;
          }
          if (psBacktickNlMode === 'break') {
            // Emit space (not bare backtick) so `tokenizeFrameSegments` never escapes the following newline
            emit(frame, ' ');
            frame.atWordStart = false;
            continue;
          }
          if (psBacktickNlMode === 'escape') {
            emit(frame, ch + next);
            frame.atWordStart = false;
            i++;
            continue;
          }
          // Exact PowerShell 5.1 rules for non-guaranteed backtick + newline:
          // - Attached to a `-Parameter` or `:Label`: backtick ends the token and the newline terminates the statement.
          // - Attached mid-word + CRLF: backtick escapes `\r` only, leaving `\n` as a statement terminator.
          // - Attached mid-word + LF / CR: backtick escapes the single newline into the current token (`atWordStart = false`).
          if (frame.psInNumberCandidate) {
            frame.psInNumberCandidate = false;
            if (frame.psStmtMode === 'start') frame.psStmtMode = 'cmd';
          }
          if (frame.psWordIsParam || frame.psWordIsLabelDef) {
            emit(frame, ' ');
            frame.atWordStart = false;
            continue;
          }
          if (!frame.atWordStart && next === '\r' && src[i + 2] === '\n') {
            emit(frame, '`\r');
            frame.atWordStart = false;
            i++;
            continue;
          }
          if (!frame.atWordStart) {
            emit(frame, ch + next);
            frame.atWordStart = false;
            i++;
            continue;
          }
          i += next === '\r' && src[i + 2] === '\n' ? 2 : 1;
          emit(frame, ' ');
          frame.atWordStart = true;
          resetPsWordFlags(frame);
          continue;
        }
        if (i + 1 < src.length) {
          emit(frame, ch + next);
          // Escaped character mid-word (including `a` `) stays inside the current word, never a word boundary!
          if (frame.psStmtMode === 'start') frame.psStmtMode = 'cmd';
          frame.psInNumberCandidate = false;
          frame.psWordIsVar = false;
          frame.psWordIsParam = false;
          frame.psCanDotOrIndex = false;
          frame.psAfterDot = false;
          frame.psInMemberIdent = false;
          frame.atWordStart = false;
          frame.psAfterParamColon = false;
          frame.psAfterRedir = false;
          frame.psAfterCloseDelim = false;
          i++;
          continue;
        }
      }
      if (isCmd && ch === '^') {
        if (next === '\n' || (next === '\r' && src[i + 2] === '\n')) {
          i += next === '\r' ? 2 : 1;
          continue;
        }
        if (i + 1 < src.length) {
          // Keep `^x` intact so `tokenizeFrameSegments` unescapes it without splitting on `^&`, `^|`, `^(`
          emit(frame, ch + next);
          frame.atWordStart = false;
          i++;
          continue;
        }
      }
      if (!ps && !isCmd && ch === '\\' && i + 1 < src.length) {
        emit(frame, ch + next);
        // Escaped char (`\ `, `\;`, etc.) stays inside the current word so `#` after it is NEVER a comment!
        frame.atWordStart = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        i++;
        continue;
      }

      // 9. Line comment `# ...` — strictly driven by lexical state (suppressed inside `${...}`, array subscripts, `[[ ... ]]`, or arithmetic; NOT suppressed by plain `{a,b}`)
      if (
        !isCmd &&
        ch === '#' &&
        frame.paramBraceStack.length === 0 &&
        frame.arraySubscriptDepth === 0 &&
        !frame.inDoubleBracket &&
        frame.doubleBracketDepth === 0
      ) {
        let isComment = false;
        if (ps) {
          const psExactComment = isPsCommentPosition(frame);
          if (psMidHashMode === 'comment') {
            isComment = true;
          } else if (psMidHashMode === 'literal') {
            isComment = frame.atWordStart;
          } else {
            isComment = psExactComment;
            if (!frame.atWordStart) {
              // O(N) once-per-line scan for ambiguous mid-word `#` in PowerShell (follows trailing `` ` `` across newlines)
              if (i >= psLastScannedHashLineEnd) {
                let lineEnd = i + 1;
                let hasQuote = false;
                let hasExec = false;
                while (lineEnd < src.length) {
                  const rc = src[lineEnd];
                  if (rc === '\n' || rc === '\r') {
                    if (lineEnd > i + 1 && src[lineEnd - 1] === '`') {
                      lineEnd += rc === '\r' && src[lineEnd + 1] === '\n' ? 2 : 1;
                      continue;
                    }
                    break;
                  }
                  if (
                    !hasQuote &&
                    (isPsSingleQuote(rc) ||
                      isPsDoubleQuote(rc) ||
                      rc === '(' ||
                      rc === '{' ||
                      rc === '`' ||
                      (rc === '<' && src[lineEnd + 1] === '#'))
                  ) {
                    hasQuote = true;
                  }
                  if (
                    !hasExec &&
                    (rc === ';' || rc === '|' || rc === '&' || (rc === '$' && src[lineEnd + 1] === '('))
                  ) {
                    hasExec = true;
                  }
                  lineEnd++;
                }
                psLastScannedHashLineEnd = lineEnd;
                psLastHashLineHasQuote = hasQuote;
                psLastHashLineHasExec = hasExec;
                psLastHashLineHasNextLine = lineEnd < src.length;
              }
              if (!psExactComment && psLastHashLineHasQuote && psLastHashLineHasNextLine) {
                ambiguities.psMidHashQuote = true;
              }
              if (psExactComment && psLastHashLineHasExec) {
                ambiguities.psMidHashExec = true;
              }
            }
          }
        } else {
          isComment = frame.atWordStart;
        }
        if (isComment) {
          if (frame.isArithCandidate) {
            frame.suppressedArithSyntax = true;
          } else {
            while (i < src.length && src[i] !== '\n' && !(ps && src[i] === '\r')) i++;
            i--;
            continue;
          }
        }
      }

      // 9b. Bash array literal syntax-error recovery (`x=(;`, `x=(<<EOF`, `x=(|`, `x=(&`, `x=((`, `x=(>`)
      // Bash 5.2 aborts the array assignment, discards the rest of the offending line (including any
      // unclosed quotes or `<<EOF`), and resumes executing commands on the next line.
      if (
        !ps &&
        !isCmd &&
        frame.type === 'array' &&
        (ch === ';' ||
          ch === '&' ||
          ch === '|' ||
          ch === '(' ||
          ((ch === '<' || ch === '>') && frame.arraySubscriptDepth === 0))
      ) {
        let lineEnd = i;
        while (lineEnd < src.length && src[lineEnd] !== '\n') lineEnd++;
        const sameLineTail = src.slice(i, lineEnd);
        popChild(i, false);
        const parentFrame = stack[stack.length - 1];
        if (parentFrame && /[A-Za-z0-9_./~$-]/.test(sameLineTail)) {
          const tailId = groups.length;
          groups.push({
            id: tailId,
            kind: 'group',
            buf: '',
            raw: '',
            isAssignmentRhs: false,
            heredocs: [],
            hasNonAscii: false,
            closed: true,
          });
          emit(parentFrame, ` ${markerPrefix}${tailId}${markerSuffix} `);
          parseQueue.push({ text: sameLineTail, targetGroupId: tailId, depth: task.depth + 1 });
        }
        i = lineEnd - 1;
        continue;
      }

      // 10. Bash `case` arm terminators `;;`, `;&`, `;;&`
      if (!ps && !isCmd && ch === ';' && (next === ';' || next === '&')) {
        finalizeWord(frame);
        const isThree = next === ';' && src[i + 2] === '&';
        const op = isThree ? ';;&' : ch + next;
        emit(frame, op);
        if (frame.caseStack.length > 0 && frame.caseStack[frame.caseStack.length - 1] === 'in_body') {
          frame.caseStack[frame.caseStack.length - 1] = 'in_pattern';
          frame.casePatternParenDepth = 0;
        }
        if (frame.isArithCandidate && !frame.isForArith) frame.isArithCandidate = false;
        frame.atWordStart = true;
        frame.atCmdStart = true;
        frame.afterForKeyword = false;
        frame.afterFuncParens = false;
        i += isThree ? 2 : 1;
        continue;
      }

      // 11. Semicolon inside a non-`for` arithmetic candidate disproves arithmetic syntax (newlines are valid in Bash `$(( ... ))` / `(( ... ))`)
      if (frame.isArithCandidate && !frame.isForArith && ch === ';') {
        frame.isArithCandidate = false;
      }

      // 12a. Consume Bash here-string `<<<` as a single 3-char operator so its 2nd `<` NEVER triggers `<<` heredoc!
      if (!ps && !isCmd && ch === '<' && next === '<' && src[i + 2] === '<') {
        finalizeWord(frame);
        emit(frame, '<<<');
        frame.atWordStart = false;
        frame.afterForKeyword = false;
        frame.afterFuncParens = false;
        i += 2;
        continue;
      }

      // 12b. Bash heredoc header `<<EOF` / `<<-EOF` / `<<'EOF'` (excludes `<<<`, arithmetic `<<`, `${...}`, array literals, and array subscripts `a[1<<2]=x`)
      if (
        !ps &&
        !isCmd &&
        frame.type !== 'array' &&
        frame.paramBraceStack.length === 0 &&
        frame.arraySubscriptDepth === 0 &&
        ch === '<' &&
        next === '<' &&
        src[i + 2] !== '<' &&
        (i === 0 || src[i - 1] !== '<')
      ) {
        if (frame.isArithCandidate) {
          frame.suppressedArithSyntax = true;
        } else {
          const hd = readHeredocHeader(src, i);
          if (hd) {
            finalizeWord(frame);
            const segBufOffset = frame.bufLen;
            emit(frame, hd.headerText);
            pendingHeredocs.push({ ...hd, ownerFrame: frame, segBufOffset });
            frame.atWordStart = false;
            frame.afterForKeyword = false;
            frame.afterFuncParens = false;
            i = hd.endIdx - 1;
            continue;
          }
        }
      }

      // 12c. Bash fd-close redirections `>&-` and `<&-` are complete standalone tokens; `#` immediately after starts a comment
      if (
        !ps &&
        !isCmd &&
        frame.paramBraceStack.length === 0 &&
        (ch === '>' || ch === '<') &&
        next === '&' &&
        src[i + 2] === '-'
      ) {
        finalizeWord(frame);
        emit(frame, `${ch}&-`);
        frame.atWordStart = true;
        frame.afterForKeyword = false;
        frame.afterFuncParens = false;
        i += 2;
        continue;
      }

      // 13. Enter queued Bash heredoc body frames on ANY unquoted newline (even inside a child `(` on the same line!)
      if (ch === '\n' && pendingHeredocs.length > 0) {
        finalizeWord(frame);
        emit(frame, '\n');
        frame.atWordStart = true;
        frame.atCmdStart = true;
        frame.afterForKeyword = false;
        frame.afterFuncParens = false;
        const queued = pendingHeredocs.splice(0);
        // Push in reverse so stack top is the first queued heredoc (FIFO consumption)
        for (let q = queued.length - 1; q >= 0; q--) {
          const hd = queued[q];
          const hdFrame = makeFrame('heredoc_body', {
            ownerFrame: hd.ownerFrame,
            delim: hd.delim,
            stripTabs: hd.stripTabs,
            quoted: hd.quoted,
            offset: hd.segBufOffset,
            bodyStart: i + 1,
            substGroupIds: [],
          });
          stack.push(hdFrame);
          registerHeredocDelim(hdFrame, stack.length - 1);
        }
        continue;
      }

      // 13b. Bash special PID variable `$$` consumes both `$` chars so `$$'` / `$$(` / `$$[` never start `$'` / `$(` / `$[`
      if (!ps && !isCmd && ch === '$' && next === '$') {
        emit(frame, '$$');
        frame.atWordStart = false;
        frame.afterForKeyword = false;
        frame.afterFuncParens = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        i++;
        continue;
      }

      // 14. Bash ANSI-C single quotes `$'...'` (not recognized by POSIX sh / dash)
      if (!ps && !isCmd && !posixShell && ch === '$' && next === "'") {
        if (frame.dquoteParamBraceCount > 0) {
          ambiguities.dquoteParamSingleQuote = true;
          if (posixParamQuotes) {
            emit(frame, '$');
            frame.atWordStart = false;
            frame.wordHasContent = true;
            frame.wordIsPlain = false;
            continue;
          }
        }
        emit(frame, frame.dquoteParamBraceCount > 0 ? '\\"' : '"');
        frame.quote = 'ansic';
        frame.ansicTruncated = false;
        frame.atWordStart = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        i++;
        continue;
      }

      // 14b. Bash locale double quotes `$"..."` (not recognized by POSIX sh / dash)
      if (!ps && !isCmd && !posixShell && ch === '$' && next === '"') {
        emit(frame, frame.dquoteParamBraceCount > 0 ? '\\"' : '"');
        frame.quote = '"';
        frame.atWordStart = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        i++;
        continue;
      }

      // 15. Quotes (PowerShell accepts Unicode single/double quotes and normalizes them to ASCII)
      if (ps ? isPsDoubleQuote(ch) : ch === '"') {
        if (ps) {
          const startedAtBoundary = isPsExprTokenComplete(frame, { allowNumber: false });
          frame.psQuoteStartedAtWordStart = startedAtBoundary;
          if (frame.psInNumberCandidate) frame.psStmtMode = 'cmd';
          else if (frame.psStmtMode === 'start' && !frame.wordHasContent) frame.psStmtMode = 'expr';
          resetPsWordFlags(frame);
          frame.psAfterComma = false;
          frame.psAfterParamColon = false;
          frame.psAfterRedir = false;
          frame.psAfterCloseDelim = false;
        }
        emit(frame, !ps && !isCmd && frame.dquoteParamBraceCount > 0 ? '\\"' : '"');
        frame.quote = '"';
        frame.atWordStart = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        continue;
      }
      if (ps ? isPsSingleQuote(ch) : !isCmd && ch === "'") {
        if (!ps && frame.dquoteParamBraceCount > 0) {
          ambiguities.dquoteParamSingleQuote = true;
          if (posixParamQuotes) {
            emit(frame, "'");
            frame.atWordStart = false;
            frame.wordHasContent = true;
            frame.wordIsPlain = false;
            continue;
          }
        }
        if (ps) {
          const startedAtBoundary = isPsExprTokenComplete(frame, { allowNumber: false });
          frame.psQuoteStartedAtWordStart = startedAtBoundary;
          if (frame.psInNumberCandidate) frame.psStmtMode = 'cmd';
          else if (frame.psStmtMode === 'start' && !frame.wordHasContent) frame.psStmtMode = 'expr';
          resetPsWordFlags(frame);
          frame.psAfterComma = false;
          frame.psAfterParamColon = false;
          frame.psAfterRedir = false;
          frame.psAfterCloseDelim = false;
        }
        emit(frame, "'");
        frame.quote = "'";
        frame.atWordStart = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        continue;
      }

      // 16. Parameter expansion `${...}` (Bash tracks nested `${...}` & inner quotes; PowerShell `${var}` scans to unescaped `}`)
      if (ps && ch === '$' && next === '{') {
        if (frame.psStmtMode === 'start' && !frame.wordHasContent) frame.psStmtMode = 'expr';
        resetPsWordFlags(frame);
        frame.psAfterComma = false;
        frame.psAfterParamColon = false;
        frame.psAfterRedir = false;
        frame.psAfterCloseDelim = false;
        emit(frame, '${');
        frame.quote = 'ps_brace_var';
        frame.atWordStart = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        i++;
        continue;
      }
      if (!ps && !isCmd && ch === '$' && next === '{') {
        emit(frame, '${');
        frame.paramBraceStack.push({ outerDquote: false });
        frame.atWordStart = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
        i++;
        continue;
      }

      // 17. Nested executable groups (outside quotes)
      if (isCmd) {
        // In `cmd`, `(` opens a command block only at a word/delimiter boundary (`(cmd)`, `@(cmd)`,
        // `if 1==1 (cmd)`, `in,(...)`), never when attached to a command name (`cmd(/c`, `rd(/s`).
        if (ch === '(' && frame.atWordStart) {
          emit(frame, ' ');
          pushChild('group', i, { isAssignmentRhs: false });
          continue;
        }
      } else {
        // `$(...)` or `$((...))`
        if (ch === '$' && next === '(') {
          let psSubStartedAtBoundary = true;
          if (ps) {
            psSubStartedAtBoundary = isPsExprTokenComplete(frame, { allowNumber: false });
            if (frame.psInNumberCandidate) frame.psStmtMode = 'cmd';
            else if (frame.psStmtMode === 'start' && !frame.wordHasContent) frame.psStmtMode = 'expr';
            resetPsWordFlags(frame);
            frame.psAfterComma = false;
            frame.psAfterParamColon = false;
            frame.psAfterRedir = false;
            frame.psAfterCloseDelim = false;
          }
          const assignRhs =
            frame.type === 'array' ? frame.isAssignmentRhs : isPrecededByAssignment(frame.chunks);
          if (!ps && src[i + 2] === '(') {
            openDoubleParen(i, true, assignRhs, false, false);
            i += 2;
            continue;
          }
          pushChild('subst', i, { isAssignmentRhs: assignRhs, psStartedAtWordStart: psSubStartedAtBoundary });
          i++;
          continue;
        }

        // Bash legacy arithmetic `$[...]` (not recognized by POSIX sh / dash)
        if (!ps && !posixShell && ch === '$' && next === '[') {
          pushChild('arith_bracket', i, { isArithCandidate: true });
          i++;
          continue;
        }

        // PowerShell `@(...)`
        if (ps && ch === '@' && next === '(') {
          if (frame.psStmtMode === 'start' && !frame.wordHasContent) frame.psStmtMode = 'expr';
          resetPsWordFlags(frame);
          frame.psAfterComma = false;
          frame.psAfterParamColon = false;
          frame.psAfterRedir = false;
          frame.psAfterCloseDelim = false;
          const assignRhs = isPrecededByAssignment(frame.chunks);
          pushChild('group', i, { isAssignmentRhs: assignRhs });
          i++;
          continue;
        }

        // Unquoted `(...)` — literal inside Bash `${...}`, `case` pattern, array literal, `((...))`, or subshell
        if (ch === '(') {
          let psGroupClosesStmt = false;
          if (ps) {
            finalizeWord(frame);
            frame.psInLabelMode = false;
            if (
              frame.psLastCompoundKw === 'param' ||
              (frame.psSawDoBlock && (frame.psLastCompoundKw === 'while' || frame.psLastCompoundKw === 'until'))
            ) {
              psGroupClosesStmt = true;
              frame.psSawDoBlock = false;
            }
            if (frame.psStmtMode === 'start' && !frame.wordHasContent && !psGroupClosesStmt) frame.psStmtMode = 'expr';
            resetPsWordFlags(frame);
            frame.psAfterComma = false;
            frame.psAfterParamColon = false;
            frame.psAfterRedir = false;
            frame.psAfterCloseDelim = false;
          }
          if (!ps && frame.paramBraceStack.length > 0) {
            emit(frame, '(');
            frame.atWordStart = false;
            continue;
          }
          if (!ps && frame.caseStack.length > 0 && frame.caseStack[frame.caseStack.length - 1] === 'in_pattern') {
            const prevCh = i > 0 ? src[i - 1] : '';
            if (prevCh === '?' || prevCh === '*' || prevCh === '+' || prevCh === '@' || prevCh === '!') {
              frame.casePatternParenDepth++;
            }
            emit(frame, '(');
            frame.atWordStart = false;
            continue;
          }
          if (!ps && !posixShell && i > 0 && src[i - 1] === '=') {
            pushChild('array', i, { isAssignmentRhs: true });
            continue;
          }
          const inDb = !ps && !posixShell && (frame.inDoubleBracket || frame.doubleBracketDepth > 0);
          const prevCh = i > 0 ? src[i - 1] : '';
          const isProcessSubst = !ps && !posixShell && (prevCh === '<' || prevCh === '>');
          const isBangCmdPrefix =
            frame.atCmdStart && frame.wordHasContent && frame.wordIsPlain && frame.wordBuf === '!';
          if (!ps && !posixShell && prevCh === '!' && isBangCmdPrefix) {
            ambiguities.bangExtglob = true;
          }
          const isExtglobPrefix =
            !ps &&
            !posixShell &&
            (prevCh === '?' ||
              prevCh === '*' ||
              prevCh === '+' ||
              prevCh === '@' ||
              (prevCh === '!' && (!isBangCmdPrefix || extglobBang)));
          const isInWordParen = inDb || isProcessSubst || isExtglobPrefix;
          const restoreWordStart = !ps && !isInWordParen;
          if (restoreWordStart) {
            finalizeWord(frame);
          }
          if (!ps && !posixShell && next === '(' && !frame.isArithCandidate && !inDb) {
            const isFor = frame.afterForKeyword;
            frame.afterForKeyword = false;
            openDoubleParen(i, false, false, isFor, restoreWordStart);
            i++;
            continue;
          }
          frame.afterForKeyword = false;
          const assignRhs = ps && isPrecededByAssignment(frame.chunks);
          pushChild('group', i, {
            isAssignmentRhs: assignRhs,
            isArithCandidate: frame.isArithCandidate,
            inDoubleBracket: inDb,
            restoreWordStartOnClose: restoreWordStart,
            psClosesStmt: psGroupClosesStmt,
          });
          continue;
        }

        // Unquoted `{ ... }` (including compact Bash `f(){ ...; }` and `{(echo a);}`)
        if (ch === '{') {
          let psBlockClosesStmt = false;
          if (ps) {
            finalizeWord(frame);
            frame.psInLabelMode = false;
            if (frame.psInCompoundStmt) {
              psBlockClosesStmt = true;
              if (frame.psLastCompoundKw === 'do') frame.psSawDoBlock = true;
            }
            if (frame.psStmtMode === 'start' && !frame.wordHasContent && !psBlockClosesStmt) frame.psStmtMode = 'expr';
            resetPsWordFlags(frame);
            frame.psAfterComma = false;
            frame.psAfterParamColon = false;
            frame.psAfterRedir = false;
            frame.psAfterCloseDelim = false;
          }
          if (
            frame.paramBraceStack.length === 0 &&
            isBlockBraceOpen(
              src,
              i,
              shell,
              frame.atWordStart || frame.afterFuncParens,
              frame.atCmdStart || frame.afterFuncParens,
            )
          ) {
            finalizeWord(frame);
            frame.afterFuncParens = false;
            frame.afterForKeyword = false;
            pushChild('block', i, { isAssignmentRhs: false, psClosesStmt: psBlockClosesStmt });
            continue;
          }
          // Bare `{` inside `${...}` is a literal character (Bash does not balance `{` inside `${...}`).
          // Outside `${...}`, track plain `{a,b}` depth so `}` doesn't prematurely close an enclosing `block`.
          if (frame.paramBraceStack.length === 0) {
            frame.plainBraceDepth++;
          }
          emit(frame, '{');
          frame.atWordStart = false;
          frame.afterForKeyword = false;
          frame.afterFuncParens = false;
          frame.wordHasContent = true;
          frame.wordIsPlain = false;
          continue;
        }

        // Bash backticks `` `...` ``
        if (!ps && ch === '`') {
          const assignRhs =
            frame.type === 'array' ? frame.isAssignmentRhs : isPrecededByAssignment(frame.chunks);
          pushChild('backtick_raw', i, {
            isAssignmentRhs: assignRhs,
            inDoubleQuote: frame.dquoteParamBraceCount > 0,
          });
          continue;
        }
      }

      // 17b. Bash array assignment subscript `a[1<<2]=x` / `a[b[1<<2]]=x` / `x=([1<<2]=a)` (never inside `${...}`, `[[ ... ]]`, `case` pattern, or POSIX sh)
      if (!ps && !isCmd && !posixShell && frame.paramBraceStack.length === 0 && ch === '[') {
        const inCasePat =
          frame.caseStack.length > 0 && frame.caseStack[frame.caseStack.length - 1] === 'in_pattern';
        if (frame.arraySubscriptDepth > 0) {
          frame.arraySubscriptDepth++;
        } else if (frame.type === 'array' && frame.atWordStart) {
          frame.arraySubscriptDepth = 1;
        } else if (
          frame.atCmdStart &&
          frame.doubleBracketDepth === 0 &&
          !frame.inDoubleBracket &&
          !inCasePat &&
          frame.wordHasContent &&
          frame.wordIsPlain &&
          /^[A-Za-z_]\w*$/.test(frame.wordBuf)
        ) {
          frame.arraySubscriptDepth = 1;
        }
      } else if (!ps && !isCmd && !posixShell && ch === ']' && frame.arraySubscriptDepth > 0) {
        frame.arraySubscriptDepth--;
        if (frame.arraySubscriptDepth === 0) {
          frame.sawClosedArraySubscript = true;
        }
      }

      // 18. Default character emission + lexical state update
      emit(frame, ch);

      if (frame.arraySubscriptDepth > 0) {
        frame.atWordStart = false;
        frame.afterForKeyword = false;
        frame.afterFuncParens = false;
        frame.wordHasContent = true;
        frame.wordIsPlain = false;
      } else if (ps ? isPsWhitespace(ch) : isCmd ? isCmdWhitespace(ch) : ch === ' ' || ch === '\t') {
        finalizeWord(frame);
        frame.atWordStart = true;
        if (ps && frame.psBracketDepth === 0 && frame.psIndexDepth === 0) resetPsWordFlags(frame);
      } else if (isCmd && (ch === ',' || ch === ';' || ch === '=')) {
        finalizeWord(frame);
        frame.atWordStart = true;
      } else if (isCmd && ch === '@' && frame.atWordStart) {
        // Leading `@` echo-suppression stays at word start so `@(cmd)` opens a group
      } else if (ps && ch === ',' && frame.psBracketDepth === 0 && frame.psIndexDepth === 0) {
        // PowerShell array comma separator starts a new element expression (e.g. `echo 1,#`, `echo 1,<#`, `echo 1, --%`)
        finalizeWord(frame);
        if (frame.psStmtMode === 'start') frame.psStmtMode = 'expr';
        frame.atWordStart = true;
        resetPsWordFlags(frame);
        frame.psAfterComma = true;
        frame.psAfterParamColon = false;
        frame.psAfterRedir = false;
        frame.psAfterCloseDelim = false;
      } else if (
        ps &&
        ch === '=' &&
        frame.psStmtMode === 'expr' &&
        frame.psBracketDepth === 0 &&
        frame.psIndexDepth === 0 &&
        (frame.atWordStart ||
          frame.psWordIsVar ||
          frame.psInMemberIdent ||
          (i > 0 && (src[i - 1] === '}' || src[i - 1] === ']')))
      ) {
        // PowerShell assignment RHS (`$x = echo a#`, `$x = 1#`, `$x+=@'...`) re-enters statement mode detection
        finalizeWord(frame);
        frame.psStmtMode = 'start';
        frame.psInLabelMode = false;
        frame.atWordStart = true;
        resetPsWordFlags(frame);
        frame.psAfterComma = false;
        frame.psAfterParamColon = false;
        frame.psAfterRedir = false;
        frame.psAfterCloseDelim = false;
      } else if (ch === '\r' && next === '\n') {
        // CRLF line ending: `\n` immediately follows and resets lexical state
        finalizeWord(frame);
      } else if (ps && ch === '&' && i > 0 && src[i - 1] === '>') {
        // PowerShell merge redirection (`2>&1`, `*>&1`, `1>&2`) stays inside command-argument mode
        frame.psStmtMode = 'cmd';
        frame.atWordStart = false;
      } else if (ch === '\n' || (ps && ch === '\r') || ch === ';' || ch === '|' || ch === '&') {
        const wasStmtStart = ps && frame.psStmtMode === 'start' && !frame.wordHasContent;
        finalizeWord(frame);
        frame.atWordStart = true;
        frame.afterForKeyword = false;
        frame.afterFuncParens = false;
        if (ps) {
          if (ch === '&' && wasStmtStart && next !== '&' && (i === 0 || src[i - 1] !== '&')) {
            // PowerShell call operator `&` keeps the statement in command mode
            frame.psStmtMode = 'cmd';
          } else {
            frame.psStmtMode = 'start';
          }
          frame.psInLabelMode = false;
          frame.psInCompoundStmt = false;
          frame.psLastCompoundKw = '';
          frame.psSawDoBlock = false;
          frame.psIndexDepth = 0;
          resetPsWordFlags(frame);
          frame.psAfterComma = false;
          frame.psAfterParamColon = false;
          frame.psAfterRedir = false;
          frame.psAfterCloseDelim = false;
        }
        if (frame.caseStack.length === 0 || frame.caseStack[frame.caseStack.length - 1] !== 'in_pattern') {
          frame.atCmdStart = true;
        }
      } else if (
        (ch === '<' || ch === '>') &&
        (!ps ||
          isPsExprTokenComplete(frame, { allowNumber: true }) ||
          (ch === '>' && frame.wordHasContent && frame.wordIsPlain && /^[1-6*]$/.test(frame.wordBuf)))
      ) {
        const wasStmtStart =
          ps &&
          ((frame.psStmtMode === 'start' &&
            (!frame.wordHasContent || (ch === '>' && frame.wordIsPlain && frame.wordBuf === '*'))) ||
            (frame.psInLabelMode && frame.psInMemberIdent));
        if (ps && ch === '>' && next === '>') {
          emit(frame, '>');
          i++;
        } else if (!ps && !isCmd && ch === '>' && next === '|') {
          emit(frame, '|');
          i++;
        }
        finalizeWord(frame);
        frame.atWordStart = ps;
        frame.afterForKeyword = false;
        frame.afterFuncParens = false;
        if (ps) {
          // Redirection target in PowerShell always lexes in command-argument mode (`2>$null-#`, `1 >$null<#`)
          frame.psStmtMode = 'cmd';
          frame.psInLabelMode = false;
          resetPsWordFlags(frame);
          frame.psAfterComma = false;
          frame.psAfterParamColon = false;
          frame.psAfterRedir = !wasStmtStart;
          frame.psAfterCloseDelim = false;
        }
      } else {
        if (frame.sawClosedArraySubscript && ch !== ']') {
          if (ch === '=') {
            frame.isArrayAssignWord = true;
            frame.sawClosedArraySubscript = false;
          } else if (!(ch === '+' && next === '=')) {
            frame.sawClosedArraySubscript = false;
          }
        }
        if (ps) {
          frame.psAfterComma = false;
          frame.psAfterParamColon = false;
          frame.psAfterRedir = false;
          frame.psAfterCloseDelim = false;
          if (frame.psAfterTypeLiteral) frame.psAfterTypeLiteral = false;

          let handledPs = false;

          // 18a. Inside PowerShell `[type]` literal or `$a[idx]` index brackets
          if (frame.psBracketDepth > 0) {
            if (ch === '[') {
              frame.psBracketDepth++;
              frame.atWordStart = true;
              frame.psInNumberCandidate = false;
              frame.psWordIsVar = false;
              frame.psInMemberIdent = false;
              resetWord(frame);
              handledPs = true;
            } else if (ch === ']') {
              const nextDepth = frame.psBracketDepth - 1;
              resetPsWordFlags(frame);
              resetWord(frame);
              frame.psBracketDepth = nextDepth;
              frame.atWordStart = true;
              if (nextDepth === 0) {
                frame.psAfterTypeLiteral = true;
                frame.psCanDotOrIndex = true;
              } else {
                frame.psWordStartedBracket = true;
              }
              handledPs = true;
            }
          } else if (frame.psIndexDepth > 0) {
            if (ch === '[') {
              frame.psIndexDepth++;
              frame.atWordStart = true;
              frame.psInNumberCandidate = false;
              frame.psWordIsVar = false;
              frame.psInMemberIdent = false;
              resetWord(frame);
              handledPs = true;
            } else if (ch === ']') {
              frame.psIndexDepth--;
              resetPsWordFlags(frame);
              resetWord(frame);
              frame.atWordStart = true;
              if (frame.psIndexDepth === 0) {
                frame.psCanDotOrIndex = true;
              }
              handledPs = true;
            }
          }

          // 18b. Member/label identifier continuation (`$y.z`, `break foo`)
          if (!handledPs && frame.psInMemberIdent) {
            if (PS_IDENT_CH_RE.test(ch)) {
              frame.atWordStart = false;
              frame.psCanDotOrIndex = true;
              handledPs = true;
            } else {
              const wasLabel = frame.psInLabelMode;
              frame.psInMemberIdent = false;
              frame.psInLabelMode = false;
              if (wasLabel && (ch === '+' || isPsDash(ch) || ch === '!')) {
                frame.psStmtMode = 'expr';
                frame.psCanDotOrIndex = false;
                frame.atWordStart = true;
                handledPs = true;
              } else if (ch !== '.' && ch !== '[' && !(ch === ':' && next === ':')) {
                frame.psCanDotOrIndex = false;
                frame.atWordStart = true;
              }
            }
          }

          // 18c. Number literal candidate (`1`, `1.5`, `1d`, `1kb`, `0x1f` vs `1a`, `1u`)
          if (!handledPs && frame.psInNumberCandidate) {
            const nextBuf = frame.wordBuf + ch;
            if (PS_PARTIAL_NUM_RE.test(nextBuf)) {
              frame.atWordStart = false;
              handledPs = true;
            } else if (
              PS_VALID_NUM_RE.test(frame.wordBuf) &&
              (PS_EXPR_OP_CH_RE.test(ch) || isPsDash(ch) || ch === ']' || ch === ')' || ch === '}')
            ) {
              frame.psStmtMode = 'expr';
              frame.psInNumberCandidate = false;
              frame.atWordStart = true;
            } else {
              frame.psStmtMode = 'cmd';
              frame.psInNumberCandidate = false;
              frame.atWordStart = false;
              handledPs = true;
            }
          }

          // 18d. Parameter continuation (`-Name`, `-Name!`, `-Name:`); `.` and `[` terminate the parameter
          if (!handledPs && frame.psWordIsParam) {
            if (ch === ':') {
              const wasAtStmtStart = frame.psParamAtStmtStart;
              frame.psWordIsParam = false;
              frame.psParamAtStmtStart = false;
              frame.atWordStart = true;
              frame.psAfterParamColon = !wasAtStmtStart;
              handledPs = true;
            } else if (ch === '.' || ch === '[') {
              frame.psWordIsParam = false;
              frame.psParamAtStmtStart = false;
              frame.atWordStart = false;
              handledPs = true;
            } else if (ch === ')' || ch === '}') {
              frame.psWordIsParam = false;
              frame.psParamAtStmtStart = false;
              frame.atWordStart = true;
              frame.psAfterCloseDelim = true;
              handledPs = true;
            } else {
              frame.atWordStart = false;
              handledPs = true;
            }
          }

          // 18e. Variable name continuation (`$x`, `$x?`, `$env:PATH`, `$$`, `$?`, `$^`)
          if (!handledPs && frame.psWordIsVar) {
            const inExpr = frame.psStmtMode === 'expr' || frame.psIndexDepth > 0 || frame.psBracketDepth > 0;
            if (ch === '.' || ch === '[' || (ch === ':' && next === ':')) {
              // Handled in member/index transition below
            } else if (PS_IDENT_CH_RE.test(ch) || ch === ':' || ch === '?' || (frame.wordBuf === '$' && (ch === '$' || ch === '^'))) {
              frame.atWordStart = false;
              frame.psCanDotOrIndex = true;
              handledPs = true;
            } else if (inExpr) {
              frame.psWordIsVar = false;
              frame.psCanDotOrIndex = false;
              frame.atWordStart = true;
            } else {
              // In command mode, `$x!` without `.` or `[` degrades into a generic argument
              frame.psWordIsVar = false;
              frame.psCanDotOrIndex = false;
              frame.atWordStart = false;
              handledPs = true;
            }
          }

          // 18f. Dot / `::` / `[` member & index transitions
          if (!handledPs && (frame.psCanDotOrIndex || (frame.psStmtMode === 'expr' && frame.psWordIsVar))) {
            if (ch === '.') {
              frame.atWordStart = true;
              frame.psAfterDot = true;
              frame.psWordIsVar = false;
              frame.psCanDotOrIndex = false;
              frame.psInMemberIdent = false;
              handledPs = true;
            } else if (ch === ':' && next === ':') {
              emit(frame, ':');
              i++;
              frame.atWordStart = true;
              frame.psAfterDot = true;
              frame.psWordIsVar = false;
              frame.psCanDotOrIndex = false;
              frame.psInMemberIdent = false;
              handledPs = true;
            } else if (ch === '[') {
              frame.psIndexDepth++;
              frame.atWordStart = true;
              frame.psWordIsVar = false;
              frame.psCanDotOrIndex = false;
              frame.psInMemberIdent = false;
              handledPs = true;
            }
          }

          // 18g. Immediately after `.` or `::`
          if (!handledPs && frame.psAfterDot) {
            frame.psAfterDot = false;
            if (PS_IDENT_CH_RE.test(ch)) {
              frame.psInMemberIdent = true;
              frame.psCanDotOrIndex = true;
              frame.atWordStart = false;
              handledPs = true;
            }
          }

          // 18h. Standalone token-boundary characters & word-start classification
          if (!handledPs) {
            const wasAtWordStart = frame.atWordStart;
            const inExpr = frame.psStmtMode === 'expr' || frame.psIndexDepth > 0 || frame.psBracketDepth > 0;
            frame.psCanDotOrIndex = false;
            if (ch === ')' || ch === '}') {
              frame.atWordStart = true;
              frame.psAfterCloseDelim = true;
              resetPsWordFlags(frame);
            } else if (wasAtWordStart && ch === ']') {
              if (frame.psStmtMode === 'start' && !frame.wordHasContent) frame.psStmtMode = 'cmd';
              frame.psInLabelMode = false;
              frame.atWordStart = true;
              resetPsWordFlags(frame);
            } else if (wasAtWordStart && frame.psInLabelMode && /^[A-Za-z_]$/.test(ch)) {
              frame.psInMemberIdent = true;
              frame.atWordStart = false;
            } else if (wasAtWordStart && frame.psStmtMode === 'start' && !frame.wordHasContent) {
              if (ch === '.' && (isPsWhitespace(next) || isPsSingleQuote(next) || isPsDoubleQuote(next) || next === '$')) {
                frame.psStmtMode = 'cmd';
                frame.atWordStart = true;
              } else if (ch === '$' && next !== undefined && PS_VAR_START_RE.test(next)) {
                frame.psStmtMode = 'expr';
                frame.psWordIsVar = true;
                frame.psCanDotOrIndex = true;
                frame.atWordStart = false;
              } else if ((ch >= '0' && ch <= '9') || (ch === '.' && next >= '0' && next <= '9')) {
                frame.psInNumberCandidate = true;
                frame.atWordStart = false;
              } else if (ch === '[') {
                frame.psStmtMode = 'expr';
                frame.psWordStartedBracket = true;
                frame.psBracketDepth = 1;
                frame.atWordStart = true;
              } else if (ch === '@') {
                if (next !== undefined && /[A-Za-z_]/.test(next)) {
                  frame.psStmtMode = 'expr';
                  frame.psWordIsVar = true;
                  frame.atWordStart = false;
                } else if (next === undefined || PS_UNARY_FOLLOW_RE.test(next)) {
                  frame.atWordStart = true;
                } else {
                  frame.psStmtMode = 'cmd';
                  frame.atWordStart = false;
                }
              } else if (ch === '+' || isPsDash(ch) || ch === '!') {
                if (next === undefined || PS_UNARY_FOLLOW_RE.test(next)) {
                  frame.psStmtMode = 'expr';
                  frame.atWordStart = true;
                } else if (isPsDash(ch) && next !== undefined && /[A-Za-z_?]/.test(next)) {
                  frame.psStmtMode = 'cmd';
                  frame.psWordIsParam = true;
                  frame.psParamAtStmtStart = true;
                  frame.atWordStart = false;
                } else {
                  frame.psStmtMode = 'cmd';
                  frame.atWordStart = false;
                }
              } else if (ch === ':' && next !== undefined && /[A-Za-z_]/.test(next)) {
                frame.psWordIsLabelDef = true;
                frame.atWordStart = false;
              } else {
                frame.atWordStart = false;
              }
            } else if (wasAtWordStart) {
              if (ch === '$' && next !== undefined && PS_VAR_START_RE.test(next)) {
                frame.psWordIsVar = true;
                frame.psCanDotOrIndex = true;
                frame.atWordStart = false;
              } else if (isPsDash(ch) && next !== undefined && /[A-Za-z_?]/.test(next)) {
                frame.psWordIsParam = true;
                frame.atWordStart = false;
              } else if (ch === ':' && next !== undefined && /[A-Za-z_]/.test(next)) {
                frame.psWordIsLabelDef = true;
                frame.atWordStart = false;
              } else if (ch === '@' && (next === undefined || /[\s#;|&),}\]>]/.test(next))) {
                frame.atWordStart = true;
              } else if (inExpr && (PS_EXPR_OP_CH_RE.test(ch) || isPsDash(ch))) {
                frame.atWordStart = true;
              } else if (inExpr && ((ch >= '0' && ch <= '9') || (ch === '.' && next >= '0' && next <= '9'))) {
                frame.psInNumberCandidate = true;
                frame.atWordStart = false;
              } else {
                frame.atWordStart = false;
              }
            } else {
              frame.atWordStart = false;
            }
          }
          frame.afterForKeyword = false;
          frame.afterFuncParens = false;
          if (!frame.atWordStart) {
            frame.wordHasContent = true;
            if (frame.wordIsPlain) {
              if (frame.wordBuf.length < 32) {
                frame.wordBuf += ch;
              } else {
                frame.wordIsPlain = false;
              }
            }
          } else {
            resetWord(frame);
          }
        } else {
          frame.atWordStart = false;
          frame.afterForKeyword = false;
          frame.afterFuncParens = false;
          frame.wordHasContent = true;
          if (frame.wordIsPlain) {
            if (frame.wordBuf.length < 32) {
              frame.wordBuf += ch;
            } else {
              frame.wordIsPlain = false;
            }
          }
        }
      }
    }

    // Finalize any unclosed frames cleanly in O(N); record disproved arithmetic frames if they suppressed `#` / `<<`
    while (stack.length > 1) {
      const top = stack[stack.length - 1];
      const below = stack[stack.length - 2];
      if (
        top.type === 'group' &&
        top.arithOuterId !== null &&
        top.suppressedArithSyntax &&
        below?.id === top.arithOuterId &&
        top.arithOpenIdx >= 0 &&
        !disprovedArithStarts.has(top.arithOpenIdx)
      ) {
        newlyDisproved.push(top.arithOpenIdx);
      }
      popChild(src.length, false);
    }

    if (newlyDisproved.length > 0) {
      arithPass++;
      totalReparseChars += src.length;
      if (arithPass > MAX_ARITH_REPARSE_PASSES || totalReparseChars > maxReparseChars) {
        parseBudgetExceeded = true;
        depthExceeded = true;
        groups.length = savedGroupsLen;
        parseQueue.length = savedQueueLen;
        break;
      }
      for (const openIdx of newlyDisproved) {
        disprovedArithStarts.add(openIdx);
      }
      groups.length = savedGroupsLen;
      parseQueue.length = savedQueueLen;
      continue;
    }

    const finalBuf = root.chunks.join('');
    if (task.targetGroupId === null) {
      rootBuf = finalBuf;
      rootHeredocs = root.heredocs;
    } else {
      const rec = groups[task.targetGroupId];
      rec.buf = finalBuf;
      rec.heredocs = root.heredocs;
      if (root.hasNonAscii) rec.hasNonAscii = true;
      if (src.length <= 64 && !finalBuf.includes(markerPrefix) && root.heredocs.length === 0) {
        simpleBacktickCache.set(src, { buf: finalBuf, hasNonAscii: rec.hasNonAscii });
      }
    }
    break;
    }
  }

  return {
    rootBuf,
    rootHeredocs,
    groups,
    markerPrefix,
    markerSuffix,
    markerRe,
    depthExceeded,
    parseBudgetExceeded,
    ambiguities,
  };
}

/**
 * Strip comments, line continuations, heredoc bodies, and PowerShell here-strings while preserving
 * nested `$(...)` quote boundaries, `${#var}` parameter length, and escaped `#`.
 */
export function stripComments(raw, shell = 'bash') {
  const { rootBuf, groups, markerPrefix, markerRe } = parseShellStructure(raw, shell);
  return expandMarkers(rootBuf, groups, markerPrefix, markerRe, 0);
}

function expandMarkers(text, groups, markerPrefix, markerRe, depth, respectClosed = false) {
  if (depth > 32 || !text.includes(markerPrefix)) return text;
  return text.replace(markerRe, (_, idStr) => {
    const g = groups[Number(idStr)];
    if (!g) return '';
    const inner = expandMarkers(g.buf, groups, markerPrefix, markerRe, depth + 1, respectClosed);
    if (g.kind === 'subst') return `$(${inner})`;
    if (g.kind === 'arith') return `$((${inner}))`;
    if (g.kind === 'backtick') return `\`${inner}\``;
    if (g.kind === 'block') return `{${inner}}`;
    return respectClosed && !g.closed ? `(${inner}` : `(${inner})`;
  });
}

/**
 * Tokenize a single already-preprocessed frame buffer into flat segments separated by
 * `;`, `&&`, `||`, `|`, `\n`, or `&` (Bash and cmd).
 * Uses a linear two-pointer scan to attach heredocs in O(S + H) time.
 */
export function tokenizeFrameSegments(frameBuf, shell = 'bash', frameHeredocs = [], options = {}) {
  const src = String(frameBuf ?? '');
  const ps = shell === 'powershell';
  const isCmd = shell === 'cmd';
  const posixShell = Boolean(options.posixShell);
  const segments = [];

  // Ensure monotonic offsets (naturally monotonic from single-pass parser; defensive sort only if needed)
  let sortedHeredocs = frameHeredocs;
  if (frameHeredocs.length > 1) {
    let monotonic = true;
    for (let k = 1; k < frameHeredocs.length; k++) {
      if (frameHeredocs[k].offset < frameHeredocs[k - 1].offset) {
        monotonic = false;
        break;
      }
    }
    if (!monotonic) {
      sortedHeredocs = [...frameHeredocs].sort((a, b) => a.offset - b.offset);
    }
  }
  let hdCursor = 0;

  let segStart = 0;
  let tokens = [];
  let tokVal = '';
  let tokRaw = '';
  let tokQuoted = false;
  let hasToken = false;
  let unquotedRaw = '';
  let quote = null;
  let prevOp = null;

  const flushToken = () => {
    if (!hasToken) return;
    tokens.push({ value: tokVal, raw: tokRaw, quoted: tokQuoted });
    tokVal = '';
    tokRaw = '';
    tokQuoted = false;
    hasToken = false;
  };

  const flushSegment = (endIdx, nextOp) => {
    flushToken();
    const rawSlice = src.slice(segStart, endIdx);
    const segRaw = isCmd ? trimCmdWs(rawSlice) : rawSlice.trim();
    const heredocs = [];
    while (hdCursor < sortedHeredocs.length && sortedHeredocs[hdCursor].offset <= endIdx) {
      if (sortedHeredocs[hdCursor].offset >= segStart) {
        heredocs.push(sortedHeredocs[hdCursor]);
      }
      hdCursor++;
    }
    if (tokens.length > 0 || segRaw.length > 0 || heredocs.length > 0) {
      segments.push({
        raw: segRaw,
        unquotedRaw: isCmd ? trimCmdWs(unquotedRaw) : unquotedRaw.trim(),
        tokens,
        prevOp,
        nextOp,
        heredocs,
      });
    }
    tokens = [];
    unquotedRaw = '';
    prevOp = nextOp;
  };

  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1];

    if (quote) {
      tokRaw += ch;
      if (quote === '"') {
        if (ps && ch === '`' && i + 1 < src.length) {
          const dec = decodePsBacktickEscape(src, i);
          tokVal += dec.val;
          tokRaw += dec.raw.slice(1);
          i = dec.nextIdx;
          continue;
        }
        if (!ps && !isCmd && ch === '\\' && i + 1 < src.length && /["\\$`\n]/.test(next)) {
          tokVal += next;
          tokRaw += next;
          i++;
          continue;
        }
        if (ps && ch === '"' && next === '"') {
          tokVal += '"';
          tokRaw += '""';
          i++;
          continue;
        }
        if (ch === '"') {
          quote = null;
          unquotedRaw += '""';
          continue;
        }
        tokVal += ch;
      } else {
        if (ps && ch === "'" && next === "'") {
          tokVal += "'";
          tokRaw += next;
          i++;
          continue;
        }
        if (ch === "'") {
          quote = null;
          unquotedRaw += '""';
          continue;
        }
        tokVal += ch;
      }
      continue;
    }

    // Segment separators (PowerShell treats standalone `\r` as a statement newline)
    if (ch === '\n' || (ps && ch === '\r') || (!isCmd && ch === ';')) {
      flushSegment(i, ch);
      if (ps && ch === '\r' && next === '\n') i++;
      segStart = i + 1;
      continue;
    }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      const op = ch + next;
      flushSegment(i, op);
      i++;
      segStart = i + 1;
      continue;
    }
    if (ch === '|') {
      flushSegment(i, '|');
      segStart = i + 1;
      continue;
    }
    if (
      !ps &&
      ch === '&' &&
      next !== '&' &&
      (posixShell || next !== '>') &&
      (i === 0 || (src[i - 1] !== '>' && src[i - 1] !== '<'))
    ) {
      flushSegment(i, '&');
      segStart = i + 1;
      continue;
    }

    // PowerShell unquoted `&` is always a standalone operator token (`&git`, `return&git`, `$x =&git`, `param()&git`)
    if (
      ps &&
      ch === '&' &&
      next !== '&' &&
      next !== '>' &&
      (i === 0 || (src[i - 1] !== '>' && src[i - 1] !== '<'))
    ) {
      flushToken();
      tokens.push({ value: '&', raw: '&', quoted: false });
      unquotedRaw += ' & ';
      continue;
    }

    // Split Bash here-string `<<<` as its own token so `bash<<<"cmd"` works without spaces
    if (!ps && !isCmd && ch === '<' && next === '<' && src[i + 2] === '<') {
      flushToken();
      tokens.push({ value: '<<<', raw: '<<<', quoted: false });
      unquotedRaw += '<<<';
      i += 2;
      continue;
    }

    // Split unquoted `<` / `<>` / `<&N` / `<&-` input redirection without whitespace (e.g. `cat<.env`, `<>/dev/null`, `$(<.env)`, `exec 4<&-`)
    if (!ps && ch === '<' && next !== '<' && (i === 0 || src[i - 1] !== '<')) {
      let op = '<';
      let extraAdvance = 0;
      if (!isCmd && next === '>') {
        op = '<>';
        extraAdvance = 1;
      } else if (next === '&' && i + 2 < src.length && /[0-9-]/.test(src[i + 2])) {
        op = `<&${src[i + 2]}`;
        extraAdvance = 2;
      }
      if (hasToken && !tokQuoted && (/^\d+$/.test(tokVal) || (!isCmd && /^\{[A-Za-z_]\w*\}$/.test(tokVal)))) {
        tokVal += op;
        tokRaw += op;
        unquotedRaw += op;
        flushToken();
      } else {
        flushToken();
        tokens.push({ value: op, raw: op, quoted: false });
        unquotedRaw += op;
      }
      i += extraAdvance;
      continue;
    }

    // Split unquoted `>` / `>>` / `>|` / `2>` / `&>` / `{fd}>` / `2>&1` output redirections without whitespace
    // (e.g. `>/dev/null git reset --hard`, `>|/dev/null git ...`, `{fd}>/dev/null git ...`, `git push --force>/dev/null`)
    if (ch === '>') {
      let op = '>';
      let extraAdvance = 0;
      if (next === '>') {
        op = '>>';
        extraAdvance = 1;
      } else if (!ps && !isCmd && next === '|') {
        op = '>|';
        extraAdvance = 1;
      } else if (next === '&' && i + 2 < src.length && /[0-9-]/.test(src[i + 2])) {
        op = `>&${src[i + 2]}`;
        extraAdvance = 2;
      }
      if (
        hasToken &&
        !tokQuoted &&
        (/^\d+$/.test(tokVal) || tokVal === '&' || tokVal === '*' || (!ps && !isCmd && /^\{[A-Za-z_]\w*\}$/.test(tokVal)))
      ) {
        tokVal += op;
        tokRaw += op;
        unquotedRaw += op;
        flushToken();
      } else {
        flushToken();
        tokens.push({ value: op, raw: op, quoted: false });
        unquotedRaw += op;
      }
      i += extraAdvance;
      continue;
    }

    if (ch === '"' || (!isCmd && ch === "'")) {
      quote = ch;
      tokRaw += ch;
      tokQuoted = true;
      hasToken = true;
      continue;
    }

    if (ps ? isPsWhitespace(ch) : isCmd ? isCmdWhitespace(ch) : /\s/.test(ch)) {
      flushToken();
      unquotedRaw += ch;
      continue;
    }

    if (!ps && !isCmd && ch === '\\' && i + 1 < src.length) {
      tokVal += next;
      tokRaw += ch + next;
      unquotedRaw += ch + next;
      hasToken = true;
      i++;
      continue;
    }
    if (ps && ch === '`' && i + 1 < src.length) {
      // At token start in PowerShell, unquoted backtick + any PS horizontal whitespace acts as whitespace
      if (!hasToken && isPsWhitespace(next)) {
        unquotedRaw += ch + next;
        i++;
        continue;
      }
      const dec = decodePsBacktickEscape(src, i);
      tokVal += dec.val;
      tokRaw += dec.raw;
      unquotedRaw += dec.raw;
      hasToken = true;
      i = dec.nextIdx;
      continue;
    }
    if (isCmd && ch === '^' && i + 1 < src.length) {
      // In cmd.exe, unquoted `^` + whitespace strips the caret and leaves the whitespace as a delimiter
      // (`git^ reset --hard` -> `git`, `reset`, `--hard`; `type^ .env` -> `type`, `.env`).
      if (isCmdWhitespace(next)) {
        flushToken();
        unquotedRaw += next;
        i++;
        continue;
      }
      tokVal += next;
      tokRaw += ch + next;
      unquotedRaw += next;
      hasToken = true;
      i++;
      continue;
    }

    // PowerShell normalizes unquoted leading Unicode dashes (U+2013..U+2015) on parameters to ASCII `-`
    // while `seg.raw` retains the original characters so `ps-redirect` still detects non-ASCII output.
    if (ps && ch !== '-' && isPsDash(ch) && !tokQuoted && (!hasToken || /^-+$/.test(tokVal))) {
      tokVal += '-';
      tokRaw += ch;
      unquotedRaw += '-';
      hasToken = true;
      continue;
    }

    tokVal += ch;
    tokRaw += ch;
    unquotedRaw += ch;
    hasToken = true;
  }

  flushSegment(src.length, null);
  return segments;
}

/**
 * Public helper: parse and return top-level segments for a shell command.
 */
export function splitSegments(rawCommand, shell = 'bash') {
  const { rootBuf, rootHeredocs } = parseShellStructure(rawCommand, shell);
  return tokenizeFrameSegments(rootBuf, shell, rootHeredocs);
}

/**
 * Public helper retained for compatibility: returns all inline group bodies extracted from raw text.
 */
export function extractInlineGroups(rawText, shell = 'bash') {
  const { groups, markerPrefix, markerRe } = parseShellStructure(rawText, shell);
  return groups
    .filter((g) => g.kind !== 'array' && g.kind !== 'arith' && g.buf.trim().length > 0)
    .map((g) => ({
      body: expandMarkers(g.buf, groups, markerPrefix, markerRe, 0).trim(),
      kind: g.kind === 'backtick' ? 'subst' : g.kind,
      isAssignmentRhs: g.isAssignmentRhs,
    }));
}

export const extractSubstitutions = extractInlineGroups;

/**
 * Split unquoted cmd separator characters (`,`, `;`, `=`) on a single token when inspecting
 * `cmd` `for` / `if` / `start` statement headers (`for,%a,in,(1),do,cmd`, `for /f,"usebackq"`).
 * Respects double-quoted spans (`"delims=,"`) and markers.
 */
export function splitCmdForHeaderToken(tok, markerPrefix = GROUP_MARKER_PREFIX) {
  if (!tok || !tok.value || tok.value.includes(markerPrefix)) {
    return [tok];
  }
  const raw = tok.raw ?? tok.value;
  if (!/[,;=\v\f\u0085\u00A0\u1680\u180E\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/.test(raw)) {
    return [tok];
  }
  const parts = [];
  let val = '';
  let partRaw = '';
  let partQuoted = false;
  let inDquote = false;
  let hasPart = false;
  const flush = () => {
    if (!hasPart) return;
    parts.push({ value: val, raw: partRaw, quoted: partQuoted });
    val = '';
    partRaw = '';
    partQuoted = false;
    hasPart = false;
  };
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '"') {
      inDquote = !inDquote;
      partRaw += ch;
      partQuoted = true;
      hasPart = true;
      continue;
    }
    if (!inDquote && ch === '^' && i + 1 < raw.length) {
      const nextCh = raw[++i];
      if (isCmdSepOnlyChar(nextCh)) {
        flush();
      } else {
        val += nextCh;
        partRaw += ch + nextCh;
        hasPart = true;
      }
      continue;
    }
    if (!inDquote && isCmdSepOnlyChar(ch)) {
      flush();
      continue;
    }
    val += ch;
    partRaw += ch;
    hasPart = true;
  }
  flush();
  return parts;
}

function unescapeCmdRawSpan(raw, startIdx, preserveQuotes = false) {
  let val = '';
  let inDquote = false;
  let quoted = false;
  for (let i = startIdx; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '"') {
      quoted = true;
      inDquote = !inDquote;
      if (preserveQuotes) val += ch;
      continue;
    }
    if (!inDquote && ch === '^' && i + 1 < raw.length) {
      val += raw[++i];
      continue;
    }
    val += ch;
  }
  return { value: val, raw: raw.slice(startIdx), quoted };
}

function isCmdLeadSkipChar(ch) {
  return isCmdWhitespace(ch) || ch === ',' || ch === ';' || ch === '=' || ch === '@';
}

/**
 * Scan one cmd head token starting at `offset` inside `raw`.
 * Unified cmd command-name parser:
 * - Skips leading cmd delimiters and echo-suppression prefixes (all 24 cmd whitespace chars, `,`, `;`, `=`, `@`, and `^`-escaped forms)
 * - Terminates the command name on unquoted `/`, `(`, `,`, `;`, single `=`, cmd whitespace, or internal-command separators (`. \ : [ ] +`)
 * - Handles unclosed/trailing quotes attached to a command name (`cmd" /c ...`, `cmd" /c "...`, `cmd="/c ...`)
 * Operates strictly via offsets + precomputed `lastQuoteIdx` so chained `call,call,...` / `if,1==1,...` run in O(N).
 */
function scanCmdHeadSplit(raw, offset = 0, lastQuoteIdx = -1, preserveDoubleEq = false, allowInternalSep = false) {
  let start = offset;
  let inDquote = false;
  let headVal = '';
  let sepIdx = -1;
  let sepIsSlash = false;

  const skipLeadAt = (pos) => {
    let p = pos;
    while (p < raw.length) {
      const c = raw[p];
      if (preserveDoubleEq && c === '=' && raw[p + 1] === '=') break;
      if (isCmdLeadSkipChar(c)) {
        p++;
      } else if (c === '^' && p + 1 < raw.length && isCmdLeadSkipChar(raw[p + 1])) {
        if (preserveDoubleEq && raw[p + 1] === '=' && raw[p + 2] === '=') break;
        p += 2;
      } else {
        break;
      }
    }
    return p;
  };

  start = skipLeadAt(start);
  if (start >= raw.length) {
    return { skippedOnly: true, headVal: '', sepIsSlash: false, nextOffset: raw.length };
  }

  for (let i = start; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '"') {
      const trimmedSoFar = trimCmdWs(headVal);
      if (
        !preserveDoubleEq &&
        !inDquote &&
        trimmedSoFar.length > 0 &&
        (i === lastQuoteIdx || commandBasename(trimmedSoFar) === 'cmd')
      ) {
        sepIdx = i;
        sepIsSlash = true;
        break;
      }
      inDquote = !inDquote;
      continue;
    }
    let effective = ch;
    const charIdx = i;
    if (!inDquote && ch === '^' && i + 1 < raw.length) {
      effective = raw[++i];
    }
    if (!inDquote) {
      const trimmedSoFar = trimCmdWs(headVal);
      if (
        trimmedSoFar.length > 0 &&
        (effective === '/' ||
          effective === '(' ||
          (allowInternalSep &&
            !preserveDoubleEq &&
            isCmdInternalSepChar(effective) &&
            CMD_INTERNAL_SPLIT_HEADS.has(trimmedSoFar.toLowerCase())))
      ) {
        sepIdx = charIdx;
        sepIsSlash = true;
        break;
      }
      if (
        effective === ',' ||
        effective === ';' ||
        isCmdWhitespace(effective) ||
        (effective === '=' &&
          (!preserveDoubleEq || (raw[i + 1] !== '=' && (charIdx === start || raw[charIdx - 1] !== '='))))
      ) {
        if (trimmedSoFar.length === 0) {
          // Quoted-whitespace/empty prefix before delimiter (e.g. `" ",git`, `"",git`): keep scanning
          headVal = '';
          const after = skipLeadAt(i + 1);
          i = after - 1;
          start = after;
          continue;
        }
        sepIdx = charIdx;
        sepIsSlash = false;
        break;
      }
    }
    headVal += effective;
  }

  const trimmedHead = trimCmdWs(headVal);
  if (!trimmedHead) {
    return { skippedOnly: true, headVal: '', rawSlice: '', sepIsSlash: false, nextOffset: raw.length };
  }

  if (sepIdx === -1) {
    if (start === offset && trimmedHead === raw.slice(offset)) return null;
    return {
      skippedOnly: false,
      headVal: trimmedHead,
      rawSlice: raw.slice(start),
      sepIsSlash: false,
      nextOffset: raw.length,
    };
  }

  let nextOffset = sepIdx;
  if (!sepIsSlash) {
    nextOffset = raw[sepIdx] === '^' ? sepIdx + 2 : sepIdx + 1;
    while (nextOffset < raw.length) {
      const c = raw[nextOffset];
      if (isCmdSepOnlyChar(c)) {
        nextOffset++;
      } else if (c === '^' && nextOffset + 1 < raw.length && isCmdSepOnlyChar(raw[nextOffset + 1])) {
        nextOffset += 2;
      } else {
        break;
      }
    }
  }

  return {
    skippedOnly: false,
    headVal: trimmedHead,
    rawSlice: raw.slice(start, sepIdx),
    sepIsSlash,
    nextOffset,
  };
}

function splitCmdIfDoubleEq(raw) {
  let inQ = false;
  for (let k = 0; k < raw.length - 1; k++) {
    const c = raw[k];
    if (c === '"') {
      inQ = !inQ;
      continue;
    }
    if (!inQ && c === '^' && k + 1 < raw.length) {
      k++;
      continue;
    }
    if (!inQ && c === '=' && raw[k + 1] === '=') {
      return { lhs: raw.slice(0, k), rhs: raw.slice(k + 2) };
    }
  }
  return null;
}

function pushCmdNestedCommand(nested, rawCmd) {
  const trimmed = trimCmdWs(rawCmd);
  if (!trimmed) return;
  const seen = new Set();
  const add = (cmd) => {
    const t = trimCmdWs(cmd);
    if (t && !seen.has(t)) {
      seen.add(t);
      nested.push({ command: t, shell: 'cmd' });
    }
  };
  if (trimmed.startsWith('"')) {
    const lastQ = trimmed.lastIndexOf('"');
    if (lastQ > 0) {
      // cmd.exe /c strips the leading `"` and the LAST `"` in the string (even when followed by args,
      // e.g. `cmd /c "git reset" --hard` -> `git reset --hard`) unless /s is absent and the quoted
      // prefix resolves to an existing executable path with spaces. Evaluate both forms when needed.
      const stripped = trimmed.slice(1, lastQ) + trimmed.slice(lastQ + 1);
      add(stripped);
      const hasInnerOrTrailing = trimmed.indexOf('"', 1) < trimmed.length - 1;
      if (hasInnerOrTrailing) {
        add(trimmed);
      }
      return;
    }
    // Single orphan leading quote (`cmd /c "echo a & git ...`)
    add(trimmed);
    add(trimmed.slice(1));
    return;
  }
  add(trimmed);
  // Orphan trailing quote (`cmd="x/c type .env"`)
  let qCount = 0;
  for (let k = 0; k < trimmed.length; k++) {
    if (trimmed[k] === '"') qCount++;
  }
  if (qCount % 2 === 1 && trimmed.endsWith('"')) {
    add(trimmed.slice(0, -1));
  }
}
export function unwrapCommandTokens(rawTokens, shell = 'bash', markerPrefix = GROUP_MARKER_PREFIX) {
  let tokens = rawTokens;
  let i = 0;
  let isPowerShellAssign = false;
  let isBashAssign = false;
  const inputRedirTargets = [];

  // Unwrap PowerShell flow-control statements, compound headers (`param(...)`, `data{}`, `if(){}`,
  // `try{}catch{}`, `while(){}`, `for(){}`, `foreach(){}`, `do{}while()`, `trap{}`, `function f{}`),
  // and assignments (`$x = ...`, `$$ = ...`, `$^ -= ...`, `($x) = ...`, `$x =&...`, `$x =cmd`).
  if (shell === 'powershell' && tokens.length >= 1) {
    const markerSuffix = markerPrefix === GROUP_MARKER_PREFIX ? GROUP_MARKER_SUFFIX : '\x00';
    const psOpPrefixRe = /^(?:\+=|-=|\*=|\/=|%=|=)(.*)$/;
    const psTypeRe = /^(?:\[(?:[^[\]]|\[[^[\]]*\])+\])+$/;
    const psMemberChain = '(?:(?:\\.[$A-Za-z0-9_][\\w$]*)|(?:::[A-Za-z0-9_]\\w*)|(?:\\[[^\\]]+\\]))*';
    const psVarAtom = `(?:\\[(?:[^\\[\\]]|\\[[^\\[\\]]*\\])+\\])*\\$(?:[A-Za-z_][\\w:?]*|\\$|\\^|\\?|\\{[^}]+\\})${psMemberChain}`;
    const psStaticAtom = `(?:\\[(?:[^\\[\\]]|\\[[^\\[\\]]*\\])+\\])(?:(?:\\.[$A-Za-z0-9_][\\w$]*)|(?:::[A-Za-z0-9_]\\w*)|(?:\\[[^\\]]+\\]))+`;
    const psMarkerAtom = `(?:\\[(?:[^\\[\\]]|\\[[^\\[\\]]*\\])+\\])*${escapeRegexLiteral(markerPrefix)}\\d+${escapeRegexLiteral(markerSuffix)}${psMemberChain}`;
    const psLhsAtomSrc = `(?:${psVarAtom}|${psStaticAtom}|${psMarkerAtom})`;
    const psLhsTupleSrc = `${psLhsAtomSrc}(?:,${psLhsAtomSrc})*`;
    const psLhsItemRe = new RegExp(`^${psLhsTupleSrc},?$`);
    const psLhsOpenBracketRe = new RegExp(`^${psLhsAtomSrc}\\[[^\\]]*$`);
    const psCompactAssignRe = new RegExp(`^(${psLhsTupleSrc})(?:\\+=|-=|\\*=|\\/=|%=|=)(.*)$`);
    const psBracketCloseAssignRe = new RegExp(`^([^\\]]*\\]${psMemberChain})(?:\\+=|-=|\\*=|\\/=|%=|=)(.*)$`);
    const isMarkerTok = (idx) =>
      idx < tokens.length &&
      tokens[idx].value.startsWith(markerPrefix) &&
      tokens[idx].value.endsWith(markerSuffix);

    let psSteps = 0;
    while (i < tokens.length && psSteps < 32) {
      psSteps++;
      const curVal = tokens[i].value;
      const curRaw = tokens[i].raw ?? curVal;
      if (curRaw.startsWith('"') || curRaw.startsWith("'")) break;
      const low = curVal.toLowerCase();

      // 0. Loop label prefix (`:lbl while(...) {} git ...`, `:lbl for(...) {} git ...`, `:lbl do{} while(...) git ...`)
      if (/^:[A-Za-z_]\w*$/.test(curVal) && i + 1 < tokens.length) {
        const nextLow = tokens[i + 1].value.toLowerCase();
        if (nextLow === 'while' || nextLow === 'for' || nextLow === 'foreach' || nextLow === 'do' || nextLow === 'switch') {
          i++;
          continue;
        }
      }

      // 1. Flow-control keywords & compound statement prefixes when followed by a subsequent command
      if ((low === 'return' || low === 'throw' || low === 'exit') && i + 1 < tokens.length) {
        i++;
        continue;
      }
      if ((low === 'break' || low === 'continue') && i + 1 < tokens.length) {
        if (tokens[i + 1].value.startsWith('&')) {
          i++;
          continue;
        }
        if (i + 2 < tokens.length) {
          i += 2;
          continue;
        }
      }
      if (low === 'param' && isMarkerTok(i + 1) && i + 2 < tokens.length) {
        i += 2;
        continue;
      }
      if (low === 'data') {
        let k = i + 1;
        while (k < tokens.length && !isMarkerTok(k) && tokens[k].value !== '&') k++;
        if (isMarkerTok(k) && k + 1 < tokens.length) {
          i = k + 1;
          continue;
        }
      }
      if (low === 'if' && isMarkerTok(i + 1) && isMarkerTok(i + 2)) {
        let k = i + 3;
        while (k + 2 < tokens.length && tokens[k].value.toLowerCase() === 'elseif' && isMarkerTok(k + 1) && isMarkerTok(k + 2)) {
          k += 3;
        }
        if (k + 1 < tokens.length && tokens[k].value.toLowerCase() === 'else' && isMarkerTok(k + 1)) {
          k += 2;
        }
        if (k < tokens.length) {
          i = k;
          continue;
        }
      }
      if (low === 'while' || low === 'for' || low === 'foreach' || low === 'switch') {
        let k = i + 1;
        let hasSwitchFile = false;
        while (k < tokens.length && tokens[k].value.startsWith('-')) {
          const optLow = tokens[k].value.toLowerCase();
          if (low === 'switch' && (optLow === '-file' || optLow === '-f')) {
            hasSwitchFile = true;
            k += 2;
            continue;
          }
          if (low === 'switch' && /^-(?:file|f):/.test(optLow)) {
            hasSwitchFile = true;
          }
          k++;
        }
        if (hasSwitchFile && isMarkerTok(k) && k + 1 < tokens.length) {
          i = k + 1;
          continue;
        }
        if (isMarkerTok(k) && isMarkerTok(k + 1) && k + 2 < tokens.length) {
          i = k + 2;
          continue;
        }
      }
      if (low === 'do' && isMarkerTok(i + 1)) {
        const kw = i + 2 < tokens.length ? tokens[i + 2].value.toLowerCase() : '';
        if ((kw === 'while' || kw === 'until') && isMarkerTok(i + 3) && i + 4 < tokens.length) {
          i += 4;
          continue;
        }
      }
      if (low === 'try' && isMarkerTok(i + 1)) {
        let k = i + 2;
        while (k < tokens.length && tokens[k].value.toLowerCase() === 'catch') {
          let m = k + 1;
          while (m < tokens.length && !isMarkerTok(m) && (psTypeRe.test(tokens[m].value) || tokens[m].value === ',')) m++;
          if (!isMarkerTok(m)) break;
          k = m + 1;
        }
        if (k + 1 < tokens.length && tokens[k].value.toLowerCase() === 'finally' && isMarkerTok(k + 1)) {
          k += 2;
        }
        if (k < tokens.length) {
          i = k;
          continue;
        }
      }
      if (low === 'trap') {
        let k = i + 1;
        while (k < tokens.length && !isMarkerTok(k) && psTypeRe.test(tokens[k].value)) k++;
        if (isMarkerTok(k) && k + 1 < tokens.length) {
          i = k + 1;
          continue;
        }
      }
      if (low === 'function' || low === 'filter' || low === 'workflow' || low === 'class' || low === 'enum') {
        let k = i + 1;
        while (k < tokens.length && !isMarkerTok(k) && k - i < 8) k++;
        if (k > i + 1 && isMarkerTok(k) && k + 1 < tokens.length) {
          i = k + 1;
          continue;
        }
      }

      // 2. PowerShell assignments (compact `$x=cmd`, spaced `$x = cmd`, attached RHS `$x =cmd`, special vars `$$`/`$^`/`$?`, parenthesized `($x) = cmd`)
      if (curVal.length <= 256) {
        const mCompact = curVal.match(psCompactAssignRe);
        if (mCompact) {
          isPowerShellAssign = true;
          if (mCompact[2]) {
            tokens = [
              ...tokens.slice(0, i),
              { value: mCompact[2], raw: mCompact[2], quoted: false },
              ...tokens.slice(i + 1),
            ];
          } else {
            i++;
          }
          continue;
        }
      }

      let k = i;
      let sawVar = false;
      let bracketBalance = 0;
      let opPrefixMatch = null;
      while (k < tokens.length) {
        const tv = tokens[k].value;
        const tr = tokens[k].raw ?? tv;
        if (bracketBalance > 0) {
          for (const ch of tv) {
            if (ch === '[') bracketBalance++;
            else if (ch === ']' && bracketBalance > 0) bracketBalance--;
          }
          if (bracketBalance === 0 && tv.length <= 256) {
            const mCloseAssign = tv.match(psBracketCloseAssignRe);
            if (mCloseAssign) {
              isPowerShellAssign = true;
              if (mCloseAssign[2]) {
                tokens = [
                  ...tokens.slice(0, k),
                  { value: mCloseAssign[2], raw: mCloseAssign[2], quoted: false },
                  ...tokens.slice(k + 1),
                ];
                i = k;
              } else {
                i = k + 1;
              }
              k = -2;
              break;
            }
          }
          k++;
          continue;
        }
        if (sawVar && !tr.startsWith('"') && !tr.startsWith("'")) {
          const mp = tv.match(psOpPrefixRe);
          if (mp) {
            opPrefixMatch = mp;
            break;
          }
        }
        if (tv === ',') {
          k++;
          continue;
        }
        if (tr.startsWith('"') || tr.startsWith("'") || tv.length > 256) {
          k = -1;
          break;
        }
        if (psLhsItemRe.test(tv)) {
          sawVar = true;
          k++;
          continue;
        }
        if (psLhsOpenBracketRe.test(tv)) {
          sawVar = true;
          for (const ch of tv) {
            if (ch === '[') bracketBalance++;
            else if (ch === ']' && bracketBalance > 0) bracketBalance--;
          }
          k++;
          continue;
        }
        if (psTypeRe.test(tv)) {
          k++;
          continue;
        }
        const mLast = tv.match(psCompactAssignRe);
        if (mLast) {
          sawVar = true;
          isPowerShellAssign = true;
          if (mLast[2]) {
            tokens = [
              ...tokens.slice(0, k),
              { value: mLast[2], raw: mLast[2], quoted: false },
              ...tokens.slice(k + 1),
            ];
            i = k;
          } else {
            i = k + 1;
          }
          k = -2;
          break;
        }
        k = -1;
        break;
      }
      if (k === -2) continue;
      if (k > i && sawVar && bracketBalance === 0 && opPrefixMatch) {
        isPowerShellAssign = true;
        if (opPrefixMatch[1]) {
          tokens = [
            ...tokens.slice(0, k),
            { value: opPrefixMatch[1], raw: opPrefixMatch[1], quoted: false },
            ...tokens.slice(k + 1),
          ];
          i = k;
        } else {
          i = k + 1;
        }
        continue;
      }
      break;
    }
  } else if (
    tokens.length >= 3 &&
    /^\$(?:[A-Za-z_][\w:]*|\$|\^|\?|\{[^}]+\})$/.test(tokens[0].value) &&
    /^(?:=|\+=|-=|\*=|\/=|%=)$/.test(tokens[1].value)
  ) {
    isPowerShellAssign = true;
    i = 2;
  }

  // Detect Bash `export VAR=...`, `local VAR=...`, `readonly VAR=...`, or bare `VAR=...`
  // (Never applies to `cmd`, where `=` is a command-name delimiter such as `cmd="/c ...` or `type=.env`.)
  if (shell !== 'cmd' && !isPowerShellAssign && tokens.length >= 1) {
    if (
      (tokens[0].value === 'export' || tokens[0].value === 'local' || tokens[0].value === 'readonly') &&
      tokens.length >= 2 &&
      /^[A-Za-z_]\w*=/.test(tokens[1].value)
    ) {
      isBashAssign = true;
      return { head: null, headRaw: null, args: [], inputRedirTargets, isAssignment: true };
    }
    if (tokens.length === 1 && /^[A-Za-z_]\w*=/.test(tokens[0].value)) {
      isBashAssign = true;
      return { head: null, headRaw: null, args: [], inputRedirTargets, isAssignment: true };
    }
  }

  // Skip Bash `case <word> in` header (O(N) forward scan from `i + 1`)
  if (shell === 'bash' && i < tokens.length && tokens[i].value === 'case') {
    let inIdx = -1;
    for (let k = i + 1; k < tokens.length; k++) {
      if (tokens[k].value === 'in') {
        inIdx = k;
        break;
      }
    }
    if (inIdx !== -1) {
      i = inIdx + 1;
      if (i < tokens.length && tokens[i].value.startsWith(markerPrefix) && i + 1 < tokens.length) {
        i++;
      }
    }
  }

  const leadingRedirArgs = [];
  let cmdTokenOffset = 0;
  let cmdFinalHead = null;
  let cmdTailArg = null;
  // Per-token metadata cache for `cmd` so offset-cursor loops (`if,1==1,...`, `call,call,...`) stay strict O(N)
  const cmdTokCache = shell === 'cmd' ? new WeakMap() : null;
  const getCmdTokInfo = (tok) => {
    let info = cmdTokCache.get(tok);
    if (!info) {
      const r = tok.raw ?? tok.value;
      info = {
        hasMarker: tok.value.includes(markerPrefix),
        hasCmdSep:
          /[ \t,;=/("@.\\:[\]+\v\f\u0085\u00A0\u1680\u180E\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/.test(r),
        lastQuoteIdx: r.lastIndexOf('"'),
      };
      cmdTokCache.set(tok, info);
    }
    return info;
  };

  while (i < tokens.length) {
    const curTok = tokens[i];
    const curRaw = curTok.raw ?? curTok.value;
    let cmdSplit = null;
    let val = curTok.value;
    if (shell === 'cmd') {
      const info = getCmdTokInfo(curTok);
      if (!info.hasMarker && info.hasCmdSep) {
        cmdSplit = scanCmdHeadSplit(curRaw, cmdTokenOffset, info.lastQuoteIdx, false, true);
      }
      if (cmdSplit?.skippedOnly) {
        i++;
        cmdTokenOffset = 0;
        continue;
      }
      if (cmdSplit) {
        val = cmdSplit.headVal;
      } else if (cmdTokenOffset > 0) {
        val = unescapeCmdRawSpan(curRaw, cmdTokenOffset, false).value;
      }
    }
    // Strip cmd echo-suppression `@` prefix when not already stripped by `scanCmdHeadSplit`
    if (shell === 'cmd' && val.startsWith('@') && val.length > 1) {
      val = val.slice(1);
    }
    // Strip PowerShell attached call operator `&` (e.g. `$x=&git reset --hard`)
    if (shell === 'powershell' && val.startsWith('&') && val.length > 1 && !curRaw.startsWith('"') && !curRaw.startsWith("'")) {
      val = val.slice(1);
    }
    const base = commandBasename(val);

    // cmd `for ... do <cmd>` (supports whitespace, `,`, `;`, `=` delimiters and `)do` adjacency in strict O(N))
    if (
      shell === 'cmd' &&
      (base === 'for' || (!curTok.quoted && /^for[,;=]/i.test(val)))
    ) {
      let foundDo = false;
      for (let k = i; k < tokens.length; k++) {
        const tok =
          k === i && cmdTokenOffset > 0
            ? { value: curRaw.slice(cmdTokenOffset), raw: curRaw.slice(cmdTokenOffset), quoted: false }
            : tokens[k];
        const tInfo = k === i && cmdTokenOffset > 0 ? { hasMarker: tok.value.includes(markerPrefix), hasCmdSep: /[,;=]/.test(tok.raw) } : getCmdTokInfo(tok);
        if (tok.value && !tInfo.hasMarker && tInfo.hasCmdSep) {
          const subToks = splitCmdForHeaderToken(tok, markerPrefix);
          for (let s = 0; s < subToks.length; s++) {
            if (k === i && s === 0) continue;
            if (subToks[s].value.toLowerCase() === 'do') {
              const afterInSame = subToks.slice(s + 1);
              if (afterInSame.length > 0) {
                if (afterInSame[0].value.replace(/^@/, '').toLowerCase() === 'for') {
                  // Chained `...,do,for,...` inside one token: keep scanning in strict O(N) without copying `tokens`
                  continue;
                }
                tokens = [...afterInSame, ...tokens.slice(k + 1)];
                i = 0;
                cmdTokenOffset = 0;
                foundDo = true;
              } else if (k + 1 < tokens.length) {
                i = k + 1;
                cmdTokenOffset = 0;
                foundDo = true;
              }
              break;
            }
          }
          if (foundDo) break;
        } else if (k > i && tok.value.toLowerCase() === 'do') {
          if (k + 1 < tokens.length) {
            i = k + 1;
            cmdTokenOffset = 0;
            foundDo = true;
          }
          break;
        }
      }
      if (foundDo) continue;
      break;
    }

    // cmd `if [/i] [not] <cond> <cmd>` (handles inline `,`/`;` delimiters via offset cursor in strict O(N))
    if (shell === 'cmd' && base === 'if') {
      let curI = i;
      let curOff = cmdSplit && cmdSplit.nextOffset < curRaw.length ? cmdSplit.nextOffset : 0;
      if (!cmdSplit || cmdSplit.nextOffset >= curRaw.length) curI++;

      const nextIfToken = () => {
        while (curI < tokens.length) {
          const t = tokens[curI];
          const r = t.raw ?? t.value;
          const info = getCmdTokInfo(t);
          if (!info.hasMarker && info.hasCmdSep) {
            const sp = scanCmdHeadSplit(r, curOff, info.lastQuoteIdx, true);
            if (sp?.skippedOnly) {
              curI++;
              curOff = 0;
              continue;
            }
            if (sp && !sp.sepIsSlash) {
              return { value: sp.headVal, raw: sp.rawSlice, advance: () => {
                if (sp.nextOffset < r.length) {
                  curOff = sp.nextOffset;
                } else {
                  curI++;
                  curOff = 0;
                }
              } };
            }
          }
          const v = curOff > 0 ? unescapeCmdRawSpan(r, curOff, false).value : t.value;
          const rawTok = curOff > 0 ? r.slice(curOff) : r;
          return { value: v, raw: rawTok, advance: () => { curI++; curOff = 0; } };
        }
        return null;
      };

      let nt = nextIfToken();
      if (nt && nt.value.toLowerCase() === '/i') {
        nt.advance();
        nt = nextIfToken();
      }
      if (nt && nt.value.toLowerCase() === 'not') {
        nt.advance();
        nt = nextIfToken();
      }
      if (nt) {
        const condLow = nt.value.toLowerCase();
        const eqSplit = splitCmdIfDoubleEq(nt.raw);
        if (CMD_COND_ONE_ARG.has(condLow)) {
          nt.advance();
          const argTok = nextIfToken();
          if (argTok) argTok.advance();
        } else if (eqSplit) {
          nt.advance();
          if (!eqSplit.rhs) {
            const rhs = nextIfToken();
            if (rhs) rhs.advance();
          }
        } else {
          nt.advance();
          const opTok = nextIfToken();
          if (opTok && CMD_COMPARE_OPS.has(opTok.value.toLowerCase())) {
            opTok.advance();
            const rhs = nextIfToken();
            if (rhs) rhs.advance();
          }
        }
      }
      if (curI < tokens.length) {
        i = curI;
        cmdTokenOffset = curOff;
        continue;
      }
      break;
    }

    // cmd `call <cmd>` (supports `call,cmd`, `call;cmd`, `call=cmd` in O(N))
    if (shell === 'cmd' && base === 'call') {
      if (cmdSplit && !cmdSplit.sepIsSlash && cmdSplit.nextOffset < curRaw.length) {
        cmdTokenOffset = cmdSplit.nextOffset;
        continue;
      }
      if (i + 1 < tokens.length) {
        i++;
        cmdTokenOffset = 0;
        continue;
      }
      break;
    }

    // cmd `start [/b] [/wait] [/d <dir>] ["title"] <cmd>` (supports `start/b,cmd` in O(N))
    if (shell === 'cmd' && base === 'start') {
      let curI = i;
      let curOff = cmdSplit && cmdSplit.nextOffset < curRaw.length ? cmdSplit.nextOffset : 0;
      if (!cmdSplit || cmdSplit.nextOffset >= curRaw.length) curI++;
      let skippedTitle = false;

      while (curI < tokens.length) {
        const t = tokens[curI];
        const r = t.raw ?? t.value;
        // Skip leading cmd delimiters at `curOff` to inspect whether this argument starts with `"` (a window title)
        let leadPos = curOff;
        while (leadPos < r.length) {
          if (isCmdLeadSkipChar(r[leadPos])) {
            leadPos++;
          } else if (r[leadPos] === '^' && leadPos + 1 < r.length && isCmdLeadSkipChar(r[leadPos + 1])) {
            leadPos += 2;
          } else {
            break;
          }
        }
        if (leadPos >= r.length) {
          curI++;
          curOff = 0;
          continue;
        }
        const startsWithQuote = r[leadPos] === '"';
        let tv;
        let tokQuoted = startsWithQuote || (curOff === 0 && t.quoted);
        let advanceOne;
        const info = getCmdTokInfo(t);
        if (!startsWithQuote && !info.hasMarker && info.hasCmdSep) {
          const sp = scanCmdHeadSplit(r, curOff, info.lastQuoteIdx);
          if (sp?.skippedOnly) {
            curI++;
            curOff = 0;
            continue;
          }
          if (sp) {
            tv = sp.headVal;
            tokQuoted = false;
            advanceOne = () => {
              if (sp.nextOffset < r.length) {
                curOff = sp.nextOffset;
              } else {
                curI++;
                curOff = 0;
              }
            };
          }
        }
        let hasMoreInToken = false;
        if (!advanceOne) {
          if (startsWithQuote) {
            // Consume the entire quoted title token including adjacent/doubled quotes (`"x""y"`, `""""`, `"a"b"c"`)
            // until unquoted whitespace or cmd header separator.
            let qEnd = leadPos;
            let inQ = false;
            while (qEnd < r.length) {
              const c = r[qEnd];
              if (c === '"') {
                inQ = !inQ;
                qEnd++;
                continue;
              }
              if (!inQ && isCmdSepOnlyChar(c)) break;
              qEnd++;
            }
            tv = unescapeCmdRawSpan(r.slice(0, qEnd), leadPos, false).value;
            hasMoreInToken = qEnd < r.length;
            advanceOne = () => {
              if (qEnd < r.length) {
                curOff = qEnd;
              } else {
                curI++;
                curOff = 0;
              }
            };
          } else {
            tv = curOff > 0 ? unescapeCmdRawSpan(r, curOff, false).value : t.value;
            advanceOne = () => {
              curI++;
              curOff = 0;
            };
          }
        }
        const low = tv.toLowerCase();
        if (low === '/d' || low === '/affinity' || low === '/node' || low === '/machine') {
          advanceOne();
          if (curI < tokens.length) {
            curI++;
            curOff = 0;
          }
          continue;
        }
        if (!startsWithQuote && low.startsWith('/')) {
          advanceOne();
          continue;
        }
        if (!skippedTitle && tokQuoted) {
          if (curI + 1 < tokens.length || hasMoreInToken) {
            skippedTitle = true;
            advanceOne();
            continue;
          }
        }
        break;
      }
      if (curI < tokens.length) {
        i = curI;
        cmdTokenOffset = curOff;
        continue;
      }
      break;
    }

    // Skip Bash `case` arm pattern labels like `*)`, `foo)`, `(foo)`
    if (shell === 'bash' && val.endsWith(')') && i + 1 < tokens.length) {
      i++;
      continue;
    }

    if (CONTROL_PREFIXES.has(base)) {
      if (shell === 'cmd' && cmdSplit && !cmdSplit.sepIsSlash && cmdSplit.nextOffset < curRaw.length) {
        cmdTokenOffset = cmdSplit.nextOffset;
      } else {
        i++;
        cmdTokenOffset = 0;
      }
      continue;
    }
    if ((val === '&' || val === '.') && i + 1 < tokens.length) {
      i++;
      continue;
    }
    if (shell !== 'cmd' && isBashPrefixAssignmentToken(val)) {
      i++;
      continue;
    }
    // Leading output redirections (`>/dev/null cmd`, `>|/dev/null cmd`, `{fd}>/dev/null cmd`, `2>&1 cmd`, `2>&- cmd`)
    if (!tokens[i].quoted && /^(?:\d+|&|\*|\{[A-Za-z_]\w*\})?(?:>>?|>\||>&(?:\d+|-)|>>?&(?:\d+|-))$/.test(val)) {
      if (/&(?:\d+|-)$/.test(val)) {
        i++;
      } else {
        i += 2;
      }
      continue;
    }
    // Leading fd-close/dup input redirection (`<&- cmd`, `0<&- cmd`, `3<&0 cmd`, `{fd}<&- cmd`)
    if (shell !== 'powershell' && !tokens[i].quoted && /^(?:\d+|\{[A-Za-z_]\w*\})?<&(?:\d+|-)$/.test(val)) {
      i++;
      continue;
    }
    // Leading Bash here-string `<<< "cmd" bash`
    if (shell !== 'powershell' && !tokens[i].quoted && (val === '<<<' || val.startsWith('<<<'))) {
      if (val === '<<<' && i + 1 < tokens.length) {
        leadingRedirArgs.push(tokens[i], tokens[i + 1]);
        i += 2;
      } else {
        leadingRedirArgs.push(tokens[i]);
        i++;
      }
      continue;
    }
    // Leading Bash heredoc redirection (`<<EOF bash`, `<<-EOF bash`, `<<'EOF' bash`, `<<"EOF" bash`, `<<\EOF bash`)
    if (shell !== 'powershell' && shell !== 'cmd' && !/^["']/.test(curRaw) && /^(?:\d+|\{[A-Za-z_]\w*\})?<<-?/.test(val)) {
      if (/^(?:\d+|\{[A-Za-z_]\w*\})?<<-?$/.test(val) && i + 1 < tokens.length) {
        i += 2;
      } else {
        i++;
      }
      continue;
    }
    // Leading input / read-write redirection (`< .env cmd`, `0< .env cmd`, `<> /dev/null cmd`, `{fd}< .env cmd`, or standalone `$(<.env)`)
    if (shell !== 'powershell' && !tokens[i].quoted && /^(?:\d+|\{[A-Za-z_]\w*\})?<(?!<)/.test(val)) {
      if (/^(?:\d+|\{[A-Za-z_]\w*\})?<>?$/.test(val) && i + 1 < tokens.length) {
        leadingRedirArgs.push(tokens[i], tokens[i + 1]);
        inputRedirTargets.push(tokens[i + 1].value);
        i += 2;
      } else {
        leadingRedirArgs.push(tokens[i]);
        inputRedirTargets.push(val.replace(/^(?:\d+|\{[A-Za-z_]\w*\})?<>?/, ''));
        i++;
      }
      continue;
    }
    // `command [-p] [--] <cmd>` — never unwrap lookup-only `command -v` / `command -V`
    if (base === 'command') {
      let k = i + 1;
      let isLookup = false;
      while (k < tokens.length && tokens[k].value.startsWith('-')) {
        const flag = tokens[k].value;
        if (flag === '--') {
          k++;
          break;
        }
        if (/[vV]/.test(flag)) {
          isLookup = true;
          break;
        }
        k++;
      }
      if (!isLookup && k < tokens.length) {
        i = k;
        continue;
      }
      break;
    }
    if (base === 'time') {
      i++;
      while (i < tokens.length && tokens[i].value.startsWith('-')) i++;
      continue;
    }
    if (base === 'sudo') {
      i++;
      while (i < tokens.length && tokens[i].value.startsWith('-')) {
        const flag = tokens[i].value;
        i++;
        if (SUDO_OPTS_WITH_ARG.has(flag) && i < tokens.length) i++;
      }
      continue;
    }
    if (base === 'doas') {
      i++;
      while (i < tokens.length && tokens[i].value.startsWith('-')) {
        const flag = tokens[i].value;
        i++;
        if (DOAS_OPTS_WITH_ARG.has(flag) && i < tokens.length) i++;
      }
      continue;
    }
    if (base === 'env') {
      const envStart = i;
      let hasSplitString = false;
      i++;
      while (i < tokens.length) {
        const tval = tokens[i].value;
        if (tval === '--') {
          i++;
          break;
        }
        if (tval === '-S' || tval === '--split-string' || tval.startsWith('--split-string=')) {
          hasSplitString = true;
          break;
        }
        if (ENV_OPTS_WITH_ARG.has(tval)) {
          i += 2;
          continue;
        }
        if (tval.startsWith('-') || /^[A-Za-z_]\w*=/.test(tval)) {
          i++;
          continue;
        }
        break;
      }
      if (hasSplitString) {
        // Leave `env -S "..."` intact so `extractNestedCommands` parses its split string as a shell command
        i = envStart;
        break;
      }
      continue;
    }
    if (base === 'timeout') {
      i++;
      while (i < tokens.length && tokens[i].value.startsWith('-')) {
        const flag = tokens[i].value;
        i++;
        if (TIMEOUT_OPTS_WITH_ARG.has(flag) && i < tokens.length) i++;
      }
      if (i < tokens.length && /^\d+(?:\.\d+)?[smhd]?$/i.test(tokens[i].value)) {
        i++;
      }
      continue;
    }
    if (base === 'nice') {
      i++;
      while (i < tokens.length && tokens[i].value.startsWith('-')) {
        const flag = tokens[i].value;
        i++;
        if ((flag === '-n' || flag === '--adjustment') && i < tokens.length) i++;
      }
      continue;
    }
    if (base === 'ionice') {
      i++;
      while (i < tokens.length && tokens[i].value.startsWith('-')) {
        const flag = tokens[i].value;
        i++;
        if (IONICE_OPTS_WITH_ARG.has(flag) && i < tokens.length) i++;
      }
      continue;
    }
    if (base === 'stdbuf') {
      i++;
      while (i < tokens.length && tokens[i].value.startsWith('-')) {
        const flag = tokens[i].value;
        i++;
        if (STDBUF_OPTS_WITH_ARG.has(flag) && i < tokens.length) i++;
      }
      continue;
    }
    if (base === 'xargs') {
      i++;
      while (i < tokens.length && tokens[i].value.startsWith('-')) {
        const flag = tokens[i].value;
        i++;
        if (XARGS_OPTS_WITH_ARG.has(flag) && i < tokens.length) i++;
      }
      continue;
    }
    if (shell === 'cmd') {
      cmdFinalHead = val;
      if (cmdSplit && cmdSplit.nextOffset < curRaw.length) {
        const tailStart = cmdSplit.nextOffset;
        const tailFirst = curRaw[tailStart];
        const preserveQ =
          tailFirst === '/' ||
          tailFirst === '(' ||
          tailFirst === '"' ||
          (tailFirst === '^' && curRaw[tailStart + 1] === '/');
        cmdTailArg = unescapeCmdRawSpan(curRaw, tailStart, preserveQ);
      }
    }
    break;
  }

  if (i >= tokens.length) {
    return {
      head: null,
      headRaw: null,
      args: leadingRedirArgs,
      inputRedirTargets,
      isAssignment: isPowerShellAssign || isBashAssign,
    };
  }

  let headTok = cmdFinalHead !== null ? cmdFinalHead : tokens[i].value;
  const headRawTok = tokens[i].raw ?? headTok;
  if (shell === 'cmd' && headTok.startsWith('@') && headTok.length > 1) {
    headTok = headTok.slice(1);
  }
  if (
    shell === 'powershell' &&
    headTok.startsWith('&') &&
    headTok.length > 1 &&
    !headRawTok.startsWith('"') &&
    !headRawTok.startsWith("'")
  ) {
    headTok = headTok.slice(1);
  }

  const restArgs = cmdTailArg ? [cmdTailArg, ...tokens.slice(i + 1)] : tokens.slice(i + 1);
  // Collect trailing input redirections (`cat < .env`, `grep KEY <.env`), excluding `<<` and `<<<`
  for (let j = 0; j < restArgs.length; j++) {
    const tv = restArgs[j].value;
    if (/^\d?<$/.test(tv) && j + 1 < restArgs.length) {
      inputRedirTargets.push(restArgs[j + 1].value);
      j++;
    } else if (/^\d?<(?!<).+/.test(tv)) {
      inputRedirTargets.push(tv.replace(/^\d?</, ''));
    }
  }

  return {
    head: commandBasename(headTok),
    headRaw: headTok.toLowerCase(),
    args: [...leadingRedirArgs, ...restArgs],
    inputRedirTargets,
    isAssignment: isPowerShellAssign || isBashAssign,
  };
}

function readHeredocBody(h) {
  if (typeof h.body === 'string') return h.body;
  if (typeof h.sourceText === 'string' && typeof h.bodyStart === 'number' && typeof h.bodyEnd === 'number') {
    return h.sourceText.slice(h.bodyStart, h.bodyEnd);
  }
  return '';
}

function quoteShellArg(s) {
  if (s === '') return '""';
  if (/[\s"'`$&|;()<>#{}[\]\\~*?!=]/.test(s)) {
    return `"${s.replace(/([\\"$`])/g, '\\$1')}"`;
  }
  return s;
}

/**
 * If a token is a parenthesized string literal marker such as `("git reset --hard")` or `(("..."))`,
 * unwrap and return the inner string value; otherwise return null.
 */
export function resolveParenStringArg(
  tokVal,
  groups,
  markerPrefix = GROUP_MARKER_PREFIX,
  markerSuffix = GROUP_MARKER_SUFFIX,
) {
  if (!groups || typeof tokVal !== 'string') return null;
  let cur = tokVal.trim();
  for (let depth = 0; depth < 6; depth++) {
    if (!cur.startsWith(markerPrefix) || !cur.endsWith(markerSuffix)) break;
    const idStr = cur.slice(markerPrefix.length, cur.length - markerSuffix.length);
    if (!/^\d+$/.test(idStr)) break;
    const grp = groups[Number(idStr)];
    if (!grp || grp.kind !== 'group') break;
    const inner = grp.buf.trim();
    if (!inner) return null;
    if (inner.startsWith(markerPrefix) && inner.endsWith(markerSuffix)) {
      cur = inner;
      continue;
    }
    const segs = tokenizeFrameSegments(inner, 'powershell');
    if (segs.length === 1 && segs[0].tokens.length === 1 && segs[0].tokens[0].quoted) {
      return segs[0].tokens[0].value;
    }
    return null;
  }
  return null;
}

/**
 * Extract nested command strings from shell wrappers (`bash -xc "..."`, `bash <<< "..."`,
 * `bash <<'EOF'`, `powershell -Command "..."`, `cmd /c "..."`, `wsl ...`, `watch ...`,
 * `find ... -exec ... \;`, `eval`, `iex`).
 */
export function extractNestedCommands(
  head,
  args,
  heredocs = [],
  groups = null,
  markerPrefix = GROUP_MARKER_PREFIX,
  markerRe = GROUP_MARKER_RE,
  markerSuffix = GROUP_MARKER_SUFFIX,
) {
  const nested = [];
  if (!head) return nested;
  const unwrapParen = (val) => resolveParenStringArg(val, groups, markerPrefix, markerSuffix) ?? val;

  // POSIX shells: bash/sh/zsh/dash/ash/ksh with -c/-xc/-ec, `<<<` here-string, or heredoc stdin
  // For `sh`/`dash`/`ash`, inspect under BOTH Bash and strict POSIX/dash grammars so dash-only
  // behavior (`$[`, `((cmd))`, `$'...'`, `[[`, `&>`) cannot bypass the guard on Debian/Ubuntu/Alpine.
  if (['bash', 'sh', 'zsh', 'dash', 'ash', 'ksh'].includes(head)) {
    const isPosixSh = head === 'sh' || head === 'dash' || head === 'ash';
    const pushPosix = (cmdStr) => {
      nested.push({ command: cmdStr, shell: 'bash' });
      if (isPosixSh) {
        nested.push({ command: cmdStr, shell: 'bash', parseOptions: { posixShell: true } });
      }
    };
    for (let i = 0; i < args.length; i++) {
      const a = args[i].value;
      if (/^-[a-zA-Z]*c[a-zA-Z]*$/.test(a) && i + 1 < args.length) {
        pushPosix(unwrapParen(args[i + 1].value));
      } else if (a === '<<<' && i + 1 < args.length) {
        pushPosix(unwrapParen(args[i + 1].value));
        i++;
      } else if (a.startsWith('<<<') && a.length > 3) {
        pushPosix(a.slice(3));
      }
    }
    for (const h of heredocs) {
      const body = readHeredocBody(h);
      if (body.trim()) {
        pushPosix(body);
      }
    }
    return nested;
  }

  // PowerShell: pwsh / powershell with `-c`/`-Command`, positional command, `<<<`, or heredoc stdin
  if (head === 'powershell' || head === 'pwsh') {
    for (const h of heredocs) {
      const body = readHeredocBody(h);
      if (body.trim()) {
        nested.push({ command: body, shell: 'powershell' });
      }
    }
    for (let i = 0; i < args.length; i++) {
      const a = args[i].value;
      if (a === '<<<' && i + 1 < args.length) {
        nested.push({ command: unwrapParen(args[i + 1].value), shell: 'powershell' });
        i++;
      } else if (a.startsWith('<<<') && a.length > 3) {
        nested.push({ command: a.slice(3), shell: 'powershell' });
      }
    }
    for (let i = 0; i < args.length; i++) {
      const low = args[i].value.toLowerCase();
      if (low === '<<<') {
        i++;
        continue;
      }
      if (low.startsWith('<<<')) continue;
      if (/^-(?:c|co|com|comm|comma|comman|command)$/.test(low)) {
        if (i + 1 < args.length) {
          nested.push({ command: args.slice(i + 1).map((t) => unwrapParen(t.value)).join(' '), shell: 'powershell' });
        }
        return nested;
      }
      const cmdColonMatch = args[i].value.match(/^-(?:c|co|com|comm|comma|comman|command):(.+)$/i);
      if (cmdColonMatch) {
        const tail = args.slice(i + 1).map((t) => unwrapParen(t.value)).join(' ');
        nested.push({ command: tail ? `${unwrapParen(cmdColonMatch[1])} ${tail}` : unwrapParen(cmdColonMatch[1]), shell: 'powershell' });
        return nested;
      }
      if (low === '-file' || low === '-f' || low === '-encodedcommand' || low === '-e' || low === '-ec') {
        return nested;
      }
      if (PS_NO_ARG_FLAGS.has(low)) continue;
      if (PS_ONE_ARG_FLAGS.has(low)) {
        i++;
        continue;
      }
      if (low.startsWith('-')) continue;
      nested.push({ command: args.slice(i).map((t) => unwrapParen(t.value)).join(' '), shell: 'powershell' });
      return nested;
    }
    return nested;
  }

  // cmd / %COMSPEC% / $env:ComSpec with /c, /k, /r:
  // cmd.exe scans its entire command line for `/c`, `/k`, or `/r` anywhere (even mid-word or inside quotes,
  // e.g. `cmd x/c ...`, `cmd "x/c ..."`, `cmd @/c ...`, `cmd /s/c ...`, or Git Bash MSYS2 `//c`, `//r`).
  if (head === 'cmd' || head === '%comspec%' || head === '$env:comspec' || head === '${env:comspec}') {
    const restoreGroupMarkers = (text) =>
      groups && text.includes(markerPrefix) ? expandMarkers(text, groups, markerPrefix, markerRe, 0, true) : text;
    for (let i = 0; i < args.length; i++) {
      const restored = restoreGroupMarkers(args[i].value);
      if (!restored) continue;
      const m = restored.match(/\/+[ckr]/i);
      if (!m) continue;
      const beforeSwitch = restored.slice(0, m.index);
      let leadQuotes = 0;
      for (let q = 0; q < beforeSwitch.length; q++) {
        if (beforeSwitch[q] === '"') leadQuotes++;
      }
      let afterSwitch = restored.slice(m.index + m[0].length);
      if (leadQuotes % 2 === 1 && afterSwitch.startsWith('"')) {
        afterSwitch = afterSwitch.slice(1);
        leadQuotes++;
      }
      const multiTail = afterSwitch.length > 0 || args.length - (i + 1) > 1;
      const restTail = args.slice(i + 1).map((t) => {
        const parenStr = resolveParenStringArg(t.value, groups, markerPrefix, markerSuffix);
        const v = parenStr !== null ? parenStr : restoreGroupMarkers(t.value);
        if (multiTail && (t.quoted || parenStr !== null) && ((t.raw ?? '').startsWith('"') || /\s/.test(v))) {
          return `"${v.replace(/"/g, '""')}"`;
        }
        return v;
      });
      if (leadQuotes % 2 === 1 && restTail.length === 0 && afterSwitch.endsWith('"')) {
        afterSwitch = afterSwitch.slice(0, -1);
      }
      if (afterSwitch.length > 0) {
        const rest = [afterSwitch, ...restTail].join(' ');
        pushCmdNestedCommand(nested, rest);
      } else if (restTail.length > 0) {
        pushCmdNestedCommand(nested, restTail.join(' '));
      }
      break;
    }
    return nested;
  }

  // `env -S "..."` / `env --split-string="..."`
  if (head === 'env') {
    for (let i = 0; i < args.length; i++) {
      const a = args[i].value;
      if ((a === '-S' || a === '--split-string') && i + 1 < args.length) {
        const tail = args.slice(i + 2).map((t) => quoteShellArg(t.value)).join(' ');
        nested.push({ command: tail ? `${args[i + 1].value} ${tail}` : args[i + 1].value, shell: 'bash' });
        break;
      }
      if (a.startsWith('--split-string=')) {
        const splitCmd = a.slice('--split-string='.length);
        const tail = args.slice(i + 1).map((t) => quoteShellArg(t.value)).join(' ');
        nested.push({ command: tail ? `${splitCmd} ${tail}` : splitCmd, shell: 'bash' });
        break;
      }
    }
    return nested;
  }

  // `su [-l] [user] -c "..."` / `su --command="..."`
  if (head === 'su') {
    for (let i = 0; i < args.length; i++) {
      const a = args[i].value;
      if ((a === '-c' || a === '--command') && i + 1 < args.length) {
        nested.push({ command: args[i + 1].value, shell: 'bash' });
        break;
      }
      if (a.startsWith('--command=')) {
        nested.push({ command: a.slice('--command='.length), shell: 'bash' });
        break;
      }
    }
    return nested;
  }

  // `trap 'handler' SIGNAL...` (skip display-only `-p` / `-l` and reset handlers `''` / `-`)
  if (head === 'trap') {
    let i = 0;
    while (i < args.length && args[i].value.startsWith('-')) {
      const flag = args[i].value;
      if (flag === '--') {
        i++;
        break;
      }
      if (flag === '-p' || flag === '-l') return nested;
      i++;
    }
    if (i < args.length) {
      const handler = args[i].value;
      if (handler && handler !== '-') {
        nested.push({ command: handler, shell: 'bash' });
      }
    }
    return nested;
  }

  // WSL wrapper: `wsl [-d distro] [-u user] [--cd dir] [--exec|-e|--] <bash command...>`
  if (head === 'wsl') {
    let i = 0;
    while (i < args.length && args[i].value.startsWith('-')) {
      const flag = args[i].value.toLowerCase();
      if (flag === '--' || flag === '-e' || flag === '--exec') {
        i++;
        break;
      }
      i++;
      if (WSL_OPTS_WITH_ARG.has(flag) && i < args.length) i++;
    }
    if (i < args.length) {
      nested.push({
        command: args.slice(i).map((t) => quoteShellArg(t.value)).join(' '),
        shell: 'bash',
      });
    }
    return nested;
  }

  // `find ... -exec|-execdir|-ok|-okdir <cmd...> \; | +`
  if (head === 'find') {
    for (let i = 0; i < args.length; i++) {
      const low = args[i].value.toLowerCase();
      if (low === '-exec' || low === '-execdir' || low === '-ok' || low === '-okdir') {
        const cmdTokens = [];
        let j = i + 1;
        while (j < args.length) {
          const tv = args[j].value;
          if (tv === ';' || tv === '+') break;
          cmdTokens.push(tv);
          j++;
        }
        if (cmdTokens.length > 0) {
          nested.push({
            command: cmdTokens.map(quoteShellArg).join(' '),
            shell: 'bash',
          });
        }
        i = j;
      }
    }
    return nested;
  }

  // watch [-n 1] <command...>
  if (head === 'watch') {
    let i = 0;
    while (i < args.length && args[i].value.startsWith('-')) {
      const flag = args[i].value;
      i++;
      if (WATCH_OPTS_WITH_ARG.has(flag) && i < args.length) i++;
    }
    if (i < args.length) {
      nested.push({ command: args.slice(i).map((t) => t.value).join(' '), shell: 'bash' });
    }
    return nested;
  }

  // eval / iex / Invoke-Expression (supports `eval -- "..."`, `iex -Command "..."`, `iex -c:"..."`)
  if (head === 'eval') {
    let startIdx = 0;
    if (args.length > 0 && args[0].value === '--') startIdx = 1;
    if (startIdx < args.length) {
      nested.push({
        command: args.slice(startIdx).map((t) => t.value).join(' '),
        shell: 'bash',
      });
    }
    return nested;
  }
  if (head === 'iex' || head === 'invoke-expression') {
    const cmdParts = [];
    for (let i = 0; i < args.length; i++) {
      const v = args[i].value;
      const low = v.toLowerCase();
      if (/^-(?:c|co|com|comm|comma|comman|command)$/.test(low)) {
        if (i + 1 < args.length) cmdParts.push(unwrapParen(args[++i].value));
        continue;
      }
      const colonMatch = v.match(/^-(?:c|co|com|comm|comma|comman|command):(.+)$/i);
      if (colonMatch) {
        cmdParts.push(unwrapParen(colonMatch[1]));
        continue;
      }
      if (v === '--') continue;
      cmdParts.push(unwrapParen(v));
    }
    if (cmdParts.length > 0) {
      nested.push({
        command: cmdParts.join(' '),
        shell: 'powershell',
      });
    }
  }

  return nested;
}
