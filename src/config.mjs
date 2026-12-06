import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

export const DEFAULT_CONFIG = Object.freeze({
  disabledRules: [],
  allowForceWithLease: false,
  protectedProcesses: [],
  extraSecretPatterns: [],
  allowReadPatterns: [],
  customCommandRules: [],
  customReadRules: [],
  docsCheck: {
    maxBytes: 3600,
    roots: [],
    files: [],
    ignorePaths: [],
  },
});

const MAX_PROJECT_REGEX_LEN = 512;
const MAX_PROJECT_UNBOUNDED_QUANTIFIERS = 3;

/**
 * Resolve trusted configuration path (never auto-trusts project cwd by default):
 * 1. Explicit path argument (`--config`)
 * 2. `AGENT_GUARD_CONFIG` environment variable
 * 3. `~/.config/agent-guard/config.json`
 */
export function resolveTrustedConfigPath(explicitPath, cwd = process.cwd(), home = homedir()) {
  if (explicitPath) return resolve(cwd, explicitPath);
  if (process.env.AGENT_GUARD_CONFIG) return resolve(process.env.AGENT_GUARD_CONFIG);
  const userPath = join(home, '.config', 'agent-guard', 'config.json');
  if (existsSync(userPath)) return userPath;
  return null;
}

/** Backwards-compatible alias for trusted config resolution. */
export const resolveConfigPath = resolveTrustedConfigPath;

function asStringArray(value) {
  return Array.isArray(value) ? value.filter((v) => typeof v === 'string' && v.length > 0) : [];
}

function asRuleArray(value) {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (r) =>
      r &&
      typeof r === 'object' &&
      typeof r.id === 'string' &&
      r.id.length > 0 &&
      typeof r.pattern === 'string' &&
      r.pattern.length > 0 &&
      typeof r.reason === 'string' &&
      r.reason.length > 0,
  );
}

/**
 * Parse a quantifier starting at `src[idx]`.
 * Returns `{ len, min, max, isMulti, isVariable, isOptional }` or `null`.
 */
function readQuantifier(src, idx) {
  const ch = src[idx];
  if (!ch) return null;
  let len = 0;
  let min = 1;
  let max = 1;

  if (ch === '*') {
    len = 1;
    min = 0;
    max = Infinity;
  } else if (ch === '+') {
    len = 1;
    min = 1;
    max = Infinity;
  } else if (ch === '?') {
    len = 1;
    min = 0;
    max = 1;
  } else if (ch === '{') {
    const m = src.slice(idx).match(/^\{(\d+)(?:,(\d*))?\}/);
    if (!m) return null;
    len = m[0].length;
    min = Number(m[1]);
    max = m[2] === undefined ? min : m[2] === '' ? Infinity : Number(m[2]);
  } else {
    return null;
  }

  // Optional lazy/possessive modifier (`?` or `+`)
  if (src[idx + len] === '?' || src[idx + len] === '+') {
    len++;
  }

  return {
    len,
    min,
    max,
    isMulti: max > 1,
    isVariable: max > 1 && (max === Infinity || max > min),
    isOptional: min === 0,
  };
}

function shorthandMatchesChar(shorthandText, ch) {
  const candidates = [ch];
  const low = ch.toLowerCase();
  const up = ch.toUpperCase();
  if (low !== ch) candidates.push(low);
  if (up !== ch && up !== low) candidates.push(up);
  for (const c of candidates) {
    if (shorthandText === '\\d' && /[0-9]/.test(c)) return true;
    if (shorthandText === '\\D' && /[^0-9]/.test(c)) return true;
    if (shorthandText === '\\w' && /[A-Za-z0-9_]/.test(c)) return true;
    if (shorthandText === '\\W' && /[^A-Za-z0-9_]/.test(c)) return true;
    if (shorthandText === '\\s' && /\s/.test(c)) return true;
    if (shorthandText === '\\S' && /\S/.test(c)) return true;
  }
  return false;
}

function classMatchesChar(classText, ch) {
  if (!classText.startsWith('[') || !classText.endsWith(']')) return true;
  try {
    return new RegExp(classText, 'i').test(ch);
  } catch {
    return true;
  }
}

function atomsMayOverlap(a, b) {
  if (!a || !b) return true;
  if (a.kind === 'empty_class' || b.kind === 'empty_class') return false;
  if (a.kind === 'wild' || b.kind === 'wild') return true;
  if (a.kind === 'group' || b.kind === 'group') return true;
  if (a.kind === 'lit' && b.kind === 'lit') {
    return a.text.toLowerCase() === b.text.toLowerCase();
  }
  if (a.kind === 'shorthand' && b.kind === 'lit') {
    return shorthandMatchesChar(a.text, b.text);
  }
  if (a.kind === 'lit' && b.kind === 'shorthand') {
    return shorthandMatchesChar(b.text, a.text);
  }
  if (a.kind === 'class' && b.kind === 'lit') {
    return classMatchesChar(a.text, b.text);
  }
  if (a.kind === 'lit' && b.kind === 'class') {
    return classMatchesChar(b.text, a.text);
  }
  if (a.kind === 'shorthand' && b.kind === 'shorthand') {
    if (a.text === b.text) return true;
    const pair = [a.text, b.text].sort().join(',');
    // Disjoint pairs: \d vs \D, \w vs \W, \s vs \S, \d vs \s, \w vs \s
    if (pair === '\\D,\\d' || pair === '\\W,\\w' || pair === '\\S,\\s' || pair === '\\d,\\s' || pair === '\\s,\\w') {
      return false;
    }
    return true;
  }
  // Conservative default for character classes / mixed atoms: assume overlap is possible
  return true;
}

/**
 * Conservative linear-time check for ReDoS-prone constructs in untrusted project configs:
 * - Overly long patterns (> 512 chars)
 * - Backreferences (`\1`..`\9`, `\k<name>`)
 * - Nested quantifiers such as `(a+)+`, `(.*)*`, `(a+){10}`, `(.*a){20}`, `((a+)b)+`
 * - Quantified alternation groups such as `(a|a)+`, `(a|aa)*`, `(x|xy){10}`
 * - Chained or separator-bridged overlapping variable quantifiers (`x*x*`, `a+a+`, `.*.*`,
 *   `x.*x.*y`, `a*(?<n>)a*b`, `a*(?i:)a*b`, `x*y?x*`, `\w+\w+`)
 * - Excessive variable quantifiers across a pattern (> 3) or inside lookarounds (> 1)
 */
function checkNestedQuantifier(pattern, unicodeMode, vMode) {
  const src = String(pattern ?? '');
  if (src.length > MAX_PROJECT_REGEX_LEN) return true;

  const makeScope = (isLookaround = false) => ({
    hasRepeat: false,
    hasOptional: false,
    hasAlt: false,
    altBranchCount: 1,
    isLookaround,
    varQuantCount: 0,
    // Dataflow tracking across branches, nullable groups, and overlapping separator atoms:
    canMatchEmpty: true,
    anyBranchNullable: false,
    branchLeadingVarAtoms: [],
    groupLeadingVarAtoms: [],
    branchTrailingVarAtoms: [],
    groupTrailingVarAtoms: [],
    branchBarrierAtoms: [],
    groupBranchesBarrierAtoms: [],
  });

  const overlapsAny = (listA, listB) => listA.some((a) => listB.some((b) => atomsMayOverlap(a, b)));
  const mergeAtomLists = (a, b) => (b.length === 0 ? a : a.length === 0 ? [...b] : [...a, ...b]);
  const filterSurvivingTrailing = (trailing, branchesBarriers) =>
    trailing.filter((v) => branchesBarriers.some((barriers) => barriers.every((b) => atomsMayOverlap(v, b))));

  const flushBranchIntoGroup = (scope) => {
    if (scope.canMatchEmpty) scope.anyBranchNullable = true;
    scope.groupLeadingVarAtoms = mergeAtomLists(scope.groupLeadingVarAtoms, scope.branchLeadingVarAtoms);
    scope.groupTrailingVarAtoms = mergeAtomLists(scope.groupTrailingVarAtoms, scope.branchTrailingVarAtoms);
    if (scope.groupBranchesBarrierAtoms.length < 16) {
      scope.groupBranchesBarrierAtoms.push(scope.branchBarrierAtoms);
    } else {
      scope.groupBranchesBarrierAtoms = [[]];
    }
  };

  const stack = [makeScope(false)];
  let totalVarQuantifiers = 0;
  let consecutiveOptionals = 0;
  let totalOptionals = 0;
  let altBranchProduct = 1;
  let i = 0;

  while (i < src.length) {
    const scope = stack[stack.length - 1];
    const ch = src[i];

    // Group open (capturing, non-capturing, lookaround, named `(?<name>...)`, modifier `(?i:...)`)
    if (ch === '(') {
      let isLookaround = false;
      let advance = 1;
      if (src[i + 1] === '?') {
        const rest = src.slice(i + 2);
        if (rest.startsWith('=') || rest.startsWith('!')) {
          isLookaround = true;
          advance = 3;
        } else if (rest.startsWith('<=') || rest.startsWith('<!')) {
          isLookaround = true;
          advance = 4;
        } else if (rest.startsWith(':')) {
          advance = 3;
        } else if (rest.startsWith('<')) {
          const closeAngle = rest.indexOf('>', 1);
          if (closeAngle === -1) return true;
          advance = 2 + closeAngle + 1;
        } else {
          const modMatch = rest.match(/^[a-zA-Z]*-?[a-zA-Z]*:/);
          if (!modMatch) return true;
          advance = 2 + modMatch[0].length;
        }
      }
      stack.push(makeScope(isLookaround));
      i += advance;
      continue;
    }

    // Group close
    if (ch === ')') {
      if (stack.length <= 1) {
        i++;
        continue;
      }
      const closed = stack.pop();
      flushBranchIntoGroup(closed);
      if (closed.altBranchCount > 1) {
        altBranchProduct *= closed.altBranchCount;
        if (altBranchProduct > 256) return true;
      }
      const parent = stack[stack.length - 1];
      const q = readQuantifier(src, i + 1);
      const groupNullable = closed.isLookaround || closed.anyBranchNullable;
      const groupLeading = closed.isLookaround ? [] : closed.groupLeadingVarAtoms;
      const groupTrailing = closed.isLookaround ? [] : closed.groupTrailingVarAtoms;
      const closedBranches = closed.isLookaround ? [[]] : closed.groupBranchesBarrierAtoms;

      if (q) {
        if (q.isMulti && (closed.hasRepeat || closed.hasAlt || closed.hasOptional || groupNullable)) {
          return true;
        }
        if (q.isOptional) {
          parent.hasOptional = true;
          consecutiveOptionals++;
          totalOptionals++;
          if (consecutiveOptionals >= 6 || totalOptionals > 10) return true;
        } else {
          consecutiveOptionals = 0;
        }
        const effectiveNullable = groupNullable || q.isOptional;
        const effectiveBranches = effectiveNullable ? [[], ...closedBranches] : closedBranches;
        const effectiveAtom = [{ kind: 'group', text: '()' }];

        if (q.isVariable) {
          totalVarQuantifiers++;
          parent.varQuantCount++;
          if (totalVarQuantifiers > MAX_PROJECT_UNBOUNDED_QUANTIFIERS) return true;
          if (parent.isLookaround && parent.varQuantCount > 1) return true;
          if (overlapsAny(parent.branchTrailingVarAtoms, effectiveAtom)) return true;
          if (parent.canMatchEmpty) {
            parent.branchLeadingVarAtoms = mergeAtomLists(parent.branchLeadingVarAtoms, effectiveAtom);
          }
          parent.branchTrailingVarAtoms = effectiveNullable
            ? mergeAtomLists(parent.branchTrailingVarAtoms, effectiveAtom)
            : effectiveAtom;
          if (!effectiveNullable) parent.canMatchEmpty = false;
        } else {
          if (overlapsAny(parent.branchTrailingVarAtoms, groupLeading)) return true;
          if (parent.canMatchEmpty) {
            parent.branchLeadingVarAtoms = mergeAtomLists(parent.branchLeadingVarAtoms, groupLeading);
          }
          const surviving = filterSurvivingTrailing(parent.branchTrailingVarAtoms, effectiveBranches);
          parent.branchTrailingVarAtoms = mergeAtomLists(surviving, groupTrailing);
          if (!effectiveNullable) {
            if (closedBranches.length === 1) {
              for (const b of closedBranches[0]) {
                if (parent.branchBarrierAtoms.length < 32) parent.branchBarrierAtoms.push(b);
              }
            }
            parent.canMatchEmpty = false;
          }
        }
        if (q.isMulti || closed.hasRepeat) parent.hasRepeat = true;
        i += 1 + q.len;
      } else {
        if (closed.hasRepeat) parent.hasRepeat = true;
        if (closed.hasOptional) parent.hasOptional = true;
        if (overlapsAny(parent.branchTrailingVarAtoms, groupLeading)) return true;
        if (parent.canMatchEmpty) {
          parent.branchLeadingVarAtoms = mergeAtomLists(parent.branchLeadingVarAtoms, groupLeading);
        }
        const effectiveBranches = groupNullable ? [[], ...closedBranches] : closedBranches;
        const surviving = filterSurvivingTrailing(parent.branchTrailingVarAtoms, effectiveBranches);
        parent.branchTrailingVarAtoms = mergeAtomLists(surviving, groupTrailing);
        if (!groupNullable) {
          if (closedBranches.length === 1) {
            for (const b of closedBranches[0]) {
              if (parent.branchBarrierAtoms.length < 32) parent.branchBarrierAtoms.push(b);
            }
          }
          parent.canMatchEmpty = false;
          consecutiveOptionals = 0;
        }
        i++;
      }
      continue;
    }

    // Alternation `|` finalizes current branch into group summary and starts a fresh branch
    if (ch === '|') {
      scope.hasAlt = true;
      scope.altBranchCount++;
      flushBranchIntoGroup(scope);
      scope.canMatchEmpty = true;
      scope.branchLeadingVarAtoms = [];
      scope.branchTrailingVarAtoms = [];
      scope.branchBarrierAtoms = [];
      consecutiveOptionals = 0;
      i++;
      continue;
    }

    // Anchors (`^`, `$`) do not consume characters
    if (ch === '^' || ch === '$') {
      i++;
      continue;
    }

    // Read one regex atom (character class, escape, `.`, or literal)
    let atom = null;
    let atomEnd = i + 1;

    if (ch === '[') {
      let j = i + 1;
      if (src[j] === '^') j++;
      while (j < src.length) {
        if (src[j] === '\\' && j + 1 < src.length) {
          j += 2;
          continue;
        }
        if (vMode && src[j] === '[') {
          // Reject nested Unicode-set character classes in untrusted project patterns
          return true;
        }
        if (src[j] === ']') {
          j++;
          break;
        }
        j++;
      }
      const clsText = src.slice(i, j);
      if (clsText === '[^]') {
        atom = { kind: 'wild', text: '[^]' };
      } else if (clsText === '[]') {
        atom = { kind: 'empty_class', text: '[]' };
      } else {
        atom = { kind: 'class', text: clsText };
      }
      atomEnd = j;
    } else if (ch === '\\' && i + 1 < src.length) {
      const next = src[i + 1];
      // Reject backreferences (`\1`..`\9`, `\k<name>`) in untrusted project patterns
      if (/[1-9]/.test(next) || (next === 'k' && src[i + 2] === '<')) {
        return true;
      }
      if (next === 'b' || next === 'B') {
        i += 2;
        continue;
      }
      if (unicodeMode && (next === 'p' || next === 'P') && src[i + 2] === '{') {
        const closeBrace = src.indexOf('}', i + 3);
        if (closeBrace === -1) return true;
        atom = { kind: 'class', text: src.slice(i, closeBrace + 1) };
        atomEnd = closeBrace + 1;
      } else if (next === 'x' && /^[0-9a-fA-F]{2}/.test(src.slice(i + 2, i + 4))) {
        atom = { kind: 'lit', text: String.fromCharCode(parseInt(src.slice(i + 2, i + 4), 16)) };
        atomEnd = i + 4;
      } else if (unicodeMode && next === 'u' && src[i + 2] === '{') {
        const closeBrace = src.indexOf('}', i + 3);
        if (closeBrace === -1) return true;
        const hex = src.slice(i + 3, closeBrace);
        if (/^[0-9a-fA-F]+$/.test(hex)) {
          const cp = parseInt(hex, 16);
          atom = cp <= 0x10ffff ? { kind: 'lit', text: String.fromCodePoint(cp) } : { kind: 'wild', text: '\\u' };
        } else {
          atom = { kind: 'wild', text: '\\u' };
        }
        atomEnd = closeBrace + 1;
      } else if (next === 'u' && /^[0-9a-fA-F]{4}/.test(src.slice(i + 2, i + 6))) {
        atom = { kind: 'lit', text: String.fromCharCode(parseInt(src.slice(i + 2, i + 6), 16)) };
        atomEnd = i + 6;
      } else if (next === 'c' && i + 2 < src.length && /[A-Za-z]/.test(src[i + 2])) {
        atom = { kind: 'lit', text: String.fromCharCode(src.charCodeAt(i + 2) % 32) };
        atomEnd = i + 3;
      } else if (next === 'n') {
        atom = { kind: 'lit', text: '\n' };
        atomEnd = i + 2;
      } else if (next === 'r') {
        atom = { kind: 'lit', text: '\r' };
        atomEnd = i + 2;
      } else if (next === 't') {
        atom = { kind: 'lit', text: '\t' };
        atomEnd = i + 2;
      } else if (next === 'f') {
        atom = { kind: 'lit', text: '\f' };
        atomEnd = i + 2;
      } else if (next === 'v') {
        atom = { kind: 'lit', text: '\v' };
        atomEnd = i + 2;
      } else if (next === '0') {
        atom = { kind: 'lit', text: '\0' };
        atomEnd = i + 2;
      } else if (/[dDwWsS]/.test(next)) {
        atom = { kind: 'shorthand', text: `\\${next}` };
        atomEnd = i + 2;
      } else {
        atom = { kind: 'lit', text: next };
        atomEnd = i + 2;
      }
    } else if (ch === '.') {
      atom = { kind: 'wild', text: '.' };
    } else {
      atom = { kind: 'lit', text: ch };
    }

    const q = readQuantifier(src, atomEnd);
    if (q) {
      if (q.isMulti) scope.hasRepeat = true;
      if (q.isOptional) {
        scope.hasOptional = true;
        consecutiveOptionals++;
        totalOptionals++;
        if (consecutiveOptionals >= 6 || totalOptionals > 10) return true;
      } else {
        consecutiveOptionals = 0;
      }
      if (q.isVariable) {
        totalVarQuantifiers++;
        scope.varQuantCount++;
        if (totalVarQuantifiers > MAX_PROJECT_UNBOUNDED_QUANTIFIERS) return true;
        if (scope.isLookaround && scope.varQuantCount > 1) return true;
        if (overlapsAny(scope.branchTrailingVarAtoms, [atom])) return true;
        if (scope.canMatchEmpty) {
          scope.branchLeadingVarAtoms = mergeAtomLists(scope.branchLeadingVarAtoms, [atom]);
        }
        if (q.isOptional) {
          scope.branchTrailingVarAtoms = mergeAtomLists(scope.branchTrailingVarAtoms, [atom]);
        } else {
          scope.branchTrailingVarAtoms = [atom];
          if (scope.branchBarrierAtoms.length < 32) scope.branchBarrierAtoms.push(atom);
          scope.canMatchEmpty = false;
        }
      } else if (!q.isOptional) {
        scope.branchTrailingVarAtoms = scope.branchTrailingVarAtoms.filter((v) => atomsMayOverlap(v, atom));
        if (scope.branchBarrierAtoms.length < 32) scope.branchBarrierAtoms.push(atom);
        scope.canMatchEmpty = false;
      }
      i = atomEnd + q.len;
    } else {
      scope.branchTrailingVarAtoms = scope.branchTrailingVarAtoms.filter((v) => atomsMayOverlap(v, atom));
      if (scope.branchBarrierAtoms.length < 32) scope.branchBarrierAtoms.push(atom);
      scope.canMatchEmpty = false;
      consecutiveOptionals = 0;
      i = atomEnd;
    }
  }

  return false;
}

export function hasNestedQuantifier(pattern, flags = undefined) {
  if (typeof flags === 'string') {
    const vMode = flags.includes('v');
    const unicodeMode = vMode || flags.includes('u');
    return checkNestedQuantifier(pattern, unicodeMode, vMode);
  }
  return checkNestedQuantifier(pattern, false, false) || checkNestedQuantifier(pattern, true, false);
}

function attachTrustedCounts(cfg, counts) {
  if (!counts) return cfg;
  Object.defineProperty(cfg, '_trustedCounts', {
    value: {
      extraSecretPatterns: counts.extraSecretPatterns,
      customCommandRules: counts.customCommandRules,
      customReadRules: counts.customReadRules,
    },
    enumerable: false,
    configurable: true,
  });
  return cfg;
}

export function normalizeConfig(raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const docs = src.docsCheck && typeof src.docsCheck === 'object' && !Array.isArray(src.docsCheck) ? src.docsCheck : {};
  const normalized = {
    disabledRules: asStringArray(src.disabledRules),
    allowForceWithLease: Boolean(src.allowForceWithLease),
    protectedProcesses: asStringArray(src.protectedProcesses),
    extraSecretPatterns: asStringArray(src.extraSecretPatterns),
    allowReadPatterns: asStringArray(src.allowReadPatterns),
    customCommandRules: asRuleArray(src.customCommandRules),
    customReadRules: asRuleArray(src.customReadRules),
    docsCheck: {
      maxBytes:
        typeof docs.maxBytes === 'number' && Number.isFinite(docs.maxBytes) && docs.maxBytes > 0
          ? docs.maxBytes
          : DEFAULT_CONFIG.docsCheck.maxBytes,
      roots: asStringArray(docs.roots),
      files: asStringArray(docs.files),
      ignorePaths: asStringArray(docs.ignorePaths),
    },
  };
  if (src._trustedCounts && typeof src._trustedCounts === 'object') {
    attachTrustedCounts(normalized, src._trustedCounts);
  }
  return normalized;
}

/**
 * Merge an untrusted project-level config additively onto a trusted base config.
 * Project configs may ONLY add restrictions (extra secrets, protected processes, custom rules);
 * they can NEVER disable built-in rules, widen allowReadPatterns, enable allowForceWithLease,
 * override an omitted docsCheck.maxBytes, or inject ReDoS-prone regex patterns.
 * Preserves `_trustedCounts` (non-enumerable) so evaluation runs trusted user rules strictly
 * before untrusted project rules.
 */
export function mergeProjectConfigAdditively(baseConfig, projectRaw, warnings = []) {
  const base = normalizeConfig(baseConfig);
  const rawObj = projectRaw && typeof projectRaw === 'object' && !Array.isArray(projectRaw) ? projectRaw : {};
  const proj = normalizeConfig(rawObj);
  const dedupe = (a, b) => [...new Set([...a, ...b])];

  const filterSafePatterns = (patterns, label) =>
    patterns.filter((p) => {
      if (hasNestedQuantifier(p, 'i')) {
        warnings.push(`[agent-guard] Warning: skipped project ${label} with ReDoS risk: ${p}`);
        return false;
      }
      return true;
    });

  const mergeRules = (a, b, label) => {
    const existingIds = new Set(a.map((r) => r.id));
    const safeB = b.filter((r) => {
      if (existingIds.has(r.id)) return false;
      const flags = typeof r.flags === 'string' ? r.flags : 'i';
      if (hasNestedQuantifier(r.pattern, flags)) {
        warnings.push(`[agent-guard] Warning: skipped project ${label} "${r.id}" with ReDoS risk: ${r.pattern}`);
        return false;
      }
      return true;
    });
    return [...a, ...safeB];
  };

  const rawProjMax = rawObj.docsCheck && typeof rawObj.docsCheck === 'object' ? rawObj.docsCheck.maxBytes : undefined;
  const hasExplicitProjMax = typeof rawProjMax === 'number' && Number.isFinite(rawProjMax) && rawProjMax > 0;

  const baseCounts = base._trustedCounts ?? {
    extraSecretPatterns: base.extraSecretPatterns.length,
    customCommandRules: base.customCommandRules.length,
    customReadRules: base.customReadRules.length,
  };

  const merged = {
    disabledRules: base.disabledRules,
    allowForceWithLease: base.allowForceWithLease,
    allowReadPatterns: base.allowReadPatterns,
    protectedProcesses: dedupe(base.protectedProcesses, proj.protectedProcesses),
    extraSecretPatterns: dedupe(
      base.extraSecretPatterns,
      filterSafePatterns(proj.extraSecretPatterns, 'extraSecretPatterns'),
    ),
    customCommandRules: mergeRules(base.customCommandRules, proj.customCommandRules, 'customCommandRules'),
    customReadRules: mergeRules(base.customReadRules, proj.customReadRules, 'customReadRules'),
    docsCheck: {
      maxBytes: hasExplicitProjMax ? Math.min(base.docsCheck.maxBytes, rawProjMax) : base.docsCheck.maxBytes,
      roots: dedupe(base.docsCheck.roots, proj.docsCheck.roots),
      files: dedupe(base.docsCheck.files, proj.docsCheck.files),
      ignorePaths: base.docsCheck.ignorePaths,
    },
  };

  return attachTrustedCounts(merged, baseCounts);
}

function readJsonFile(target, { strict, warnings }) {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(target, 'utf8').replace(/^\uFEFF/, ''));
  } catch (err) {
    const msg = `[agent-guard] Warning: failed to parse config ${target}: ${err.message}`;
    if (strict) throw new Error(msg);
    warnings.push(msg);
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    const msg = `[agent-guard] Warning: config ${target} must contain a JSON object`;
    if (strict) throw new Error(msg);
    warnings.push(msg);
    return null;
  }
  return parsed;
}

/**
 * Load configuration safely.
 * - By default, loads ONLY trusted config (`--config`, `AGENT_GUARD_CONFIG`, `~/.config/agent-guard/config.json`)
 *   so an untrusted repo or agent-written `./agent-guard.config.json` cannot silently disable guards.
 * - When `allowProjectConfig` is true (or `AGENT_GUARD_ALLOW_PROJECT_CONFIG=1`), also loads
 *   `./agent-guard.config.json` additively (cannot weaken or disable existing rules).
 */
export function loadConfig({
  configPath,
  cwd = process.cwd(),
  home = homedir(),
  strict = false,
  allowProjectConfig = process.env.AGENT_GUARD_ALLOW_PROJECT_CONFIG === '1',
  warn = false,
} = {}) {
  const warnings = [];
  const trustedPath = resolveTrustedConfigPath(configPath, cwd, home);

  let config = normalizeConfig({});
  let loadedTrustedPath = null;

  if (trustedPath && existsSync(trustedPath)) {
    const raw = readJsonFile(trustedPath, { strict, warnings });
    if (raw !== null) {
      config = normalizeConfig(raw);
      loadedTrustedPath = trustedPath;
    }
  } else if (trustedPath) {
    const msg = `[agent-guard] Warning: config file not found: ${trustedPath}`;
    if (strict && configPath) throw new Error(`Config file not found: ${trustedPath}`);
    warnings.push(msg);
  }

  let loadedProjectPath = null;
  if (allowProjectConfig) {
    const localPath = join(cwd, 'agent-guard.config.json');
    if (existsSync(localPath) && resolve(localPath) !== resolve(loadedTrustedPath ?? '')) {
      const projRaw = readJsonFile(localPath, { strict: false, warnings });
      if (projRaw !== null) {
        config = mergeProjectConfigAdditively(config, projRaw, warnings);
        loadedProjectPath = localPath;
      }
    }
  }

  if (warn && warnings.length > 0) {
    for (const w of warnings) process.stderr.write(`${w}\n`);
  }

  return {
    config,
    configPath: loadedTrustedPath,
    projectConfigPath: loadedProjectPath,
    warnings,
  };
}
