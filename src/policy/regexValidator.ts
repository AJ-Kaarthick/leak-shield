import { CustomPatternConfig } from '../types';
import { IMMUTABLE_SECURITY_INVARIANTS } from './defaultPolicy';
import { RegexValidationIssue } from './types';

export interface RegexCheckResult {
  valid: boolean;
  reason?: string;
}

/**
 * Validates a user-defined regex statically before compiling or running it,
 * rejecting syntax errors, overly long patterns, backreferences, and common
 * catastrophic backtracking (ReDoS) constructs such as nested quantifiers.
 */
export function validateCustomRegexPattern(pattern: string): RegexCheckResult {
  if (typeof pattern !== 'string' || pattern.length === 0) {
    return { valid: false, reason: 'Regex pattern must be a non-empty string.' };
  }

  if (pattern.length > IMMUTABLE_SECURITY_INVARIANTS.maxCustomRegexLength) {
    return {
      valid: false,
      reason: `Regex pattern exceeds maximum allowed length (${IMMUTABLE_SECURITY_INVARIANTS.maxCustomRegexLength} chars).`,
    };
  }

  // Verify JavaScript RegExp syntax first
  try {
    new RegExp(pattern, 'g');
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { valid: false, reason: `Invalid regular expression syntax: ${msg}` };
  }

  // Reject backreferences (\1 .. \9) which can produce exponential backtracking
  if (hasUnescapedBackreference(pattern)) {
    return { valid: false, reason: 'Backreferences (\\1-\\9) are disallowed for ReDoS safety.' };
  }

  // Inspect group structure for nested quantifiers and quantified ambiguous alternations
  const structuralIssue = inspectRegexStructure(pattern);
  if (structuralIssue) {
    return { valid: false, reason: structuralIssue };
  }

  return { valid: true };
}

export function validateCustomPatterns(configs: CustomPatternConfig[]): {
  safePatterns: CustomPatternConfig[];
  issues: RegexValidationIssue[];
} {
  const safePatterns: CustomPatternConfig[] = [];
  const issues: RegexValidationIssue[] = [];

  for (const cfg of configs) {
    if (!cfg || typeof cfg.id !== 'string' || typeof cfg.name !== 'string') {
      issues.push({
        patternId: String(cfg?.id ?? 'unknown'),
        patternName: String(cfg?.name ?? 'Unknown'),
        regex: String(cfg?.regex ?? ''),
        reason: 'Custom pattern must define string id, name, and regex.',
      });
      continue;
    }

    const res = validateCustomRegexPattern(cfg.regex);
    if (res.valid) {
      safePatterns.push(cfg);
    } else {
      issues.push({
        patternId: cfg.id,
        patternName: cfg.name,
        regex: cfg.regex,
        reason: res.reason || 'Unsafe custom pattern rejected.',
      });
    }
  }

  return { safePatterns, issues };
}

function hasUnescapedBackreference(pattern: string): boolean {
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '\\') {
      const next = pattern[i + 1];
      if (!inCharClass && next && next >= '1' && next <= '9') {
        return true;
      }
      i++;
      continue;
    }
    if (ch === '[' && !inCharClass) {
      inCharClass = true;
    } else if (ch === ']' && inCharClass) {
      inCharClass = false;
    }
  }
  return false;
}

interface GroupFrame {
  hasQuantifierInside: boolean;
  hasAlternationInside: boolean;
  wildcardCountInside: number;
}

/**
 * Lightweight stack parser over regex tokens to detect:
 * 1) Nested quantifiers: e.g. (a+)+, (a*)+, ([a-z]+)*, (?:a{1,5})+
 * 2) Quantified groups containing alternations or wildcards that easily cause exponential backtracking
 */
function inspectRegexStructure(pattern: string): string | null {
  const stack: GroupFrame[] = [];
  let inCharClass = false;
  let lastTokenWasGroup = false;
  let lastClosedGroup: GroupFrame | null = null;
  let lastTokenWasAtomWithQuantifier = false;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];

    if (ch === '\\') {
      i++;
      lastTokenWasGroup = false;
      lastClosedGroup = null;
      lastTokenWasAtomWithQuantifier = false;
      continue;
    }

    if (ch === '[') {
      inCharClass = true;
      lastTokenWasGroup = false;
      lastClosedGroup = null;
      lastTokenWasAtomWithQuantifier = false;
      continue;
    }
    if (ch === ']' && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (inCharClass) {
      continue;
    }

    if (ch === '(') {
      stack.push({
        hasQuantifierInside: false,
        hasAlternationInside: false,
        wildcardCountInside: 0,
      });
      lastTokenWasGroup = false;
      lastClosedGroup = null;
      lastTokenWasAtomWithQuantifier = false;
      continue;
    }

    if (ch === ')') {
      const popped = stack.pop();
      lastTokenWasGroup = true;
      lastClosedGroup = popped || null;
      lastTokenWasAtomWithQuantifier = false;
      if (popped && stack.length > 0) {
        const parent = stack[stack.length - 1];
        if (popped.hasQuantifierInside) {
          parent.hasQuantifierInside = true;
        }
        if (popped.wildcardCountInside > 0) {
          parent.wildcardCountInside += popped.wildcardCountInside;
        }
      }
      continue;
    }

    if (ch === '|' && stack.length > 0) {
      stack[stack.length - 1].hasAlternationInside = true;
      lastTokenWasGroup = false;
      lastClosedGroup = null;
      lastTokenWasAtomWithQuantifier = false;
      continue;
    }

    if (ch === '.' && stack.length > 0) {
      stack[stack.length - 1].wildcardCountInside++;
    }

    // Check quantifiers: +, *, ?, {m,n}
    const isQuantifierStart = ch === '+' || ch === '*' || ch === '{';
    if (isQuantifierStart) {
      let isUnboundedOrMulti = ch === '+' || ch === '*';
      let quantEndIndex = i;

      if (ch === '{') {
        const closeBrace = pattern.indexOf('}', i + 1);
        if (closeBrace !== -1) {
          const body = pattern.slice(i + 1, closeBrace);
          if (/^\d+(?:,\d*)?$/.test(body)) {
            quantEndIndex = closeBrace;
            const parts = body.split(',');
            const min = Number(parts[0]);
            const max = parts.length > 1 ? (parts[1] === '' ? Infinity : Number(parts[1])) : min;
            if (max > 1) {
              isUnboundedOrMulti = true;
            }
          }
        }
      }

      if (isUnboundedOrMulti) {
        if (lastTokenWasGroup && lastClosedGroup) {
          if (lastClosedGroup.hasQuantifierInside) {
            return 'Nested quantifiers inside grouped subexpression are disallowed (ReDoS risk).';
          }
          if (lastClosedGroup.hasAlternationInside) {
            return 'Quantified group containing alternation is disallowed (ReDoS risk).';
          }
          if (lastClosedGroup.wildcardCountInside > 1) {
            return 'Quantified group with multiple wildcards is disallowed (ReDoS risk).';
          }
        }
        if (lastTokenWasAtomWithQuantifier) {
          return 'Adjacent/chained quantifiers are disallowed (ReDoS risk).';
        }
        if (stack.length > 0) {
          stack[stack.length - 1].hasQuantifierInside = true;
        }
        lastTokenWasAtomWithQuantifier = true;
      }

      i = quantEndIndex;
      // Optional lazy/possessive modifier '?'
      if (pattern[i + 1] === '?') {
        i++;
      }
      lastTokenWasGroup = false;
      lastClosedGroup = null;
      continue;
    }

    if (ch === '?' && (lastTokenWasGroup || lastTokenWasAtomWithQuantifier)) {
      lastTokenWasGroup = false;
      lastClosedGroup = null;
      continue;
    }

    lastTokenWasGroup = false;
    lastClosedGroup = null;
    lastTokenWasAtomWithQuantifier = false;
  }

  return null;
}
