import { FindingRange, SecretFinding } from '../types';
import { RemediationCandidate } from './types';

const JS_TS_LANGUAGES = new Set([
  'javascript',
  'typescript',
  'javascriptreact',
  'typescriptreact',
]);

const AMBIGUOUS_NAMES = new Set([
  'x',
  'y',
  'z',
  'k',
  'v',
  's',
  'id',
  'key',
  'secret',
  'token',
  'password',
  'val',
  'value',
  'data',
  'item',
  'temp',
  'foo',
  'bar',
  'baz',
  'obj',
]);

/**
 * Converts camelCase, PascalCase, or snake_case identifier to SCREAMING_SNAKE_CASE.
 */
export function toEnvVarName(identifier: string): string {
  // Strip any leading/trailing quotes or whitespace
  const clean = identifier.replace(/['"]/g, '').trim();

  // Insert underscore between lowercase and uppercase letters (e.g. apiKey -> api_Key)
  const separated = clean
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/[-\s.]+/g, '_');

  // Convert to uppercase and clean up consecutive underscores
  const result = separated.toUpperCase().replace(/_+/g, '_');

  // Ensure starts with letter or underscore
  if (/^[0-9]/.test(result)) {
    return `ENV_${result}`;
  }

  return result;
}

/**
 * Validates that an environment variable name is a legal identifier.
 */
export function isValidEnvVarIdentifier(name: string): boolean {
  return /^[A-Z_][A-Z0-9_]*$/.test(name);
}

/**
 * Checks whether an identifier is considered ambiguous (e.g. 'x', 'temp', 'key').
 */
export function isAmbiguousIdentifier(identifier: string): boolean {
  const clean = identifier.toLowerCase().replace(/['"]/g, '').trim();
  if (clean.length <= 2) {
    return true;
  }
  return AMBIGUOUS_NAMES.has(clean);
}

/**
 * Inspects a Python file to check if `import os` is already present.
 * Strictly requires `import os`; `from os import environ` or lack of import is declined.
 */
export function hasPythonOsImport(fileText: string): boolean {
  // Match `import os`, `import sys, os`, `import os, sys`, `import os as ...`
  // Reject if only `from os import ...`
  const importOsRegex = /(?:^|\r?\n)\s*import\s+(?:[a-zA-Z0-9_]+,\s*)*os(?:\s*,|\s+as|\s*#|\s*$|\r?\n)/;
  return importOsRegex.test(fileText);
}

/**
 * Analyzes a finding and document to determine if safe automatic remediation is possible.
 */
export function analyzeRemediationCandidate(
  fileText: string,
  finding: SecretFinding,
  languageId: string,
  filePath?: string
): RemediationCandidate | null {
  // 1. Reject if target file is itself an env file
  if (filePath) {
    const baseName = filePath.split(/[/\\]/).pop() || '';
    if (baseName.startsWith('.env') || baseName.endsWith('.env') || languageId === 'dotenv' || languageId === 'properties') {
      return {
        canRemediate: false,
        reason: 'Existing .env files cannot be automatically remediated.',
        language: 'javascript',
        variableName: '',
        envVarName: '',
        isAmbiguous: false,
        replacementExpr: '',
        targetRange: finding.range,
        rawValue: '',
        quoteChar: '"',
      };
    }
  }

  // 2. Reject unsupported languages
  const isJsTs = JS_TS_LANGUAGES.has(languageId);
  const isPython = languageId === 'python';
  if (!isJsTs && !isPython) {
    return {
      canRemediate: false,
      reason: `Language "${languageId}" is not supported for automatic remediation.`,
      language: 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar: '"',
    };
  }

  // 3. Multi-line findings cannot be auto-remediated as single-line variable replacements
  if (finding.range.startLine !== finding.range.endLine) {
    return {
      canRemediate: false,
      reason: 'Multiline secret blocks cannot be automatically remediated into an inline expression.',
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar: '"',
    };
  }

  // 4. Python-specific requirement: must have `import os`
  if (isPython && !hasPythonOsImport(fileText)) {
    return {
      canRemediate: false,
      reason: 'Python remediation requires an existing "import os" in the file. Imports will not be injected.',
      language: 'python',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar: '"',
    };
  }

  // 5. Inspect the line content containing the finding
  const lines = fileText.split(/\r?\n/);
  const lineIndex = finding.range.startLine;
  if (lineIndex < 0 || lineIndex >= lines.length) {
    return null;
  }
  const lineText = lines[lineIndex];

  // Locate the secret and its enclosing quotes on this line
  let quoteStartIndex = -1;
  let quoteEndIndex = -1;
  let quoteChar = '';

  // Check if finding range itself includes quotes
  const charAtStart = lineText[finding.range.startCharacter];
  const charAtEndMinus1 = lineText[finding.range.endCharacter - 1];
  if ((charAtStart === '"' || charAtStart === "'") && charAtEndMinus1 === charAtStart) {
    quoteStartIndex = finding.range.startCharacter;
    quoteEndIndex = finding.range.endCharacter - 1;
    quoteChar = charAtStart;
  } else {
    // Range is inside quotes: search immediately before startCharacter
    const prevChar = lineText[finding.range.startCharacter - 1];
    const nextChar = lineText[finding.range.endCharacter];
    if ((prevChar === '"' || prevChar === "'") && nextChar === prevChar) {
      quoteStartIndex = finding.range.startCharacter - 1;
      quoteEndIndex = finding.range.endCharacter;
      quoteChar = prevChar;
    }
  }

  // If no direct quotes found, check if quotes exist on the line enclosing finding range
  if (quoteStartIndex === -1) {
    const leftQuotePos = Math.max(
      lineText.lastIndexOf('"', finding.range.startCharacter),
      lineText.lastIndexOf("'", finding.range.startCharacter),
      lineText.lastIndexOf('`', finding.range.startCharacter)
    );

    if (leftQuotePos !== -1) {
      const q = lineText[leftQuotePos];
      const rightQuotePos = lineText.indexOf(q, finding.range.endCharacter);
      if (rightQuotePos !== -1) {
        quoteStartIndex = leftQuotePos;
        quoteEndIndex = rightQuotePos;
        quoteChar = q;
      }
    }
  }

  if (quoteStartIndex === -1 || quoteEndIndex === -1) {
    return {
      canRemediate: false,
      reason: 'Could not locate string quotes for secret finding.',
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar: '"',
    };
  }

  // Reject template literals (backticks)
  if (quoteChar === '`') {
    return {
      canRemediate: false,
      reason: 'Template literals cannot be automatically remediated.',
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar,
    };
  }

  // Extract literal string value
  const rawValue = lineText.substring(quoteStartIndex + 1, quoteEndIndex);

  // Negative Check: Secret embedded inside arbitrary string (e.g. "https://user:SECRET@db.example.com")
  const findingText = lineText.substring(
    quoteStartIndex === finding.range.startCharacter ? finding.range.startCharacter + 1 : finding.range.startCharacter,
    quoteEndIndex === finding.range.endCharacter - 1 ? finding.range.endCharacter - 1 : finding.range.endCharacter
  );

  if (rawValue !== findingText && !rawValue.includes(findingText)) {
    return {
      canRemediate: false,
      reason: 'Secret is embedded inside an arbitrary string. Cannot safely extract.',
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar,
    };
  }

  if (rawValue.length > findingText.length + 2) {
    return {
      canRemediate: false,
      reason: 'Secret is embedded inside a compound string. Cannot safely auto-remediate.',
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar,
    };
  }

  // Negative Check: Concatenation or operations surrounding the string literal
  const textBefore = lineText.substring(0, quoteStartIndex);
  const textAfter = lineText.substring(quoteEndIndex + 1);

  if (/\+\s*$/.test(textBefore) || /^\s*\+/.test(textAfter)) {
    return {
      canRemediate: false,
      reason: 'Concatenated string expressions cannot be automatically remediated.',
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar,
    };
  }

  const cleanPrefix = textBefore.trim();
  const cleanSuffix = textAfter.replace(/\s*(?:\/\/|#|\/\*).*$/, '').trim();

  // Explicit check for function calls (connect("secret"))
  if (cleanPrefix.endsWith('(') || cleanSuffix.startsWith(')')) {
    return {
      canRemediate: false,
      reason: 'Function arguments cannot be automatically remediated.',
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar,
    };
  }

  // Explicit check for array elements (["secret"])
  if (cleanPrefix.endsWith('[') || cleanSuffix.startsWith(']')) {
    return {
      canRemediate: false,
      reason: 'Array elements cannot be automatically remediated.',
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar,
    };
  }

  // Check suffix: must be simple terminator (semicolon, comma, whitespace, or empty)
  if (cleanSuffix !== '' && cleanSuffix !== ';' && cleanSuffix !== ',') {
    return {
      canRemediate: false,
      reason: `Complex statement suffix "${cleanSuffix}" cannot be safely remediated.`,
      language: isPython ? 'python' : 'javascript',
      variableName: '',
      envVarName: '',
      isAmbiguous: false,
      replacementExpr: '',
      targetRange: finding.range,
      rawValue: '',
      quoteChar,
    };
  }

  let variableName = '';

  if (isJsTs) {
    // Pattern 1: Variable declaration / assignment (const / let / var / export const)
    // e.g. const API_KEY = "...", export const apiKey = "...", apiKey = "..."
    const jsVarRegex = /^(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s*:\s*[^=]+)?\s*=$/;
    const jsAssignRegex = /^([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=$/;
    // Pattern 2: Object property assignment
    // e.g. apiKey: "...", "apiKey": "...", 'apiKey': "..."
    const jsPropRegex = /^["']?([a-zA-Z_$][a-zA-Z0-9_$]*)["']?\s*:$/;

    const varMatch = cleanPrefix.match(jsVarRegex) || cleanPrefix.match(jsAssignRegex);
    const propMatch = cleanPrefix.match(jsPropRegex);

    if (varMatch) {
      variableName = varMatch[1];
    } else if (propMatch) {
      variableName = propMatch[1];
    } else {
      return {
        canRemediate: false,
        reason: 'Pattern is not a direct variable or property assignment.',
        language: 'javascript',
        variableName: '',
        envVarName: '',
        isAmbiguous: false,
        replacementExpr: '',
        targetRange: finding.range,
        rawValue: '',
        quoteChar,
      };
    }
  } else if (isPython) {
    // Pattern 3: Python variable assignment
    // e.g. API_KEY = "...", api_key: str = "..."
    const pyAssignRegex = /^([a-zA-Z_][a-zA-Z0-9_]*)(?:\s*:\s*[^=]+)?\s*=$/;
    const pyMatch = cleanPrefix.match(pyAssignRegex);

    if (pyMatch) {
      variableName = pyMatch[1];
    } else {
      return {
        canRemediate: false,
        reason: 'Pattern is not a direct Python variable assignment.',
        language: 'python',
        variableName: '',
        envVarName: '',
        isAmbiguous: false,
        replacementExpr: '',
        targetRange: finding.range,
        rawValue: '',
        quoteChar,
      };
    }
  }

  if (!variableName) {
    return null;
  }

  // Compute deterministic environment variable name
  const envVarName = toEnvVarName(variableName);
  const isAmbiguous = isAmbiguousIdentifier(variableName) || !isValidEnvVarIdentifier(envVarName);

  // Compute replacement expression
  const replacementExpr = isPython ? `os.environ["${envVarName}"]` : `process.env.${envVarName}`;

  // Target replacement range includes the enclosing quotes
  const targetRange: FindingRange = {
    startLine: lineIndex,
    startCharacter: quoteStartIndex,
    endLine: lineIndex,
    endCharacter: quoteEndIndex + 1,
  };

  return {
    canRemediate: true,
    language: isPython ? 'python' : isJsTs ? (languageId.includes('typescript') ? 'typescript' : 'javascript') : 'javascript',
    variableName,
    envVarName,
    isAmbiguous,
    replacementExpr,
    targetRange,
    rawValue,
    quoteChar,
  };
}
