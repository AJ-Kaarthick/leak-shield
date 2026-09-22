import * as fs from 'fs';
import * as path from 'path';
import { maskSecret } from '../scanner/masking';
import { EnvFileStatus, ExampleFileStatus, GitignoreStatus, RemediationPlan } from './types';

/**
 * Inspects a .env file to determine if it exists and if a given key is already defined.
 */
export function inspectEnvFile(envPath: string, key: string): EnvFileStatus {
  if (!fs.existsSync(envPath)) {
    return {
      exists: false,
      filePath: envPath,
      hasKey: false,
    };
  }

  try {
    const content = fs.readFileSync(envPath, 'utf8');
    const lines = content.split(/\r?\n/);
    const keyRegex = new RegExp(`^\\s*${key}\\s*=\\s*(.*)$`);

    for (const line of lines) {
      const match = line.match(keyRegex);
      if (match) {
        const val = match[1].trim().replace(/^["'](.*)["']$/, '$1');
        return {
          exists: true,
          filePath: envPath,
          hasKey: true,
          existingValueMasked: maskSecret(val),
        };
      }
    }

    return {
      exists: true,
      filePath: envPath,
      hasKey: false,
    };
  } catch {
    return {
      exists: false,
      filePath: envPath,
      hasKey: false,
    };
  }
}

/**
 * Generates the updated content for a .env file.
 * Preserves all existing comments, blank lines, ordering, and line endings.
 */
export function generateEnvAddition(existingContent: string | null, key: string, rawValue: string): string {
  if (existingContent === null) {
    return `${key}=${rawValue}\n`;
  }

  const isCrlf = existingContent.includes('\r\n');
  const eol = isCrlf ? '\r\n' : '\n';
  const lines = existingContent.split(/\r?\n/);
  const keyRegex = new RegExp(`^\\s*${key}\\s*=`);

  let replaced = false;
  const newLines = lines.map((line) => {
    if (!replaced && keyRegex.test(line)) {
      replaced = true;
      return `${key}=${rawValue}`;
    }
    return line;
  });

  if (!replaced) {
    // If last line is empty, insert before or cleanly append
    if (newLines.length > 0 && newLines[newLines.length - 1] === '') {
      newLines[newLines.length - 1] = `${key}=${rawValue}`;
      newLines.push('');
    } else {
      newLines.push(`${key}=${rawValue}`);
      newLines.push('');
    }
  }

  return newLines.join(eol);
}

/**
 * Inspects a .env.example file.
 */
export function inspectExampleFile(examplePath: string, key: string): ExampleFileStatus {
  if (!fs.existsSync(examplePath)) {
    return {
      exists: false,
      filePath: examplePath,
      hasKey: false,
    };
  }

  try {
    const content = fs.readFileSync(examplePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const keyRegex = new RegExp(`^\\s*${key}\\s*=`);

    for (const line of lines) {
      if (keyRegex.test(line)) {
        return {
          exists: true,
          filePath: examplePath,
          hasKey: true,
        };
      }
    }

    return {
      exists: true,
      filePath: examplePath,
      hasKey: false,
    };
  } catch {
    return {
      exists: false,
      filePath: examplePath,
      hasKey: false,
    };
  }
}

/**
 * Generates updated content for .env.example.
 * Never includes raw secret values.
 */
export function generateExampleAddition(existingContent: string | null, key: string): string {
  if (existingContent === null) {
    return `${key}=\n`;
  }

  const isCrlf = existingContent.includes('\r\n');
  const eol = isCrlf ? '\r\n' : '\n';
  const lines = existingContent.split(/\r?\n/);
  const keyRegex = new RegExp(`^\\s*${key}\\s*=`);

  // If key already present, return unchanged
  if (lines.some((line) => keyRegex.test(line))) {
    return existingContent;
  }

  const newLines = [...lines];
  if (newLines.length > 0 && newLines[newLines.length - 1] === '') {
    newLines[newLines.length - 1] = `${key}=`;
    newLines.push('');
  } else {
    newLines.push(`${key}=`);
    newLines.push('');
  }

  return newLines.join(eol);
}

/**
 * Inspects .gitignore to verify if .env is already ignored.
 */
export function inspectGitignore(gitignorePath: string): GitignoreStatus {
  if (!fs.existsSync(gitignorePath)) {
    return {
      exists: false,
      filePath: gitignorePath,
      isEnvIgnored: false,
    };
  }

  try {
    const content = fs.readFileSync(gitignorePath, 'utf8');
    const lines = content.split(/\r?\n/);
    // Patterns matching .env or .env.* or *.env
    const isIgnored = lines.some((line) => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) {
        return false;
      }
      // Explicit negative: .env.* or .env.<suffix> ignores variants, but NOT .env itself
      if (trimmed.startsWith('.env.') || trimmed.startsWith('/.env.') || trimmed.startsWith('**/.env.')) {
        return false;
      }
      // Patterns that legitimately ignore the exact .env file at root or workspace level
      return (
        trimmed === '.env' ||
        trimmed === '/.env' ||
        trimmed === '.env/' ||
        trimmed === '/.env/' ||
        trimmed === '**/.env' ||
        trimmed === '**/.env/' ||
        trimmed === '.env*' ||
        trimmed === '/.env*' ||
        trimmed === '*.env'
      );
    });

    return {
      exists: true,
      filePath: gitignorePath,
      isEnvIgnored: isIgnored,
    };
  } catch {
    return {
      exists: false,
      filePath: gitignorePath,
      isEnvIgnored: false,
    };
  }
}

/**
 * Generates updated content for .gitignore with minimal .env entry.
 */
export function generateGitignoreAddition(existingContent: string | null): string {
  if (existingContent === null) {
    return `.env\n`;
  }

  const isCrlf = existingContent.includes('\r\n');
  const eol = isCrlf ? '\r\n' : '\n';
  const lines = existingContent.split(/\r?\n/);

  // Check if .env is already present
  const hasEnv = lines.some((l) => l.trim() === '.env');
  if (hasEnv) {
    return existingContent;
  }

  const newLines = [...lines];
  if (newLines.length > 0 && newLines[newLines.length - 1] === '') {
    newLines[newLines.length - 1] = '.env';
    newLines.push('');
  } else {
    newLines.push('.env');
    newLines.push('');
  }

  return newLines.join(eol);
}

/**
 * Pre-validates the complete remediation plan before applying edits.
 * Does not rely on transactional rollback guarantees from VS Code.
 */
export function validateRemediationPlan(
  plan: RemediationPlan,
  workspaceRoot: string
): { valid: boolean; reason?: string } {
  // Check workspace root
  if (!workspaceRoot || !fs.existsSync(workspaceRoot)) {
    return { valid: false, reason: 'Workspace root does not exist or is not accessible.' };
  }

  // Check source file within workspace root
  const resolvedSource = path.resolve(plan.sourceUriFsPath);
  const resolvedRoot = path.resolve(workspaceRoot);
  const relSource = path.relative(resolvedRoot, resolvedSource);
  if (relSource.startsWith('..') || path.isAbsolute(relSource)) {
    return { valid: false, reason: 'Source file is outside the workspace boundary.' };
  }

  if (!fs.existsSync(resolvedSource)) {
    return { valid: false, reason: `Source file "${plan.sourceUriFsPath}" does not exist.` };
  }

  // Verify target range
  if (
    plan.targetRange.startLine < 0 ||
    plan.targetRange.startCharacter < 0 ||
    plan.targetRange.endLine < plan.targetRange.startLine ||
    (plan.targetRange.startLine === plan.targetRange.endLine &&
      plan.targetRange.endCharacter <= plan.targetRange.startCharacter)
  ) {
    return { valid: false, reason: 'Invalid target replacement range.' };
  }

  // Verify env variable name
  if (!plan.envVarName || !/^[A-Z_][A-Z0-9_]*$/.test(plan.envVarName)) {
    return { valid: false, reason: `Invalid environment variable name "${plan.envVarName}".` };
  }

  // Verify rawValue
  if (!plan.rawValue || plan.rawValue.length === 0) {
    return { valid: false, reason: 'Secret raw value is empty. Cannot remediate.' };
  }

  // Ensure exampleAdditionText never contains raw secret
  if (plan.exampleAdditionText && plan.exampleAdditionText.includes(plan.rawValue)) {
    return { valid: false, reason: 'Safety violation: real secret detected in .env.example addition text.' };
  }

  return { valid: true };
}
