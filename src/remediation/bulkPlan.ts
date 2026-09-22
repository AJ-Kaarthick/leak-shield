import * as fs from 'fs';
import * as path from 'path';
import { maskSecret } from '../scanner/masking';
import { FindingRange, SecretFinding } from '../types';
import {
  generateEnvAddition,
  generateExampleAddition,
  generateGitignoreAddition,
  inspectGitignore,
} from './envManager';
import {
  analyzeRemediationCandidate,
  isValidEnvVarIdentifier,
} from './patternAnalyzer';
import {
  BulkRemediationPlan,
  EnvFileStatus,
  ExampleFileStatus,
  FileRemediationPlan,
  FileReplacement,
  SkippedFinding,
} from './types';

export interface DocumentScanTarget {
  uri: { fsPath: string; toString(): string };
  getText(): string;
  languageId: string;
  findings: SecretFinding[];
}

/**
 * Checks if two FindingRanges on the same file overlap.
 */
export function rangesOverlap(a: FindingRange, b: FindingRange): boolean {
  if (a.startLine > b.endLine || b.startLine > a.endLine) {
    return false;
  }
  if (a.startLine === b.endLine && a.startCharacter >= b.endCharacter) {
    return false;
  }
  if (b.startLine === a.endLine && b.startCharacter >= a.endCharacter) {
    return false;
  }
  return true;
}

/**
 * Pure logic: Builds a bulk remediation plan from a set of scanned documents and findings.
 * Does not invoke VS Code UI so it is completely unit-testable.
 */
export function buildBulkRemediationPlan(
  documents: DocumentScanTarget[],
  workspaceRoot: string
): BulkRemediationPlan {
  const envPath = path.join(workspaceRoot, '.env');
  const examplePath = path.join(workspaceRoot, '.env.example');
  const gitignorePath = path.join(workspaceRoot, '.gitignore');

  const filePlans: FileRemediationPlan[] = [];
  const skippedFindings: SkippedFinding[] = [];
  const uniqueEnvVars = new Map<string, string>(); // envVarName -> rawValue

  for (const doc of documents) {
    const docText = doc.getText();
    const docReplacements: FileReplacement[] = [];

    // Sort findings by line and character position for deterministic order
    const sortedFindings = [...doc.findings].sort((a, b) => {
      if (a.range.startLine !== b.range.startLine) {
        return a.range.startLine - b.range.startLine;
      }
      return a.range.startCharacter - b.range.startCharacter;
    });

    for (const finding of sortedFindings) {
      const candidate = analyzeRemediationCandidate(
        docText,
        finding,
        doc.languageId,
        doc.uri.fsPath
      );

      // 1. Check if candidate can be remediated safely
      if (!candidate || !candidate.canRemediate) {
        skippedFindings.push({
          sourceUriFsPath: doc.uri.fsPath,
          finding,
          reason: candidate?.reason || 'Unsafe pattern; automatic remediation refused.',
        });
        continue;
      }

      // 2. In bulk mode, ambiguous identifiers are skipped rather than prompting the user repeatedly
      if (candidate.isAmbiguous) {
        skippedFindings.push({
          sourceUriFsPath: doc.uri.fsPath,
          finding,
          reason: `Ambiguous identifier "${candidate.variableName}"; requires manual remediation.`,
        });
        continue;
      }

      // 3. Collision check: if variable already mapped, verify rawValue is identical
      if (uniqueEnvVars.has(candidate.envVarName)) {
        const existingRaw = uniqueEnvVars.get(candidate.envVarName)!;
        if (existingRaw !== candidate.rawValue) {
          skippedFindings.push({
            sourceUriFsPath: doc.uri.fsPath,
            finding,
            reason: `Variable name collision: "${candidate.envVarName}" already assigned with a conflicting secret value.`,
          });
          continue;
        }
      }

      // 4. Check for overlapping replacement ranges within this document
      const overlaps = docReplacements.some((rep) =>
        rangesOverlap(rep.targetRange, candidate.targetRange)
      );
      if (overlaps) {
        skippedFindings.push({
          sourceUriFsPath: doc.uri.fsPath,
          finding,
          reason: 'Overlapping replacement range with another secret in the same file.',
        });
        continue;
      }

      // Candidate accepted
      uniqueEnvVars.set(candidate.envVarName, candidate.rawValue);
      docReplacements.push({
        targetRange: candidate.targetRange,
        originalTextMasked: maskSecret(candidate.rawValue),
        replacementExpr: candidate.replacementExpr,
        envVarName: candidate.envVarName,
        rawValue: candidate.rawValue,
      });
    }

    if (docReplacements.length > 0) {
      filePlans.push({
        sourceUriFsPath: doc.uri.fsPath,
        replacements: docReplacements,
      });
    }
  }

  // Inspect existing files
  const envExists = fs.existsSync(envPath);
  let envAdditionText = envExists ? fs.readFileSync(envPath, 'utf8') : '';
  for (const [varName, rawValue] of uniqueEnvVars.entries()) {
    envAdditionText = generateEnvAddition(
      envAdditionText === '' && !envExists ? null : envAdditionText,
      varName,
      rawValue
    );
  }

  const exampleExists = fs.existsSync(examplePath);
  let exampleAdditionText = exampleExists ? fs.readFileSync(examplePath, 'utf8') : '';
  for (const varName of uniqueEnvVars.keys()) {
    exampleAdditionText = generateExampleAddition(
      exampleAdditionText === '' && !exampleExists ? null : exampleAdditionText,
      varName
    );
  }

  const gitignoreStatus = inspectGitignore(gitignorePath);
  let gitignoreAdditionText: string | undefined = undefined;
  if (!gitignoreStatus.isEnvIgnored) {
    const gitignoreExisting = gitignoreStatus.exists ? fs.readFileSync(gitignorePath, 'utf8') : null;
    gitignoreAdditionText = generateGitignoreAddition(gitignoreExisting);
  }

  const envStatus: EnvFileStatus = {
    exists: envExists,
    filePath: envPath,
    hasKey: false,
  };

  const exampleStatus: ExampleFileStatus = {
    exists: exampleExists,
    filePath: examplePath,
    hasKey: false,
  };

  return {
    filePlans,
    skippedFindings,
    envStatus,
    exampleStatus,
    gitignoreStatus,
    envAdditionText,
    exampleAdditionText,
    gitignoreAdditionText,
    uniqueEnvVars,
  };
}

/**
 * Pre-validates the bulk remediation plan across all target files before any edit is made.
 */
export function validateBulkRemediationPlan(
  plan: BulkRemediationPlan,
  workspaceRoot: string
): { valid: boolean; reason?: string } {
  if (!workspaceRoot || !fs.existsSync(workspaceRoot)) {
    return { valid: false, reason: 'Workspace root does not exist or is not accessible.' };
  }

  const resolvedRoot = path.resolve(workspaceRoot);

  for (const filePlan of plan.filePlans) {
    const resolvedSource = path.resolve(filePlan.sourceUriFsPath);
    const relSource = path.relative(resolvedRoot, resolvedSource);
    if (relSource.startsWith('..') || path.isAbsolute(relSource)) {
      return {
        valid: false,
        reason: `Source file "${filePlan.sourceUriFsPath}" is outside the workspace boundary.`,
      };
    }

    if (!fs.existsSync(resolvedSource)) {
      return {
        valid: false,
        reason: `Source file "${filePlan.sourceUriFsPath}" does not exist.`,
      };
    }

    // Check replacements inside file
    for (let i = 0; i < filePlan.replacements.length; i++) {
      const rep = filePlan.replacements[i];

      if (
        rep.targetRange.startLine < 0 ||
        rep.targetRange.startCharacter < 0 ||
        rep.targetRange.endLine < rep.targetRange.startLine ||
        (rep.targetRange.startLine === rep.targetRange.endLine &&
          rep.targetRange.endCharacter <= rep.targetRange.startCharacter)
      ) {
        return { valid: false, reason: `Invalid target range in "${filePlan.sourceUriFsPath}".` };
      }

      if (!rep.envVarName || !isValidEnvVarIdentifier(rep.envVarName)) {
        return { valid: false, reason: `Invalid environment variable name "${rep.envVarName}".` };
      }

      if (!rep.rawValue || rep.rawValue.length === 0) {
        return { valid: false, reason: `Raw secret value is empty in "${filePlan.sourceUriFsPath}".` };
      }

      // Check overlapping with subsequent replacements
      for (let j = i + 1; j < filePlan.replacements.length; j++) {
        if (rangesOverlap(rep.targetRange, filePlan.replacements[j].targetRange)) {
          return {
            valid: false,
            reason: `Conflicting overlapping replacement ranges in "${filePlan.sourceUriFsPath}".`,
          };
        }
      }
    }
  }

  // Safety check: Ensure raw secret values are NEVER written into .env.example
  for (const rawValue of plan.uniqueEnvVars.values()) {
    if (plan.exampleAdditionText && plan.exampleAdditionText.includes(rawValue)) {
      return {
        valid: false,
        reason: 'Safety violation: real secret detected in proposed .env.example content.',
      };
    }
  }

  return { valid: true };
}
