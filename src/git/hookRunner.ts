import { execFileSync } from 'child_process';
import * as path from 'path';
import { FileFilter } from '../scanner/fileFilter';
import { SecretScanner } from '../scanner/scanner';
import { SecretFinding } from '../types';

interface StagedFinding {
  filePath: string;
  finding: SecretFinding;
}

export function runPreCommitCheck(repoRoot?: string): { success: boolean; findings: StagedFinding[] } {
  // 1. Resolve repository root safely
  let root = repoRoot;
  if (!root) {
    try {
      root = execFileSync('git', ['rev-parse', '--show-toplevel'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
    } catch {
      console.error('Leak Shield: Not inside a Git repository. Skipping pre-commit check.');
      return { success: true, findings: [] };
    }
  }

  // 2. Query staged files using null-byte delimiter (-z) and argument array
  // Excludes deleted files (--diff-filter=ACMR)
  let stagedOutput = '';
  try {
    stagedOutput = execFileSync(
      'git',
      ['diff', '--cached', '--name-only', '-z', '--diff-filter=ACMR'],
      {
        cwd: root,
        encoding: 'utf8',
        maxBuffer: 10 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );
  } catch (err) {
    console.error('Leak Shield: Could not retrieve staged files from Git index.');
    return { success: true, findings: [] };
  }

  const stagedFiles = stagedOutput
    .split('\0')
    .map((f) => f.trim())
    .filter((f) => f.length > 0);

  if (stagedFiles.length === 0) {
    return { success: true, findings: [] };
  }

  const fileFilter = new FileFilter({ workspaceRoot: root });
  const scanner = new SecretScanner();
  const allStagedFindings: StagedFinding[] = [];

  for (const relativePath of stagedFiles) {
    const fullPath = path.resolve(root, relativePath);

    // Skip binary extensions or ignored patterns
    if (fileFilter.isBinaryExtension(fullPath) || fileFilter.isIgnoredPath(fullPath)) {
      continue;
    }

    // Retrieve staged blob content via argument array: git show :<filePath>
    let stagedBuffer: Buffer;
    try {
      stagedBuffer = execFileSync('git', ['show', `:${relativePath}`], {
        cwd: root,
        maxBuffer: 20 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      // If file cannot be retrieved from index, skip safely
      continue;
    }

    // Check for binary buffer
    if (fileFilter.isBinaryBuffer(stagedBuffer)) {
      continue;
    }

    const text = stagedBuffer.toString('utf8');
    const findings = scanner.scan(text, fullPath);

    for (const finding of findings) {
      allStagedFindings.push({
        filePath: relativePath,
        finding,
      });
    }
  }

  return {
    success: allStagedFindings.length === 0,
    findings: allStagedFindings,
  };
}

// When invoked directly from the CLI/Git hook
if (require.main === module) {
  process.stdout.write('Leak Shield: checking staged files...\n');
  const result = runPreCommitCheck();

  if (result.success) {
    process.stdout.write('Leak Shield: no secrets detected.\n');
    process.exit(0);
  } else {
    process.stderr.write('\nLeak Shield\n\nCommit blocked.\n');
    const count = result.findings.length;
    process.stderr.write(
      `${count} potential secret${count === 1 ? '' : 's'} detected in staged files:\n\n`
    );

    for (const item of result.findings) {
      const lineNum = item.finding.range.startLine + 1;
      process.stderr.write(
        `  ${item.filePath}:${lineNum} - ${item.finding.detectorName} (${item.finding.matchedValueMasked})\n`
      );
    }

    process.stderr.write('\nFix or ignore the findings and try again.\n\n');
    process.exit(1);
  }
}
