import { execFileSync } from 'child_process';
import * as path from 'path';
import { runCustomPatternsIsolated } from '../policy/customRegexWorker';
import { PolicyStore } from '../policy/policyStore';
import { EvaluationOutcomeStatus, ScanCoverageStatus } from '../policy/types';
import { FileFilter } from '../scanner/fileFilter';
import { SecretScanner } from '../scanner/scanner';
import { SecretFinding } from '../types';

export interface StagedFinding {
  filePath: string;
  finding: SecretFinding;
}

export interface IncompleteStagedFile {
  filePath: string;
  reason: string;
}

export interface PreCommitCheckResult {
  success: boolean;
  status: EvaluationOutcomeStatus;
  coverage: ScanCoverageStatus;
  findings: StagedFinding[];
  incompleteFiles: IncompleteStagedFile[];
  warnings: string[];
  policySource: string;
}

export interface PreCommitCheckOptions {
  policyPath?: string;
}

function collectStagedEntries(root: string): {
  stagedFiles?: string[];
  error?: string;
} {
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
  } catch {
    return { error: 'Could not retrieve staged files from Git index.' };
  }

  const stagedFiles = stagedOutput
    .split('\0')
    .map((f) => f.trim())
    .filter((f) => f.length > 0);

  return { stagedFiles };
}

function resolveRepoRoot(repoRoot?: string): { root?: string; error?: string } {
  if (repoRoot) {
    return { root: repoRoot };
  }
  try {
    const root = execFileSync('git', ['rev-parse', '--show-toplevel'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    return { root };
  } catch {
    return { error: 'Not inside a Git repository. Skipping pre-commit check.' };
  }
}

/**
 * Synchronous staged-content pre-commit check using the canonical portable policy.
 * Honors `minEntropy`, `customPatterns`, `disabledDetectors`, `ignoredPatterns`, and `maxFileSizeKB`.
 */
export function runPreCommitCheck(
  repoRoot?: string,
  options?: PreCommitCheckOptions
): PreCommitCheckResult {
  const store = new PolicyStore(options?.policyPath);
  const policyLoad = store.load();
  const policy = policyLoad.policy;
  const warnings = [...policyLoad.warnings, ...policyLoad.errors];

  const rootRes = resolveRepoRoot(repoRoot);
  if (!rootRes.root) {
    return {
      success: true,
      status: 'unverified',
      coverage: 'unverified',
      findings: [],
      incompleteFiles: [],
      warnings: [rootRes.error || 'Repository root unavailable.', ...warnings],
      policySource: policyLoad.source,
    };
  }
  const root = rootRes.root;

  if (!policy.scanner.enabled) {
    return {
      success: true,
      status: 'unverified',
      coverage: 'unverified',
      findings: [],
      incompleteFiles: [],
      warnings: ['Leak Shield scanner is disabled in canonical policy.', ...warnings],
      policySource: policyLoad.source,
    };
  }

  const stagedRes = collectStagedEntries(root);
  if (stagedRes.error || !stagedRes.stagedFiles) {
    return {
      success: true,
      status: 'unverified',
      coverage: 'unverified',
      findings: [],
      incompleteFiles: [],
      warnings: [stagedRes.error || 'Unable to inspect staged files.', ...warnings],
      policySource: policyLoad.source,
    };
  }

  const fileFilter = new FileFilter({
    workspaceRoot: root,
    maxFileSizeKB: policy.scanner.maxFileSizeKB,
    ignoredPatterns: policy.scanner.ignoredPatterns,
  });
  const scanner = new SecretScanner({
    minEntropy: policy.scanner.minEntropy,
    customPatterns: policy.scanner.customPatterns,
    disabledDetectors: policy.scanner.disabledDetectors,
  });

  const maxBytes = policy.scanner.maxFileSizeKB * 1024;
  const allStagedFindings: StagedFinding[] = [];
  const incompleteFiles: IncompleteStagedFile[] = [];

  for (const relativePath of stagedRes.stagedFiles) {
    const fullPath = path.resolve(root, relativePath);

    if (fileFilter.isBinaryExtension(fullPath) || fileFilter.isIgnoredPath(fullPath)) {
      continue;
    }

    let stagedBuffer: Buffer;
    try {
      stagedBuffer = execFileSync('git', ['show', `:${relativePath}`], {
        cwd: root,
        maxBuffer: Math.max(20 * 1024 * 1024, maxBytes + 1024 * 1024),
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      incompleteFiles.push({
        filePath: relativePath,
        reason: 'Could not read staged blob from Git index.',
      });
      continue;
    }

    if (fileFilter.isBinaryBuffer(stagedBuffer)) {
      continue;
    }

    if (stagedBuffer.length > maxBytes) {
      incompleteFiles.push({
        filePath: relativePath,
        reason: `Staged file size (${Math.round(stagedBuffer.length / 1024)} KB) exceeds maxFileSizeKB (${policy.scanner.maxFileSizeKB} KB).`,
      });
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

  return finalizeCheckResult(
    allStagedFindings,
    incompleteFiles,
    warnings,
    policyLoad.valid,
    policyLoad.source
  );
}

/**
 * Asynchronous pre-commit check executing custom regexes in an isolated worker with timeout.
 * Used by CLI hook invocations so adversarial regexes cannot hang `git commit`.
 */
export async function runPreCommitCheckAsync(
  repoRoot?: string,
  options?: PreCommitCheckOptions
): Promise<PreCommitCheckResult> {
  const store = new PolicyStore(options?.policyPath);
  const policyLoad = store.load();
  const policy = policyLoad.policy;
  const warnings = [...policyLoad.warnings, ...policyLoad.errors];

  const rootRes = resolveRepoRoot(repoRoot);
  if (!rootRes.root) {
    return {
      success: true,
      status: 'unverified',
      coverage: 'unverified',
      findings: [],
      incompleteFiles: [],
      warnings: [rootRes.error || 'Repository root unavailable.', ...warnings],
      policySource: policyLoad.source,
    };
  }
  const root = rootRes.root;

  if (!policy.scanner.enabled) {
    return {
      success: true,
      status: 'unverified',
      coverage: 'unverified',
      findings: [],
      incompleteFiles: [],
      warnings: ['Leak Shield scanner is disabled in canonical policy.', ...warnings],
      policySource: policyLoad.source,
    };
  }

  const stagedRes = collectStagedEntries(root);
  if (stagedRes.error || !stagedRes.stagedFiles) {
    return {
      success: true,
      status: 'unverified',
      coverage: 'unverified',
      findings: [],
      incompleteFiles: [],
      warnings: [stagedRes.error || 'Unable to inspect staged files.', ...warnings],
      policySource: policyLoad.source,
    };
  }

  const fileFilter = new FileFilter({
    workspaceRoot: root,
    maxFileSizeKB: policy.scanner.maxFileSizeKB,
    ignoredPatterns: policy.scanner.ignoredPatterns,
  });
  const builtInScanner = new SecretScanner({
    minEntropy: policy.scanner.minEntropy,
    customPatterns: [],
    disabledDetectors: policy.scanner.disabledDetectors,
  });

  const maxBytes = policy.scanner.maxFileSizeKB * 1024;
  const customPatterns = policy.scanner.customPatterns.filter(
    (c) => !policy.scanner.disabledDetectors.includes(`custom-${c.id}`)
  );

  const allStagedFindings: StagedFinding[] = [];
  const incompleteFiles: IncompleteStagedFile[] = [];

  for (const relativePath of stagedRes.stagedFiles) {
    const fullPath = path.resolve(root, relativePath);

    if (fileFilter.isBinaryExtension(fullPath) || fileFilter.isIgnoredPath(fullPath)) {
      continue;
    }

    let stagedBuffer: Buffer;
    try {
      stagedBuffer = execFileSync('git', ['show', `:${relativePath}`], {
        cwd: root,
        maxBuffer: Math.max(20 * 1024 * 1024, maxBytes + 1024 * 1024),
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      incompleteFiles.push({
        filePath: relativePath,
        reason: 'Could not read staged blob from Git index.',
      });
      continue;
    }

    if (fileFilter.isBinaryBuffer(stagedBuffer)) {
      continue;
    }

    if (stagedBuffer.length > maxBytes) {
      incompleteFiles.push({
        filePath: relativePath,
        reason: `Staged file size (${Math.round(stagedBuffer.length / 1024)} KB) exceeds maxFileSizeKB (${policy.scanner.maxFileSizeKB} KB).`,
      });
      continue;
    }

    const text = stagedBuffer.toString('utf8');
    const builtInFindings = builtInScanner.scan(text, fullPath);
    let customFindings: SecretFinding[] = [];

    if (customPatterns.length > 0) {
      const workerRes = await runCustomPatternsIsolated(
        text,
        customPatterns,
        Math.max(policy.agentPolicy.customRegexTimeoutMs, 250),
        maxBytes
      );
      customFindings = workerRes.findings;
      if (workerRes.timedOut || workerRes.truncated || workerRes.error) {
        incompleteFiles.push({
          filePath: relativePath,
          reason: workerRes.error || 'Custom regex scan incomplete.',
        });
      }
    }

    const merged = SecretScanner.deduplicateFindings([...builtInFindings, ...customFindings]);
    for (const finding of merged) {
      allStagedFindings.push({
        filePath: relativePath,
        finding,
      });
    }
  }

  return finalizeCheckResult(
    allStagedFindings,
    incompleteFiles,
    warnings,
    policyLoad.valid,
    policyLoad.source
  );
}

function finalizeCheckResult(
  findings: StagedFinding[],
  incompleteFiles: IncompleteStagedFile[],
  warnings: string[],
  policyValid: boolean,
  policySource: string
): PreCommitCheckResult {
  const hasFindings = findings.length > 0;
  let coverage: ScanCoverageStatus = 'complete';
  if (!policyValid) {
    coverage = 'unverified';
  } else if (incompleteFiles.length > 0) {
    coverage = 'incomplete';
  }

  let status: EvaluationOutcomeStatus;
  if (hasFindings) {
    status = 'finding';
  } else if (!policyValid) {
    status = 'unverified';
  } else if (incompleteFiles.length > 0) {
    status = 'incomplete';
  } else {
    status = 'clean';
  }

  return {
    success: !hasFindings,
    status,
    coverage,
    findings,
    incompleteFiles,
    warnings,
    policySource,
  };
}

// When invoked directly from the CLI/Git hook
if (require.main === module) {
  process.stdout.write('Leak Shield: checking staged files...\n');
  runPreCommitCheckAsync()
    .then((result) => {
      if (!result.success) {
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

        if (result.incompleteFiles.length > 0) {
          process.stderr.write(
            `\nNote: ${result.incompleteFiles.length} staged file(s) had incomplete scan coverage.\n`
          );
        }

        process.stderr.write('\nFix or ignore the findings and try again.\n\n');
        process.exit(1);
      }

      if (result.status === 'clean') {
        process.stdout.write('Leak Shield: no secrets detected.\n');
      } else {
        process.stderr.write(
          `Leak Shield: no secrets detected in scanned files, but scan coverage is ${result.coverage}.\n`
        );
        for (const inc of result.incompleteFiles) {
          process.stderr.write(`  Skipped/Incomplete: ${inc.filePath} (${inc.reason})\n`);
        }
        for (const warn of result.warnings) {
          process.stderr.write(`  Warning: ${warn}\n`);
        }
      }
      process.exit(0);
    })
    .catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Leak Shield warning: pre-commit scan failed (${msg}).\n`);
      process.exit(0);
    });
}
