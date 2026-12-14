import * as fs from 'fs';
import { FileFilter } from '../scanner/fileFilter';
import { SecretScanner } from '../scanner/scanner';
import { SecretFinding } from '../types';
import { runCustomPatternsIsolated } from './customRegexWorker';
import { PathPolicy } from './pathPolicy';
import {
  AgentEventAction,
  EvaluationOutcomeStatus,
  LeakShieldPolicy,
  NormalizedFinding,
  PolicyAction,
  PolicyDecision,
  ScanCoverageStatus,
} from './types';

function toNormalizedFinding(f: SecretFinding): NormalizedFinding {
  return {
    detectorId: f.detectorId,
    detectorName: f.detectorName,
    confidence: f.confidence,
    matchedValueMasked: f.matchedValueMasked,
    description: f.description,
    range: { ...f.range },
  };
}

function mapEventActionToPolicyAction(action: AgentEventAction): PolicyAction {
  return action;
}

/**
 * Portable, VS Code-independent Policy Engine combining Leak Shield's SecretScanner,
 * FileFilter, isolated CustomPattern worker execution, and PathPolicy.
 *
 * Explicitly distinguishes `clean`, `finding`, `incomplete`, and `unverified` coverage so
 * truncated, oversized, skipped, or timed-out scans are NEVER misreported as clean.
 */
export class PolicyEngine {
  private readonly policy: LeakShieldPolicy;
  private readonly policyValid: boolean;
  private readonly policyErrors: string[];
  private readonly scanner: SecretScanner;
  private readonly pathPolicy: PathPolicy;
  private readonly fileFilter: FileFilter;

  constructor(
    policy: LeakShieldPolicy,
    options?: {
      policyValid?: boolean;
      policyErrors?: string[];
      workspaceRoot?: string;
      workspaceRoots?: string[];
    }
  ) {
    this.policy = policy;
    this.policyValid = options?.policyValid ?? true;
    this.policyErrors = options?.policyErrors ?? [];

    // Built-in detectors run via SecretScanner; customPatterns execute in isolated worker
    // when async inspection runs so runaway regexes can be terminated by timeout.
    this.scanner = new SecretScanner({
      minEntropy: policy.scanner.minEntropy,
      disabledDetectors: policy.scanner.disabledDetectors,
      customPatterns: [],
    });

    this.pathPolicy = new PathPolicy(policy.pathPolicy);
    this.fileFilter = new FileFilter({
      maxFileSizeKB: policy.scanner.maxFileSizeKB,
      ignoredPatterns: policy.scanner.ignoredPatterns,
      workspaceRoot: options?.workspaceRoot,
      workspaceRoots: options?.workspaceRoots,
    });
  }

  public getPolicy(): LeakShieldPolicy {
    return this.policy;
  }

  public async inspectPrompt(input: { text: string; cwd?: string }): Promise<PolicyDecision> {
    return this.inspectTextPayload(
      input.text,
      this.policy.agentPolicy.events.prompt,
      'prompt'
    );
  }

  public async inspectModelMessages(input: {
    messages: Array<{ role?: string; content: string }>;
    cwd?: string;
  }): Promise<PolicyDecision> {
    const joined = (input.messages || [])
      .map((m) => (typeof m.content === 'string' ? m.content : ''))
      .filter((s) => s.length > 0)
      .join('\n---\n');

    return this.inspectTextPayload(
      joined,
      this.policy.agentPolicy.events.modelRequest,
      'model request'
    );
  }

  /**
   * Inspects a file read target:
   * 1. Evaluates sensitivePaths, exceptions, and realpath/symlink containment.
   * 2. Unless already blocked by pathPolicy, reads and scans file content up to size limits.
   *
   * Boundary Note: When a sample file (.env.example, .env.template) matches
   * sensitivePathExceptions, it is exempted ONLY from the filename block. Its content is
   * STILL scanned up to `min(maxFileSizeKB * 1024, maxPayloadBytes)`. If a file exceeds
   * this limit or cannot be read, coverage is reported as `incomplete` — NEVER `clean`.
   */
  public async inspectFileRead(input: {
    targetPath: string;
    cwd?: string;
    workspaceRoots?: string[];
  }): Promise<PolicyDecision> {
    if (!this.policyValid) {
      return this.buildUnverifiedDecision('Canonical policy validation failed.', this.policyErrors);
    }

    if (!this.policy.scanner.enabled) {
      return this.buildDisabledDecision();
    }

    const configuredAction = mapEventActionToPolicyAction(this.policy.agentPolicy.events.fileRead);
    const pathResult = this.pathPolicy.evaluateReadPath(input.targetPath, {
      cwd: input.cwd,
      workspaceRoots: input.workspaceRoots,
    });

    if (!pathResult.allowedByPathPolicy) {
      if (pathResult.brokenSymlink) {
        return {
          status: 'unverified',
          coverage: 'unverified',
          action: configuredAction === 'allow' ? 'warn' : configuredAction,
          findings: [],
          reasons: [pathResult.reason || 'Broken symlink cannot be verified.'],
          warnings: [],
          truncated: false,
          timedOut: false,
          blockedReason: pathResult.reason,
        };
      }

      return {
        status: 'finding',
        coverage: 'complete',
        action: configuredAction,
        findings: [],
        reasons: [pathResult.reason || 'Blocked by Leak Shield path policy.'],
        warnings: [],
        truncated: false,
        timedOut: false,
        blockedReason:
          configuredAction === 'allow'
            ? undefined
            : pathResult.reason || 'Blocked by Leak Shield path policy.',
      };
    }

    // Path allowed (either ordinary file or sensitivePathException like .env.example):
    // Proceed to content pre-scan on disk.
    const scanTarget = pathResult.realPath || pathResult.lexicalPath;
    if (!fs.existsSync(scanTarget)) {
      return {
        status: 'unverified',
        coverage: 'unverified',
        action: 'warn',
        findings: [],
        reasons: [`Target file does not exist or cannot be pre-scanned: ${scanTarget}`],
        warnings: ['File absent during pre-read inspection; coverage unverified.'],
        truncated: false,
        timedOut: false,
      };
    }

    let stat: fs.Stats;
    try {
      stat = fs.statSync(scanTarget);
      if (stat.isDirectory()) {
        return {
          status: 'clean',
          coverage: 'complete',
          action: 'allow',
          findings: [],
          reasons: [],
          warnings: [],
          truncated: false,
          timedOut: false,
        };
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        status: 'unverified',
        coverage: 'unverified',
        action: 'warn',
        findings: [],
        reasons: [`Could not stat file during pre-read inspection: ${msg}`],
        warnings: ['File metadata unreadable; coverage unverified.'],
        truncated: false,
        timedOut: false,
      };
    }

    const effectiveByteCap = Math.min(
      this.policy.scanner.maxFileSizeKB * 1024,
      this.policy.agentPolicy.maxPayloadBytes
    );

    if (stat.size > effectiveByteCap) {
      // Read and scan leading window so obvious secrets at top are still caught,
      // while NEVER reporting truncated reads as `clean`!
      const readRes = this.readBoundedFile(scanTarget, effectiveByteCap);
      if (readRes.error !== undefined) {
        return this.buildUnverifiedDecision('Failed to read file for content inspection.', [
          readRes.error,
        ]);
      }
      if (readRes.isBinary) {
        return {
          status: 'incomplete',
          coverage: 'incomplete',
          action: 'warn',
          findings: [],
          reasons: [],
          warnings: [`Binary file skipped (${scanTarget}); binary content not inspected.`],
          truncated: false,
          timedOut: false,
        };
      }

      const partialDecision = await this.inspectTextPayload(
        readRes.text,
        this.policy.agentPolicy.events.fileRead,
        `file "${input.targetPath}"`,
        scanTarget,
        true
      );
      partialDecision.warnings.push(
        `File exceeds content-scan limit (${stat.size} > ${effectiveByteCap} bytes); coverage is incomplete.`
      );
      if (partialDecision.status === 'clean') {
        partialDecision.status = 'incomplete';
        partialDecision.coverage = 'incomplete';
        partialDecision.action = 'warn';
      }
      return partialDecision;
    }

    const readRes = this.readBoundedFile(scanTarget, effectiveByteCap);
    if (readRes.error !== undefined) {
      return this.buildUnverifiedDecision('Failed to read file for content inspection.', [
        readRes.error,
      ]);
    }
    if (readRes.isBinary) {
      return {
        status: 'incomplete',
        coverage: 'incomplete',
        action: 'warn',
        findings: [],
        reasons: [],
        warnings: [`Binary file skipped (${scanTarget}); binary content not inspected.`],
        truncated: false,
        timedOut: false,
      };
    }

    return this.inspectTextPayload(
      readRes.text,
      this.policy.agentPolicy.events.fileRead,
      `file "${input.targetPath}"`,
      scanTarget
    );
  }

  public async inspectToolArgs(input: {
    toolName: string;
    args: unknown;
    cwd?: string;
    workspaceRoots?: string[];
  }): Promise<PolicyDecision> {
    const serialized =
      typeof input.args === 'string' ? input.args : JSON.stringify(input.args ?? {});
    return this.inspectTextPayload(
      serialized,
      this.policy.agentPolicy.events.toolArgs,
      `tool "${input.toolName}" arguments`
    );
  }

  public async inspectToolOutput(input: {
    toolName: string;
    outputText: string;
    cwd?: string;
  }): Promise<PolicyDecision> {
    return this.inspectTextPayload(
      input.outputText,
      this.policy.agentPolicy.events.toolOutput,
      `tool "${input.toolName}" output`
    );
  }

  private readBoundedFile(
    filePath: string,
    maxBytes: number
  ): { text: string; isBinary: boolean; error?: string } {
    if (this.fileFilter.isBinaryExtension(filePath)) {
      return { text: '', isBinary: true };
    }

    let fd: number | undefined;
    try {
      const stat = fs.statSync(filePath);
      const toRead = Math.min(stat.size, maxBytes);
      fd = fs.openSync(filePath, 'r');
      const buf = Buffer.alloc(toRead);
      let totalRead = 0;
      while (totalRead < toRead) {
        const bytes = fs.readSync(fd, buf, totalRead, toRead - totalRead, totalRead);
        if (bytes === 0) {
          break;
        }
        totalRead += bytes;
      }
      const slice = buf.subarray(0, totalRead);
      if (this.fileFilter.isBinaryBuffer(slice)) {
        return { text: '', isBinary: true };
      }
      return { text: slice.toString('utf8'), isBinary: false };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return { text: '', isBinary: false, error: msg };
    } finally {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {
          // Ignore close errors
        }
      }
    }
  }

  private async inspectTextPayload(
    rawText: string,
    configuredEventAction: AgentEventAction,
    contextLabel: string,
    filePath?: string,
    preTruncated: boolean = false
  ): Promise<PolicyDecision> {
    if (!this.policyValid) {
      return this.buildUnverifiedDecision('Canonical policy validation failed.', this.policyErrors);
    }

    if (!this.policy.scanner.enabled) {
      return this.buildDisabledDecision();
    }

    const text = typeof rawText === 'string' ? rawText : '';
    const maxBytes = this.policy.agentPolicy.maxPayloadBytes;
    const byteLength = Buffer.byteLength(text, 'utf8');
    let truncated = preTruncated;
    let boundedText = text;

    if (byteLength > maxBytes) {
      boundedText = Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8');
      truncated = true;
    }

    const builtInFindings = this.scanner.scan(boundedText, filePath);
    let customFindings: SecretFinding[] = [];
    let timedOut = false;
    const warnings: string[] = [];

    if (truncated) {
      warnings.push(
        `Payload exceeded maxPayloadBytes (${maxBytes} bytes) and was truncated; coverage is incomplete.`
      );
    }

    if (this.policy.scanner.customPatterns.length > 0) {
      const customResult = await runCustomPatternsIsolated(
        boundedText,
        this.policy.scanner.customPatterns,
        this.policy.agentPolicy.customRegexTimeoutMs,
        maxBytes
      );
      customFindings = customResult.findings;
      timedOut = customResult.timedOut;
      if (customResult.error) {
        warnings.push(customResult.error);
      }
    }

    const mergedFindings = SecretScanner.deduplicateFindings([
      ...builtInFindings,
      ...customFindings,
    ]).map(toNormalizedFinding);
    const hasFindings = mergedFindings.length > 0;
    const coverage: ScanCoverageStatus = timedOut || truncated ? 'incomplete' : 'complete';

    let status: EvaluationOutcomeStatus;
    if (hasFindings) {
      status = 'finding';
    } else if (coverage !== 'complete') {
      status = 'incomplete';
    } else {
      status = 'clean';
    }

    const policyAction = mapEventActionToPolicyAction(configuredEventAction);
    let finalAction: PolicyAction = 'allow';
    let blockedReason: string | undefined;

    if (hasFindings) {
      finalAction = policyAction;
      if (policyAction !== 'allow') {
        const summary = mergedFindings
          .slice(0, 3)
          .map((f) => `${f.detectorName} (${f.matchedValueMasked})`)
          .join(', ');
        const suffix =
          mergedFindings.length > 3 ? ` and ${mergedFindings.length - 3} more` : '';
        blockedReason = `Leak Shield blocked ${contextLabel}: ${summary}${suffix}.`;
      }
    } else if (status === 'incomplete') {
      finalAction = 'warn';
    }

    return {
      status,
      coverage,
      action: finalAction,
      findings: mergedFindings,
      reasons: blockedReason ? [blockedReason] : [],
      warnings,
      truncated,
      timedOut,
      blockedReason,
    };
  }

  private buildUnverifiedDecision(reason: string, warnings: string[]): PolicyDecision {
    return {
      status: 'unverified',
      coverage: 'unverified',
      action: 'warn',
      findings: [],
      reasons: [reason],
      warnings,
      truncated: false,
      timedOut: false,
    };
  }

  private buildDisabledDecision(): PolicyDecision {
    return {
      status: 'unverified',
      coverage: 'unverified',
      action: 'warn',
      findings: [],
      reasons: ['Scanner is disabled in canonical policy; protection is unverified.'],
      warnings: ['Scanner disabled in policy.'],
      truncated: false,
      timedOut: false,
    };
  }
}
