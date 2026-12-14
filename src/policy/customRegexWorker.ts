import * as fs from 'fs';
import * as path from 'path';
import { Worker } from 'worker_threads';
import { isLineIgnored, LineIndex } from '../scanner/detectors/base';
import { maskSecret } from '../scanner/masking';
import { CustomPatternConfig, SecretFinding } from '../types';
import { IMMUTABLE_SECURITY_INVARIANTS } from './defaultPolicy';
import { validateCustomPatterns } from './regexValidator';
import type { RawWorkerMatch } from './regexWorkerEntry';
import { CustomRegexRunResult } from './types';

let workerSpawnCounterForTests = 0;

export function getWorkerSpawnCountForTesting(): number {
  return workerSpawnCounterForTests;
}

export function resetWorkerSpawnCountForTesting(): void {
  workerSpawnCounterForTests = 0;
}

/**
 * Resolves the static worker module path across tsx dev mode, compiled `out/`,
 * `dist/`, and staged `~/.leakshield/bin/`. Never uses dynamic eval code.
 */
export function resolveStaticRegexWorkerPath(): {
  workerPath?: string;
  isTypeScriptSource: boolean;
} {
  if (__filename.endsWith('.ts')) {
    const tsPath = path.join(__dirname, 'regexWorkerEntry.ts');
    if (fs.existsSync(tsPath)) {
      return { workerPath: tsPath, isTypeScriptSource: true };
    }
  }

  const bundledJs = path.join(__dirname, 'regexWorker.js');
  if (fs.existsSync(bundledJs)) {
    return { workerPath: bundledJs, isTypeScriptSource: false };
  }

  const compiledJs = path.join(__dirname, 'regexWorkerEntry.js');
  if (fs.existsSync(compiledJs)) {
    return { workerPath: compiledJs, isTypeScriptSource: false };
  }

  return { workerPath: undefined, isTypeScriptSource: false };
}

function buildFindingsFromSpans(
  text: string,
  patterns: CustomPatternConfig[],
  matches: RawWorkerMatch[]
): SecretFinding[] {
  if (matches.length === 0) {
    return [];
  }
  const lineIndex = new LineIndex(text);
  const findings: SecretFinding[] = [];

  for (const m of matches) {
    const cfg = patterns[m.patternIndex];
    if (!cfg) {
      continue;
    }
    const matchedVal = text.slice(m.startIdx, m.endIdx);
    const range = lineIndex.getRange(m.startIdx, m.endIdx);
    const lineContent = lineIndex.getLineContent(range.startLine, text);
    if (isLineIgnored(lineContent)) {
      continue;
    }

    findings.push({
      detectorId: `custom-${cfg.id}`,
      detectorName: cfg.name,
      description: cfg.description || `Custom user pattern for ${cfg.name}`,
      confidence: cfg.confidence || 'high',
      range,
      matchedValueMasked: maskSecret(matchedVal),
      detectorCategory: 'Custom Pattern',
      remediationAdvice: "Examine this match against your organization's custom secret policy.",
    });
  }

  return findings;
}

/**
 * Executes validated custom regex patterns inside an isolated Node worker thread
 * using a static worker module (`eval: false`) bounded by a strict wall-clock timeout.
 * Does NOT spawn any worker when `patterns` is empty or contains no safe patterns.
 */
export async function runCustomPatternsIsolated(
  text: string,
  patterns: CustomPatternConfig[],
  timeoutMs: number = 50,
  maxPayloadBytes: number = 524288
): Promise<CustomRegexRunResult> {
  if (!text || patterns.length === 0) {
    return { findings: [], timedOut: false, truncated: false };
  }

  const { safePatterns } = validateCustomPatterns(patterns);
  if (safePatterns.length === 0) {
    return { findings: [], timedOut: false, truncated: false };
  }

  const { workerPath, isTypeScriptSource } = resolveStaticRegexWorkerPath();
  if (!workerPath) {
    return {
      findings: [],
      timedOut: false,
      truncated: false,
      error: 'Static custom regex worker module not found; custom pattern scan unverified.',
    };
  }

  const boundedTimeout = Math.min(
    IMMUTABLE_SECURITY_INVARIANTS.hardMaxCustomRegexTimeoutMs,
    Math.max(5, timeoutMs)
  );
  const boundedBytes = Math.min(
    IMMUTABLE_SECURITY_INVARIANTS.hardMaxPayloadBytes,
    Math.max(1024, maxPayloadBytes)
  );

  let inputText = text;
  let truncated = false;
  if (Buffer.byteLength(text, 'utf8') > boundedBytes) {
    inputText = Buffer.from(text, 'utf8').subarray(0, boundedBytes).toString('utf8');
    truncated = true;
  }

  return new Promise<CustomRegexRunResult>((resolve) => {
    let settled = false;
    let worker: Worker;

    const finish = (result: CustomRegexRunResult) => {
      if (settled) {
        return;
      }
      settled = true;
      resolve(result);
    };

    try {
      workerSpawnCounterForTests++;
      worker = new Worker(workerPath, {
        eval: false,
        workerData: {
          text: inputText,
          patterns: safePatterns.map((p) => ({ regex: p.regex })),
        },
        ...(isTypeScriptSource ? { execArgv: ['--require', 'tsx'] } : {}),
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      finish({
        findings: [],
        timedOut: false,
        truncated,
        error: `Failed to start custom regex worker: ${msg}`,
      });
      return;
    }

    // Outer startup safety deadline covers cold Node worker initialization;
    // once the worker signals 'ready', enforce the exact boundedTimeout for regex execution.
    let execTimer: NodeJS.Timeout | undefined;
    const startupTimer = setTimeout(() => {
      if (execTimer) {
        clearTimeout(execTimer);
      }
      worker.terminate().catch(() => {
        // Ignore terminate cleanup errors
      });
      finish({
        findings: [],
        timedOut: true,
        truncated,
        error: 'Custom regex worker initialization timed out.',
      });
    }, boundedTimeout + 1000);

    const clearTimers = () => {
      clearTimeout(startupTimer);
      if (execTimer) {
        clearTimeout(execTimer);
      }
    };

    worker.on(
      'message',
      (msg: { type?: string; ok?: boolean; matches?: RawWorkerMatch[]; error?: string }) => {
        if (msg && msg.type === 'ready') {
          clearTimeout(startupTimer);
          execTimer = setTimeout(() => {
            worker.terminate().catch(() => {
              // Ignore terminate cleanup errors
            });
            finish({
              findings: [],
              timedOut: true,
              truncated,
              error: `Custom regex execution timed out after ${boundedTimeout}ms.`,
            });
          }, boundedTimeout);
          return;
        }

        clearTimers();
        worker.terminate().catch(() => {});
        if (msg && msg.ok) {
          const findings = buildFindingsFromSpans(inputText, safePatterns, msg.matches || []);
          finish({
            findings,
            timedOut: false,
            truncated,
          });
        } else {
          finish({
            findings: [],
            timedOut: false,
            truncated,
            error: msg?.error || 'Custom regex worker reported an error.',
          });
        }
      }
    );

    worker.on('error', (err) => {
      clearTimers();
      worker.terminate().catch(() => {});
      finish({
        findings: [],
        timedOut: false,
        truncated,
        error: err.message,
      });
    });

    worker.on('exit', (code) => {
      clearTimers();
      if (!settled && code !== 0) {
        finish({
          findings: [],
          timedOut: false,
          truncated,
          error: `Custom regex worker exited with code ${code}.`,
        });
      }
    });
  });
}

/**
 * Optional synchronous helper that only compiles statically validated regexes.
 * Callers requiring hard wall-clock termination MUST use runCustomPatternsIsolated().
 */
export function runValidatedCustomPatternsSync(
  text: string,
  patterns: CustomPatternConfig[]
): { findings: SecretFinding[]; truncated: boolean } {
  const { safePatterns } = validateCustomPatterns(patterns);
  if (safePatterns.length === 0 || !text) {
    return { findings: [], truncated: false };
  }

  const rawMatches: RawWorkerMatch[] = [];
  const maxExecutions = 2000;
  for (let pIdx = 0; pIdx < safePatterns.length; pIdx++) {
    let re: RegExp;
    try {
      re = new RegExp(safePatterns[pIdx].regex, 'g');
    } catch {
      continue;
    }
    let match: RegExpExecArray | null;
    let count = 0;
    while ((match = re.exec(text)) !== null && count++ < maxExecutions) {
      const matchedVal = match[1] || match[0];
      if (!matchedVal || matchedVal.length === 0) {
        re.lastIndex++;
        continue;
      }
      const offsetWithinMatch = match[0].indexOf(matchedVal);
      const startIdx = match.index + (offsetWithinMatch >= 0 ? offsetWithinMatch : 0);
      const endIdx = startIdx + matchedVal.length;
      rawMatches.push({ patternIndex: pIdx, startIdx, endIdx });
    }
  }

  return {
    findings: buildFindingsFromSpans(text, safePatterns, rawMatches),
    truncated: false,
  };
}
