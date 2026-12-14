import { Worker } from 'worker_threads';
import { isLineIgnored, LineIndex } from '../scanner/detectors/base';
import { maskSecret } from '../scanner/masking';
import { CustomPatternConfig, SecretFinding } from '../types';
import { IMMUTABLE_SECURITY_INVARIANTS } from './defaultPolicy';
import { validateCustomPatterns } from './regexValidator';
import { CustomRegexRunResult } from './types';

/**
 * Pure dependency-free Worker script executed via `{ eval: true }` so it never imports
 * `vscode`, CLI entrypoints, or TS loaders regardless of bundler output.
 * It returns ONLY integer index spans back to the caller.
 */
const ISOLATED_REGEX_WORKER_CODE = `
const { parentPort, workerData } = require('worker_threads');
try {
  parentPort.postMessage({ type: 'ready' });
  const { text, patterns } = workerData;
  const matches = [];
  const maxExecutions = 2000;
  for (let pIdx = 0; pIdx < patterns.length; pIdx++) {
    const regexStr = patterns[pIdx].regex;
    let re;
    try {
      re = new RegExp(regexStr, 'g');
    } catch {
      continue;
    }
    let match;
    let executionCount = 0;
    while ((match = re.exec(text)) !== null && executionCount++ < maxExecutions) {
      const matchedVal = match[1] || match[0];
      if (!matchedVal || matchedVal.length === 0) {
        re.lastIndex++;
        continue;
      }
      const offsetWithinMatch = match[0].indexOf(matchedVal);
      const startIdx = match.index + (offsetWithinMatch >= 0 ? offsetWithinMatch : 0);
      const endIdx = startIdx + matchedVal.length;
      matches.push({ patternIndex: pIdx, startIdx, endIdx });
    }
  }
  parentPort.postMessage({ type: 'result', ok: true, matches });
} catch (err) {
  parentPort.postMessage({ type: 'result', ok: false, matches: [], error: err && err.message ? err.message : String(err) });
}
`;

interface RawWorkerMatch {
  patternIndex: number;
  startIdx: number;
  endIdx: number;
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
 * bounded by a strict wall-clock timeout. Terminates runaway executions cleanly.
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
      worker = new Worker(ISOLATED_REGEX_WORKER_CODE, {
        eval: true,
        workerData: {
          text: inputText,
          patterns: safePatterns.map((p) => ({ regex: p.regex })),
        },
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
        error: `Custom regex worker initialization timed out.`,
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
