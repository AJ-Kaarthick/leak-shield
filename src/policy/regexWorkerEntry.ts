import { parentPort, workerData } from 'worker_threads';

interface WorkerInputPattern {
  regex: string;
}

interface WorkerInputData {
  text: string;
  patterns: WorkerInputPattern[];
}

export interface RawWorkerMatch {
  patternIndex: number;
  startIdx: number;
  endIdx: number;
}

/**
 * Static isolated Worker entry point for executing user-configured custom regex patterns.
 * Never uses eval/Function; executes strictly via `workerData` and returns integer span offsets.
 */
if (parentPort) {
  try {
    parentPort.postMessage({ type: 'ready' });
    const { text, patterns } = (workerData || {}) as WorkerInputData;
    const matches: RawWorkerMatch[] = [];
    const maxExecutions = 2000;

    if (typeof text === 'string' && Array.isArray(patterns)) {
      for (let pIdx = 0; pIdx < patterns.length; pIdx++) {
        const regexStr = patterns[pIdx]?.regex;
        if (typeof regexStr !== 'string') {
          continue;
        }

        let re: RegExp;
        try {
          re = new RegExp(regexStr, 'g');
        } catch {
          continue;
        }

        let match: RegExpExecArray | null;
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
    }

    parentPort.postMessage({ type: 'result', ok: true, matches });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    parentPort.postMessage({ type: 'result', ok: false, matches: [], error: message });
  }
}
