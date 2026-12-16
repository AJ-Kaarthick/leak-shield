import { resolveStaticRegexWorkerPath } from '../policy/customRegexWorker';
import { PolicyStore } from '../policy/policyStore';
import { parseNodeMajorVersion } from '../runtime/nodeResolver';
import { handleAntigravityHook } from './adapters/antigravity';
import {
  AgentBridgeHealthReport,
  AntigravityHookEventName,
  AntigravityHookOutput,
} from './types';

const MAX_STDIN_BYTES = 4 * 1024 * 1024;
const DEFAULT_WATCHDOG_TIMEOUT_MS = 8000;

interface ParsedCliArgs {
  adapter?: string;
  event?: string;
  health: boolean;
  policyPath?: string;
  watchdogMs: number;
}

function parseCliArgs(argv: string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    health: false,
    watchdogMs: DEFAULT_WATCHDOG_TIMEOUT_MS,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--health') {
      result.health = true;
    } else if (arg === '--adapter' && i + 1 < argv.length) {
      result.adapter = argv[++i];
    } else if (arg === '--event' && i + 1 < argv.length) {
      result.event = argv[++i];
    } else if (arg === '--policy' && i + 1 < argv.length) {
      result.policyPath = argv[++i];
    } else if (arg === '--timeout-ms' && i + 1 < argv.length) {
      const parsed = Number(argv[++i]);
      if (Number.isFinite(parsed) && parsed >= 50) {
        result.watchdogMs = parsed;
      }
    }
  }

  return result;
}

function isAntigravityEvent(val: string | undefined): val is AntigravityHookEventName {
  return val === 'PreInvocation' || val === 'PreToolUse' || val === 'PostToolUse';
}

function failOpenOutput(event: string | undefined): AntigravityHookOutput {
  if (event === 'PreToolUse') {
    return { decision: 'allow' };
  }
  return {};
}

/**
 * Returns a conservative, valid Antigravity hook JSON response when incoming stdin
 * exceeds the 4 MB bridge reader limit so an oversized payload cannot degrade into
 * malformed-JSON fail-open `{}` or `{ "decision": "allow" }`.
 */
export function oversizedPayloadOutput(event: AntigravityHookEventName): AntigravityHookOutput {
  if (event === 'PreInvocation') {
    return {
      injectSteps: [
        {
          errorMessage: {
            userMessage:
              'Leak Shield blocked prompt because incoming hook payload exceeded the safety limit.',
          },
        },
      ],
      terminationBehavior: 'terminate',
    };
  }

  if (event === 'PreToolUse') {
    return {
      decision: 'deny',
      reason: 'Leak Shield blocked tool call because hook payload exceeded the safety limit.',
    };
  }

  return {
    overwriteResult: '[Leak Shield: output withheld because hook payload exceeded the safety limit]',
  };
}

/**
 * Parses stdin JSON safely, stripping dangerous prototype-pollution keys
 * (`__proto__`, `constructor`, `prototype`) from nested objects.
 */
export function parseUntrustedHookJson(raw: string): {
  ok: boolean;
  value?: unknown;
  error?: string;
} {
  if (!raw || raw.trim().length === 0) {
    return { ok: true, value: {} };
  }
  try {
    const parsed = JSON.parse(raw, (key, val) => {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        return undefined;
      }
      return val;
    });
    return { ok: true, value: parsed };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, error: msg };
  }
}

export function buildHealthReport(policyPath?: string): AgentBridgeHealthReport {
  const parsedNode = parseNodeMajorVersion(process.version);
  const nodeMajor = parsedNode.major ?? 0;
  const nodeCompatible = nodeMajor >= 20;

  const { workerPath } = resolveStaticRegexWorkerPath();
  const workerFound = Boolean(workerPath);

  const policyStore = new PolicyStore(policyPath);
  const policyLoad = policyStore.load();

  const warnings: string[] = [...policyLoad.warnings, ...policyLoad.errors];
  if (!nodeCompatible) {
    warnings.push(`Agent Bridge requires Node.js >= 20.0.0 (detected ${process.version}).`);
  }
  if (!workerFound) {
    warnings.push('Static regexWorker.js module was not found beside agentBridge.js.');
  }

  const ok = nodeCompatible && workerFound && policyLoad.valid;

  return {
    ok,
    nodeVersion: process.version,
    nodeMajor,
    nodeCompatible,
    workerFound,
    workerPath,
    policyValid: policyLoad.valid,
    policySource: policyLoad.source,
    scannerEnabled: policyLoad.policy.scanner.enabled,
    warnings,
  };
}

function readBoundedStdin(maxBytes: number): Promise<{ raw: string; truncated: boolean }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    process.stdin.on('data', (chunk: Buffer | string) => {
      if (settled) {
        return;
      }
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      if (totalBytes + buf.length > maxBytes) {
        settled = true;
        chunks.length = 0;
        process.stdin.destroy();
        resolve({ raw: '', truncated: true });
        return;
      }
      chunks.push(buf);
      totalBytes += buf.length;
    });

    process.stdin.on('end', () => {
      if (!settled) {
        settled = true;
        resolve({ raw: Buffer.concat(chunks).toString('utf8'), truncated: false });
      }
    });

    process.stdin.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

async function runCli(): Promise<void> {
  const args = parseCliArgs(process.argv.slice(2));

  if (args.health) {
    const report = buildHealthReport(args.policyPath);
    process.stdout.write(`${JSON.stringify(report)}\n`, () => {
      process.exit(report.ok ? 0 : 1);
    });
    return;
  }

  if (args.adapter !== 'antigravity' || !isAntigravityEvent(args.event)) {
    process.stderr.write(
      `Leak Shield warning: unsupported adapter "${args.adapter || ''}" or event "${args.event || ''}". Failing open.\n`
    );
    process.stdout.write(`${JSON.stringify(failOpenOutput(args.event))}\n`, () => {
      process.exit(0);
    });
    return;
  }

  const eventName = args.event;
  let completed = false;
  let watchdog: NodeJS.Timeout | undefined;

  const finishOnce = (output: AntigravityHookOutput, exitCode = 0): void => {
    if (completed) {
      return;
    }
    completed = true;
    if (watchdog) {
      clearTimeout(watchdog);
    }
    process.stdout.write(`${JSON.stringify(output)}\n`, () => {
      process.exit(exitCode);
    });
  };

  // Best-effort watchdog timer (< 10s host hook timeout) protecting async / worker operations.
  // Synchronous blocking inside Node cannot be interrupted by a JS timer; custom regexes run
  // in an isolated worker_threads worker for true timeout termination.
  watchdog = setTimeout(() => {
    if (completed) {
      return;
    }
    process.stderr.write(
      `Leak Shield warning: agentBridge watchdog expired (${args.watchdogMs}ms) on ${eventName}; failing open.\n`
    );
    finishOnce(failOpenOutput(eventName), 0);
  }, args.watchdogMs);
  watchdog.unref();

  try {
    const stdinRead = await readBoundedStdin(MAX_STDIN_BYTES);
    if (stdinRead.truncated) {
      process.stderr.write(
        `Leak Shield: stdin hook payload exceeded ${MAX_STDIN_BYTES} bytes on ${eventName}; applying conservative limit response.\n`
      );
      finishOnce(oversizedPayloadOutput(eventName), 0);
      return;
    }

    const parsed = parseUntrustedHookJson(stdinRead.raw);
    if (!parsed.ok) {
      process.stderr.write(
        `Leak Shield warning: invalid stdin JSON for ${eventName} (${parsed.error}); failing open.\n`
      );
      finishOnce(failOpenOutput(eventName), 0);
      return;
    }

    const policyStore = new PolicyStore(args.policyPath);
    const policyLoad = policyStore.load();

    const evalRes = await handleAntigravityHook(eventName, parsed.value, policyLoad);

    for (const w of evalRes.warnings) {
      process.stderr.write(`Leak Shield: ${w}\n`);
    }

    finishOnce(evalRes.output, 0);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Leak Shield warning: unexpected agentBridge error (${msg}); failing open.\n`);
    finishOnce(failOpenOutput(eventName), 0);
  }
}

if (require.main === module) {
  runCli();
}
