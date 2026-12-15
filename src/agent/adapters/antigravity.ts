import * as os from 'os';
import { PathPolicy } from '../../policy/pathPolicy';
import { PolicyEngine } from '../../policy/policyEngine';
import { PolicyDecision, PolicyLoadResult } from '../../policy/types';
import { redactTextFindings } from '../redactor';
import {
  AntigravityHookEventName,
  AntigravityHookOutput,
  AntigravityPostToolUseInput,
  AntigravityPreInvocationInput,
  AntigravityPreToolUseInput,
} from '../types';

export interface AdapterEvaluationResult {
  output: AntigravityHookOutput;
  warnings: string[];
  outcome: 'allow' | 'blocked' | 'redacted' | 'asked' | 'incomplete' | 'unverified';
}

function asNonEmptyString(val: unknown): string | undefined {
  return typeof val === 'string' && val.trim().length > 0 ? val : undefined;
}

function stripQuotes(token: string): string {
  if (
    (token.startsWith('"') && token.endsWith('"')) ||
    (token.startsWith("'") && token.endsWith("'"))
  ) {
    return token.slice(1, -1);
  }
  return token;
}

const SHELL_READ_COMMANDS = new Set([
  'cat',
  'head',
  'tail',
  'less',
  'more',
  'bat',
  'strings',
  'base64',
  'xxd',
  'od',
  'hexdump',
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'ag',
  'sed',
  'awk',
  'jq',
  'yq',
  'sort',
  'cut',
  'tr',
  'wc',
  'type',
  'get-content',
  'gc',
  'source',
  '.',
]);

function isEnvDumpShellSegment(segment: string): boolean {
  const trimmed = segment.trim();
  if (!trimmed) {
    return false;
  }
  // Matches bare env-printing commands: `printenv`, `printenv SECRET`, `env`, `export -p`, `Get-ChildItem Env:`
  return (
    /^(?:printenv)(?:\s+.*)?$/i.test(trimmed) ||
    /^(?:env|set)\s*(?:$|[|>])/i.test(trimmed) ||
    /^export\s+-p(?:\s|$)/i.test(trimmed) ||
    /^Get-ChildItem\s+Env:/i.test(trimmed) ||
    /^(?:echo|Write-Output)\s+.*\$(?:ENV:|env:)/i.test(trimmed)
  );
}

function extractCommandFileCandidates(commandLine: string): {
  envDumpDetected: boolean;
  readTargets: string[];
} {
  const segments = commandLine.split(/(?:&&|\|\||[;\n|])+/).map((s) => s.trim());
  const readTargets: string[] = [];
  let envDumpDetected = false;

  for (const seg of segments) {
    if (!seg) {
      continue;
    }
    if (isEnvDumpShellSegment(seg)) {
      envDumpDetected = true;
    }

    const tokens: string[] = Array.from(seg.match(/"[^"]*"|'[^']*'|\S+/g) || []);
    if (tokens.length === 0) {
      continue;
    }

    const firstCmd = stripQuotes(tokens[0] ?? '').toLowerCase();
    const isReadCommand = SHELL_READ_COMMANDS.has(firstCmd);

    for (let i = 0; i < tokens.length; i++) {
      const tok = stripQuotes(tokens[i]);
      if (!tok) {
        continue;
      }

      // Inspect nested shell `-c "<cmd>"` invocations (e.g., `sh -c "cat .env"`)
      if (tok === '-c' && i + 1 < tokens.length) {
        const nested = extractCommandFileCandidates(stripQuotes(tokens[i + 1]));
        if (nested.envDumpDetected) {
          envDumpDetected = true;
        }
        readTargets.push(...nested.readTargets);
        i++;
        continue;
      }

      if (tok.startsWith('-')) {
        continue;
      }

      // Check shell input redirection (`< .env`)
      if (tok === '<' && i + 1 < tokens.length) {
        readTargets.push(stripQuotes(tokens[i + 1]));
        continue;
      }
      if (tok.startsWith('<') && tok.length > 1) {
        readTargets.push(tok.slice(1));
        continue;
      }

      if (i > 0 && isReadCommand) {
        readTargets.push(tok);
      }
    }
  }

  return { envDumpDetected, readTargets };
}

function buildFailOpenOutput(event: AntigravityHookEventName): AntigravityHookOutput {
  if (event === 'PreToolUse') {
    return { decision: 'allow' };
  }
  return {};
}

/**
 * Pure Antigravity hook adapter translating `PreInvocation`, `PreToolUse`, and `PostToolUse`
 * payloads into official Antigravity JSON responses using the M1 `PolicyEngine`.
 */
export async function handleAntigravityHook(
  event: AntigravityHookEventName,
  payload: unknown,
  policyLoad: PolicyLoadResult
): Promise<AdapterEvaluationResult> {
  const warnings = [...policyLoad.warnings, ...policyLoad.errors];

  // Infrastructure invalid-policy failure -> fail-open per host compatibility contract,
  // preserving explicit unverified diagnostics so callers never believe protection is active.
  if (!policyLoad.valid) {
    return {
      output: buildFailOpenOutput(event),
      warnings: [
        'Canonical policy validation failed; failing open with unverified protection.',
        ...warnings,
      ],
      outcome: 'unverified',
    };
  }

  const policy = policyLoad.policy;
  if (!policy.scanner.enabled) {
    return {
      output: buildFailOpenOutput(event),
      warnings: ['Scanner is disabled in canonical policy.', ...warnings],
      outcome: 'unverified',
    };
  }

  const inputObj =
    typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {};
  const cwd = asNonEmptyString(inputObj.cwd);
  const workspacePaths = Array.isArray(inputObj.workspacePaths)
    ? inputObj.workspacePaths.filter((p): p is string => typeof p === 'string' && p.length > 0)
    : undefined;

  const engine = new PolicyEngine(policy, {
    policyValid: policyLoad.valid,
    policyErrors: policyLoad.errors,
    workspaceRoot: workspacePaths?.[0],
    workspaceRoots: workspacePaths,
  });

  if (event === 'PreInvocation') {
    return handlePreInvocation(inputObj as AntigravityPreInvocationInput, engine, warnings);
  }

  if (event === 'PreToolUse') {
    return handlePreToolUse(
      inputObj as AntigravityPreToolUseInput,
      engine,
      new PathPolicy(policy.pathPolicy),
      cwd,
      workspacePaths,
      warnings
    );
  }

  return handlePostToolUse(inputObj as AntigravityPostToolUseInput, engine, warnings);
}

/**
 * Handles Antigravity `PreInvocation` user prompt inspection.
 *
 * Action mapping for `agentPolicy.events.prompt`:
 * - `'allow'`: passes prompt through (`{}`).
 * - `'deny'`: terminates invocation with masked finding summary via `injectSteps.errorMessage`.
 * - `'ask'`: Antigravity `PreInvocation` has no interactive approval prompt; conservatively
 *   retains `terminationBehavior: "terminate"` so prompts containing secrets never pass silently.
 */
async function handlePreInvocation(
  input: AntigravityPreInvocationInput,
  engine: PolicyEngine,
  warnings: string[]
): Promise<AdapterEvaluationResult> {
  const promptText = typeof input.lastUserInput === 'string' ? input.lastUserInput : '';
  if (!promptText) {
    return { output: {}, warnings, outcome: 'allow' };
  }

  const decision = await engine.inspectPrompt({ text: promptText, cwd: input.cwd });
  const allWarnings = [...warnings, ...decision.warnings];
  const configuredAction = engine.getPolicy().agentPolicy.events.prompt;

  if (decision.status === 'finding') {
    if (configuredAction === 'allow') {
      return { output: {}, warnings: allWarnings, outcome: 'allow' };
    }
    // Antigravity PreInvocation has no interactive 'ask' dialog; conservatively map
    // both 'deny' and 'ask' to `terminationBehavior: "terminate"`.
    const mappedNote =
      configuredAction === 'ask'
        ? ' (mapped from configured "ask" because PreInvocation has no approval prompt)'
        : '';
    const userMessage = `${decision.blockedReason || 'Leak Shield blocked prompt.'}${mappedNote}`;
    return {
      output: {
        injectSteps: [{ errorMessage: { userMessage } }],
        terminationBehavior: 'terminate',
      },
      warnings: allWarnings,
      outcome: 'blocked',
    };
  }

  // Never silently pass incomplete prompt scans (truncated > maxPayloadBytes or regex timeout)
  if (decision.status === 'incomplete') {
    if (configuredAction !== 'allow') {
      const reason =
        decision.warnings[0] ||
        'Leak Shield could not complete full prompt scan (coverage incomplete).';
      return {
        output: {
          injectSteps: [
            {
              errorMessage: {
                userMessage: `Leak Shield blocked prompt: ${reason}`,
              },
            },
          ],
          terminationBehavior: 'terminate',
        },
        warnings: allWarnings,
        outcome: 'incomplete',
      };
    }
    return { output: {}, warnings: allWarnings, outcome: 'incomplete' };
  }

  if (decision.status === 'unverified') {
    return { output: {}, warnings: allWarnings, outcome: 'unverified' };
  }

  return { output: {}, warnings: allWarnings, outcome: 'allow' };
}

/**
 * Handles Antigravity `PreToolUse` inspection (`read_file`, `write_file`, `edit_file`,
 * `run_command`, workflows, and MCP tools).
 *
 * Action mapping for `agentPolicy.events.fileRead` and `agentPolicy.events.toolArgs`:
 * - `'allow'`: emits `{ decision: 'allow' }` for configurable rules while keeping immutable
 *   workspace symlink-escape protections enforced as `'deny'`.
 * - `'ask'`: emits `{ decision: 'force_ask', reason }` so Antigravity always presents a real
 *   user approval prompt regardless of cached "Always Allow" tool grants.
 * - `'deny'`: emits `{ decision: 'deny', reason }`.
 */
async function handlePreToolUse(
  input: AntigravityPreToolUseInput,
  engine: PolicyEngine,
  pathPolicy: PathPolicy,
  cwd: string | undefined,
  workspacePaths: string[] | undefined,
  warnings: string[]
): Promise<AdapterEvaluationResult> {
  const toolCall = input.toolCall;
  if (!toolCall || typeof toolCall.name !== 'string') {
    return { output: { decision: 'allow' }, warnings, outcome: 'allow' };
  }

  const toolName = toolCall.name;
  const args =
    typeof toolCall.args === 'object' && toolCall.args !== null ? toolCall.args : {};
  const policy = engine.getPolicy();

  // 1. Active Antigravity `read_file` tool (matches verbatim tool name, args.Path)
  if (toolName === 'read_file') {
    const targetPath = asNonEmptyString(args.Path) ?? asNonEmptyString(args.path);
    if (targetPath) {
      const pathEval = pathPolicy.evaluateReadPath(targetPath, {
        cwd,
        workspaceRoots: workspacePaths,
      });
      if (pathEval.symlinkEscape || pathEval.brokenSymlink) {
        return {
          output: {
            decision: 'deny',
            reason:
              pathEval.reason ||
              'Leak Shield blocked read_file: symlink escape or unresolvable target path.',
          },
          warnings,
          outcome: 'blocked',
        };
      }
      const readDecision = await engine.inspectFileRead({
        targetPath,
        cwd,
        workspaceRoots: workspacePaths,
      });
      return mapPreToolDecision(readDecision, warnings);
    }
  }

  // 2. Write / edit tools (`write_file`, `edit_file`): check symlink escape on target Path + scan content args
  if (toolName === 'write_file' || toolName === 'edit_file') {
    const targetPath = asNonEmptyString(args.Path) ?? asNonEmptyString(args.path);
    if (targetPath) {
      const pathEval = pathPolicy.evaluateReadPath(targetPath, {
        cwd,
        workspaceRoots: workspacePaths,
      });
      if (pathEval.symlinkEscape || pathEval.brokenSymlink) {
        return {
          output: {
            decision: 'deny',
            reason:
              pathEval.reason ||
              `Leak Shield blocked ${toolName}: symlink escape or unresolvable target path.`,
          },
          warnings,
          outcome: 'blocked',
        };
      }
    }
  }

  // 3. Shell execution (`run_command`): detect sensitive reads & env dumps in CommandLine
  if (toolName === 'run_command') {
    const commandLine = asNonEmptyString(args.CommandLine);
    if (commandLine) {
      const { envDumpDetected, readTargets } = extractCommandFileCandidates(commandLine);
      if (envDumpDetected && policy.agentPolicy.events.toolArgs !== 'allow') {
        // Use `force_ask` when configured as `ask` so Antigravity always triggers an explicit
        // user approval prompt, bypassing any cached "Always Allow" grants for run_command.
        const decision = policy.agentPolicy.events.toolArgs === 'ask' ? 'force_ask' : 'deny';
        return {
          output: {
            decision,
            reason:
              'Leak Shield flagged run_command: command may dump environment variables containing secrets.',
          },
          warnings,
          outcome: decision === 'force_ask' ? 'asked' : 'blocked',
        };
      }

      for (const candidate of readTargets) {
        const normalizedCandidate = candidate.replace(/^~(?=$|[\\/])/, os.homedir());
        const evalRes = pathPolicy.evaluateReadPath(normalizedCandidate, {
          cwd,
          workspaceRoots: workspacePaths,
        });
        if (evalRes.symlinkEscape || evalRes.brokenSymlink) {
          return {
            output: {
              decision: 'deny',
              reason:
                evalRes.reason ||
                `Leak Shield blocked run_command accessing unsafe symlink target "${candidate}".`,
            },
            warnings,
            outcome: 'blocked',
          };
        }
        if (!evalRes.allowedByPathPolicy && policy.agentPolicy.events.fileRead !== 'allow') {
          const decision = policy.agentPolicy.events.fileRead === 'ask' ? 'force_ask' : 'deny';
          return {
            output: {
              decision,
              reason:
                evalRes.reason ||
                `Leak Shield flagged run_command accessing protected file "${candidate}".`,
            },
            warnings,
            outcome: decision === 'force_ask' ? 'asked' : 'blocked',
          };
        }
        // Even for sample exceptions (.env.example), inspect content on disk if file exists
        const fileCheck = await engine.inspectFileRead({
          targetPath: normalizedCandidate,
          cwd,
          workspaceRoots: workspacePaths,
        });
        if (fileCheck.status === 'finding' || fileCheck.status === 'incomplete') {
          return mapPreToolDecision(fileCheck, warnings);
        }
      }
    }
  }

  // 4. General argument scan covering write_file, edit_file, run_command, run_workflow, MCP tools, etc.
  const argsDecision = await engine.inspectToolArgs({
    toolName,
    args,
    cwd,
    workspaceRoots: workspacePaths,
  });
  return mapPreToolDecision(argsDecision, warnings);
}

function mapPreToolDecision(
  decision: PolicyDecision,
  baseWarnings: string[]
): AdapterEvaluationResult {
  const allWarnings = [...baseWarnings, ...decision.warnings];

  if (decision.status === 'finding') {
    if (decision.action === 'allow') {
      return { output: { decision: 'allow' }, warnings: allWarnings, outcome: 'allow' };
    }
    if (decision.action === 'ask') {
      // Antigravity supports both `ask` (respects cached "Always Allow") and `force_ask`
      // (always prompts the user). Map configured `ask` on security findings to `force_ask`
      // so auto-approved tools cannot silently bypass user confirmation for secrets.
      return {
        output: {
          decision: 'force_ask',
          reason: decision.blockedReason || 'Leak Shield flagged potential secret.',
        },
        warnings: allWarnings,
        outcome: 'asked',
      };
    }
    return {
      output: {
        decision: 'deny',
        reason: decision.blockedReason || 'Leak Shield blocked tool call due to detected secret.',
      },
      warnings: allWarnings,
      outcome: 'blocked',
    };
  }

  // Never convert incomplete scans (truncated, oversized .env.example, regex timeout) into allow/clean
  if (decision.status === 'incomplete') {
    const reason =
      decision.warnings[0] ||
      'Leak Shield could not complete full scan (coverage incomplete). Confirm before proceeding.';
    return {
      output: {
        decision: 'ask',
        reason,
      },
      warnings: allWarnings,
      outcome: 'incomplete',
    };
  }

  if (decision.status === 'unverified') {
    // Broken symlinks return explicit deny via blockedReason
    if (decision.blockedReason) {
      return {
        output: {
          decision: 'deny',
          reason: decision.blockedReason,
        },
        warnings: allWarnings,
        outcome: 'blocked',
      };
    }
    return { output: { decision: 'allow' }, warnings: allWarnings, outcome: 'unverified' };
  }

  return { output: { decision: 'allow' }, warnings: allWarnings, outcome: 'allow' };
}

/**
 * Handles Antigravity `PostToolUse` result inspection and `overwriteResult` redaction.
 *
 * Action mapping for `agentPolicy.events.toolOutput`:
 * - `'allow'`: passes tool output through untouched (`{}`).
 * - `'deny'`: replaces secret-bearing results via `overwriteResult`, and withholds the entire
 *   result when exceeding `maxPayloadBytes` (`truncated`) or on custom-regex `timedOut`.
 * - `'ask'`: Antigravity `PostToolUse` has no interactive approval prompt for replacing tool
 *   results. Never interpret `'ask'` as clean — conservatively enforce `overwriteResult`
 *   redaction/withholding before the model sees the result and emit a warning on stderr.
 */
async function handlePostToolUse(
  input: AntigravityPostToolUseInput,
  engine: PolicyEngine,
  warnings: string[]
): Promise<AdapterEvaluationResult> {
  const resultText = input.result;
  if (typeof resultText !== 'string' || resultText.length === 0) {
    return { output: {}, warnings, outcome: 'allow' };
  }

  const toolName = input.toolCall?.name || 'unknown';
  const decision = await engine.inspectToolOutput({
    toolName,
    outputText: resultText,
    cwd: input.cwd,
  });
  const allWarnings = [...warnings, ...decision.warnings];
  const configuredAction = engine.getPolicy().agentPolicy.events.toolOutput;

  if (configuredAction === 'allow') {
    return {
      output: {},
      warnings: allWarnings,
      outcome:
        decision.status === 'incomplete'
          ? 'incomplete'
          : decision.status === 'unverified'
            ? 'unverified'
            : 'allow',
    };
  }

  const policyMaxBytes = engine.getPolicy().agentPolicy.maxPayloadBytes;
  const redaction = redactTextFindings(resultText, decision.findings, {
    truncated: decision.truncated,
    maxPayloadBytes: policyMaxBytes,
    timedOut: decision.timedOut,
  });

  if (redaction.redacted) {
    if (configuredAction === 'ask') {
      allWarnings.push(
        'PostToolUse has no interactive approval gate; configured "ask" conservatively enforces overwriteResult protection.'
      );
    }
    return {
      output: { overwriteResult: redaction.text },
      warnings: allWarnings,
      outcome: decision.timedOut || decision.truncated ? 'incomplete' : 'redacted',
    };
  }

  if (decision.status === 'unverified') {
    return { output: {}, warnings: allWarnings, outcome: 'unverified' };
  }

  return { output: {}, warnings: allWarnings, outcome: 'allow' };
}
