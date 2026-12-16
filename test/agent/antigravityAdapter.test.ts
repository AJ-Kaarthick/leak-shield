import * as assert from 'assert';
import { spawn, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { handleAntigravityHook } from '../../src/agent/adapters/antigravity';
import { buildHealthReport, parseUntrustedHookJson } from '../../src/agent/bridgeCli';
import { createDefaultPolicy } from '../../src/policy/defaultPolicy';
import { PolicyStore } from '../../src/policy/policyStore';
import { PolicyLoadResult } from '../../src/policy/types';
import { createDefaultDetectors } from '../../src/scanner/detectors';

describe('Antigravity Agent Bridge Adapter & Standalone CLI (Unit + Fixture + Stdio)', () => {
  let tmpDir: string;
  let workspaceDir: string;
  let outsideDir: string;
  let policyPath: string;

  const buildAwsKey = (tag = 'AGY1') =>
    String.fromCharCode(65, 75, 73, 65) + [tag, 'TEST', '1234', '5678'].join('');
  const buildGhToken = () => ['ghp', '111122223333444455556666777788889999'].join('_');
  const buildStripeToken = () => ['sk', 'live', '1234567890abcdefghijklmnop'].join('_');

  function makeLoadedPolicy(mutate?: (p: ReturnType<typeof createDefaultPolicy>) => void): PolicyLoadResult {
    const policy = createDefaultPolicy();
    if (mutate) {
      mutate(policy);
    }
    return {
      policy,
      source: 'canonical-file',
      valid: true,
      errors: [],
      warnings: [],
      regexIssues: [],
    };
  }

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-agent-test-'));
    workspaceDir = path.join(tmpDir, 'workspace');
    outsideDir = path.join(tmpDir, 'outside');
    policyPath = path.join(tmpDir, 'policy.json');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('Architecture & Security Invariants', () => {
    it('contains zero vscode imports and zero eval: true inside src/agent/', () => {
      const agentDir = path.resolve(__dirname, '../../src/agent');
      const stack = [agentDir];
      while (stack.length > 0) {
        const cur = stack.pop()!;
        for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
          const full = path.join(cur, entry.name);
          if (entry.isDirectory()) {
            stack.push(full);
          } else if (entry.name.endsWith('.ts')) {
            const content = fs.readFileSync(full, 'utf8');
            assert.strictEqual(
              /from\s+['"]vscode['"]|require\(['"]vscode['"]\)/.test(content),
              false,
              `Forbidden vscode import in ${full}`
            );
            assert.strictEqual(
              /eval\s*:\s*true/.test(content),
              false,
              `Forbidden eval: true in ${full}`
            );
          }
        }
      }
    });

    it('strips prototype-pollution keys during untrusted stdin JSON parsing', () => {
      const payload = '{"__proto__":{"polluted":true},"constructor":{"bad":1},"toolCall":{"name":"read_file"}}';
      const parsed = parseUntrustedHookJson(payload);
      assert.strictEqual(parsed.ok, true);
      assert.strictEqual(({} as Record<string, unknown>).polluted, undefined);
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(parsed.value, '__proto__'),
        false
      );
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(parsed.value, 'constructor'),
        false
      );
    });
  });

  describe('PreInvocation Fixture Contract', () => {
    it('terminates submitted prompt containing a secret without exposing raw secret', async () => {
      const stripe = buildStripeToken();
      const res = await handleAntigravityHook(
        'PreInvocation',
        {
          conversationId: 'conv-1',
          workspacePaths: [workspaceDir],
          cwd: workspaceDir,
          hookEventName: 'PreInvocation',
          lastUserInput: `Please debug with key ${stripe}`,
        },
        makeLoadedPolicy()
      );

      assert.strictEqual(res.outcome, 'blocked');
      assert.strictEqual((res.output as any).terminationBehavior, 'terminate');
      const msg = (res.output as any).injectSteps[0].errorMessage.userMessage;
      assert.ok(msg.includes('Stripe Secret Key'));
      assert.ok(!msg.includes(stripe));
    });

    it('conservatively maps prompt `ask` config to `terminate` because PreInvocation has no approval dialog', async () => {
      const aws = buildAwsKey();
      const res = await handleAntigravityHook(
        'PreInvocation',
        { cwd: workspaceDir, lastUserInput: `Check ${aws}` },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.prompt = 'ask';
        })
      );

      assert.strictEqual(res.outcome, 'blocked');
      assert.strictEqual((res.output as any).terminationBehavior, 'terminate');
      assert.ok((res.output as any).injectSteps[0].errorMessage.userMessage.includes('mapped from configured "ask"'));
    });

    it('blocks oversized/truncated prompt instead of silently allowing incomplete scan', async () => {
      const res = await handleAntigravityHook(
        'PreInvocation',
        { cwd: workspaceDir, lastUserInput: 'safe text '.repeat(500) },
        makeLoadedPolicy((p) => {
          p.agentPolicy.maxPayloadBytes = 1024;
        })
      );

      assert.strictEqual(res.outcome, 'incomplete');
      assert.strictEqual((res.output as any).terminationBehavior, 'terminate');
      assert.ok((res.output as any).injectSteps[0].errorMessage.userMessage.includes('incomplete'));
    });
  });

  describe('PreToolUse Fixture Contract (Active Tools, Paths & Shells)', () => {
    it('denies active `read_file` targeting workspace .env and external ~/.ssh/id_rsa', async () => {
      const envRes = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          hookEventName: 'PreToolUse',
          toolCall: { id: 't1', name: 'read_file', args: { Path: path.join(workspaceDir, '.env') } },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual(envRes.outcome, 'blocked');
      assert.strictEqual((envRes.output as any).decision, 'deny');

      const sshRes = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          hookEventName: 'PreToolUse',
          toolCall: { id: 't2', name: 'read_file', args: { Path: '~/.ssh/id_rsa' } },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual(sshRes.outcome, 'blocked');
      assert.strictEqual((sshRes.output as any).decision, 'deny');
    });

    it('denies workspace symlink escaping boundary and fake .env.example symlink', async () => {
      const realEnv = path.join(workspaceDir, '.env');
      fs.writeFileSync(realEnv, 'DB_PASS=secret123');
      const fakeExample = path.join(workspaceDir, '.env.example');
      fs.symlinkSync(realEnv, fakeExample);

      const res = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          toolCall: { id: 't3', name: 'read_file', args: { Path: fakeExample } },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual(res.outcome, 'blocked');
      assert.strictEqual((res.output as any).decision, 'deny');
    });

    it('allows clean .env.example, denies .env.example with real secret, and asks on oversized .env.example', async () => {
      const sampleFile = path.join(workspaceDir, '.env.example');
      fs.writeFileSync(sampleFile, 'API_KEY=your-api-key\n');

      const cleanRes = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          toolCall: { id: 't4', name: 'read_file', args: { Path: sampleFile } },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual(cleanRes.outcome, 'allow');
      assert.strictEqual((cleanRes.output as any).decision, 'allow');

      // Real secret inside .env.example must STILL be caught & denied
      const aws = buildAwsKey();
      fs.writeFileSync(sampleFile, `AWS_ACCESS_KEY_ID=${aws}\n`);
      const leakedRes = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          toolCall: { id: 't5', name: 'read_file', args: { Path: sampleFile } },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual(leakedRes.outcome, 'blocked');
      assert.strictEqual((leakedRes.output as any).decision, 'deny');

      // Oversized .env.example must return 'ask' (incomplete), never 'allow'
      fs.writeFileSync(sampleFile, '# comment line\n'.repeat(200));
      const oversizedRes = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          toolCall: { id: 't6', name: 'read_file', args: { Path: sampleFile } },
        },
        makeLoadedPolicy((p) => {
          p.agentPolicy.maxPayloadBytes = 1024;
        })
      );
      assert.strictEqual(oversizedRes.outcome, 'incomplete');
      assert.strictEqual((oversizedRes.output as any).decision, 'ask');
    });

    it('blocks secrets inside write_file, edit_file, and MCP tool args', async () => {
      const gh = buildGhToken();
      const writeRes = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          toolCall: {
            id: 't7',
            name: 'write_file',
            args: { Path: path.join(workspaceDir, 'cfg.ts'), Content: `export const k = "${gh}";` },
          },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual((writeRes.output as any).decision, 'deny');

      const mcpRes = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          toolCall: {
            id: 't8',
            name: 'mcp_github_create_issue',
            args: { title: 'Debug', body: `Token: ${gh}` },
          },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual((mcpRes.output as any).decision, 'deny');
    });

    it('blocks run_command sensitive file reads (including sh -c) and env dumps while allowing normal commands', async () => {
      const cleanCmd = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          toolCall: { id: 'c1', name: 'run_command', args: { CommandLine: 'npm test' } },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual((cleanCmd.output as any).decision, 'allow');

      const catEnv = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          toolCall: { id: 'c2', name: 'run_command', args: { CommandLine: 'sh -c "cat .env"' } },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual((catEnv.output as any).decision, 'deny');

      const dumpEnv = await handleAntigravityHook(
        'PreToolUse',
        {
          cwd: workspaceDir,
          workspacePaths: [workspaceDir],
          toolCall: { id: 'c3', name: 'run_command', args: { CommandLine: 'printenv' } },
        },
        makeLoadedPolicy()
      );
      assert.strictEqual((dumpEnv.output as any).decision, 'deny');
    });
  });

  describe('PostToolUse Fixture Contract (`result` + `overwriteResult`)', () => {
    it('leaves clean results unchanged (`{}`) and replaces secret-bearing results via `overwriteResult`', async () => {
      const cleanRes = await handleAntigravityHook(
        'PostToolUse',
        {
          cwd: workspaceDir,
          toolCall: { id: 'p1', name: 'run_command', args: { CommandLine: 'npm test' } },
          stepIdx: 1,
          result: '177 passing (2s)',
        },
        makeLoadedPolicy()
      );
      assert.deepStrictEqual(cleanRes.output, {});

      const gh = buildGhToken();
      const dirtyRes = await handleAntigravityHook(
        'PostToolUse',
        {
          cwd: workspaceDir,
          toolCall: { id: 'p2', name: 'run_command', args: { CommandLine: 'cat log.txt' } },
          stepIdx: 2,
          result: `Server started\nTOKEN=${gh}\nListening on 8080`,
        },
        makeLoadedPolicy()
      );
      assert.strictEqual(dirtyRes.outcome, 'redacted');
      const redacted = (dirtyRes.output as any).overwriteResult;
      assert.ok(typeof redacted === 'string');
      assert.ok(!redacted.includes(gh));
      assert.ok(redacted.includes('Server started'));
      assert.ok(redacted.includes('Listening on 8080'));
      assert.ok(redacted.includes('[REDACTED by Leak Shield:'));
    });

    it('withholds ENTIRE PostToolUse output on oversized payload and on regex timeout', async function () {
      this.timeout(10000);
      const aws = buildAwsKey('POST');
      const full = `SAFE_PREFIX_MARKER\naws=${aws}\n` + 'log-line\n'.repeat(200);
      const resTrunc = await handleAntigravityHook(
        'PostToolUse',
        {
          cwd: workspaceDir,
          toolCall: { id: 'p3', name: 'read_file', args: { Path: 'big.log' } },
          result: full,
        },
        makeLoadedPolicy((p) => {
          p.agentPolicy.maxPayloadBytes = 1024;
        })
      );
      assert.strictEqual(resTrunc.outcome, 'incomplete');
      const outTrunc = (resTrunc.output as any).overwriteResult;
      assert.ok(!outTrunc.includes('SAFE_PREFIX_MARKER'));
      assert.ok(!outTrunc.includes(aws));
      assert.ok(outTrunc.includes('entire result withheld'));

      // Timeout path: simulate slow custom regex with short customRegexTimeoutMs
      const slowPattern = '(?=a+a+a+b)a+';
      const resTimeout = await handleAntigravityHook(
        'PostToolUse',
        {
          cwd: workspaceDir,
          toolCall: { id: 'p4', name: 'read_file', args: { Path: 'a.txt' } },
          result: `aws=${aws}\n` + 'a'.repeat(40000),
        },
        makeLoadedPolicy((p) => {
          p.agentPolicy.customRegexTimeoutMs = 5;
          p.scanner.customPatterns = [{ id: 'slow', name: 'Slow', regex: slowPattern }];
        })
      );
      assert.strictEqual(resTimeout.outcome, 'incomplete');
      const outTime = (resTimeout.output as any).overwriteResult;
      assert.ok(!outTime.includes(aws));
      assert.ok(outTime.includes('timed out'));
    });

    it('withholds ENTIRE PostToolUse result when secrets cross the 512 KB maxPayloadBytes boundary (built-in and custom-pattern)', async function () {
      this.timeout(15000);
      const maxBytes = 512 * 1024;

      // 1. Built-in GitHub token crossing the 524,288-byte boundary (starts 6 bytes before, ends 34 bytes after)
      const gh = buildGhToken();
      const builtInHeader = 'BUILTIN_PREFIX_TEXT\n';
      const builtInPad = 'B'.repeat(maxBytes - builtInHeader.length - 6);
      const builtInPayload = `${builtInHeader}${builtInPad}${gh}\nAFTER_BOUNDARY`;

      const builtInRes = await handleAntigravityHook(
        'PostToolUse',
        {
          cwd: workspaceDir,
          toolCall: { id: 'p5', name: 'read_file', args: { Path: 'large.log' } },
          result: builtInPayload,
        },
        makeLoadedPolicy()
      );
      assert.strictEqual(builtInRes.outcome, 'incomplete');
      const builtInOut = (builtInRes.output as any).overwriteResult as string;
      assert.ok(typeof builtInOut === 'string');
      assert.ok(!builtInOut.includes('BUILTIN_PREFIX_TEXT'));
      assert.ok(!builtInOut.includes('ghp_1111'));
      assert.ok(!builtInOut.includes(gh));
      assert.ok(builtInOut.includes(`maxPayloadBytes (${maxBytes} bytes)`));
      assert.ok(builtInOut.includes('entire result withheld'));

      // 2. Custom-pattern token crossing the 524,288-byte boundary
      const customSecret = ['corp', 'live', '1234567890abcdefghij'].join('_');
      const customHeader = 'CUSTOM_PREFIX_TEXT\n';
      const customPad = 'C'.repeat(maxBytes - customHeader.length - 8);
      const customPayload = `${customHeader}${customPad}${customSecret}\nAFTER_BOUNDARY`;

      const customRes = await handleAntigravityHook(
        'PostToolUse',
        {
          cwd: workspaceDir,
          toolCall: { id: 'p6', name: 'read_file', args: { Path: 'custom-large.log' } },
          result: customPayload,
        },
        makeLoadedPolicy((p) => {
          p.scanner.customPatterns = [
            { id: 'corp', name: 'Corp Token', regex: 'corp_live_[0-9a-zA-Z]{20}', confidence: 'high' },
          ];
        })
      );
      assert.strictEqual(customRes.outcome, 'incomplete');
      const customOut = (customRes.output as any).overwriteResult as string;
      assert.ok(typeof customOut === 'string');
      assert.ok(!customOut.includes('CUSTOM_PREFIX_TEXT'));
      assert.ok(!customOut.includes('corp_live_'));
      assert.ok(!customOut.includes(customSecret));
      assert.ok(customOut.includes('entire result withheld'));
    });

    it('fails open on corrupt policy with unverified outcome & warnings', async () => {
      const invalidLoad: PolicyLoadResult = {
        policy: createDefaultPolicy(),
        source: 'default-fallback',
        valid: false,
        errors: ['Invalid JSON'],
        warnings: [],
        regexIssues: [],
      };
      const res = await handleAntigravityHook(
        'PreToolUse',
        { toolCall: { name: 'read_file', args: { Path: 'foo.ts' } } },
        invalidLoad
      );
      assert.strictEqual(res.outcome, 'unverified');
      assert.strictEqual((res.output as any).decision, 'allow');
      assert.ok(res.warnings.some((w) => w.includes('unverified')));
    });
  });

  describe('Policy Action Matrix (allow / ask / deny across all events)', () => {
    it('covers allow, ask (conservative terminate), and deny for PreInvocation prompts', async () => {
      const aws = buildAwsKey('MAT1');

      const allowRes = await handleAntigravityHook(
        'PreInvocation',
        { cwd: workspaceDir, lastUserInput: `prompt with ${aws}` },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.prompt = 'allow';
        })
      );
      assert.deepStrictEqual(allowRes.output, {});
      assert.strictEqual(allowRes.outcome, 'allow');

      const askRes = await handleAntigravityHook(
        'PreInvocation',
        { cwd: workspaceDir, lastUserInput: `prompt with ${aws}` },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.prompt = 'ask';
        })
      );
      assert.strictEqual((askRes.output as any).terminationBehavior, 'terminate');
      assert.strictEqual(askRes.outcome, 'blocked');
      assert.ok(
        (askRes.output as any).injectSteps[0].errorMessage.userMessage.includes('mapped from configured "ask"')
      );

      const denyRes = await handleAntigravityHook(
        'PreInvocation',
        { cwd: workspaceDir, lastUserInput: `prompt with ${aws}` },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.prompt = 'deny';
        })
      );
      assert.strictEqual((denyRes.output as any).terminationBehavior, 'terminate');
      assert.strictEqual(denyRes.outcome, 'blocked');
    });

    it('covers allow, ask (maps to force_ask prompt), and deny for PreToolUse fileRead and toolArgs', async () => {
      const envFile = path.join(workspaceDir, '.env');
      const gh = buildGhToken();

      // fileRead: allow / ask / deny on sensitive path
      const readAllow = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, workspacePaths: [workspaceDir], toolCall: { name: 'read_file', args: { Path: envFile } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.fileRead = 'allow';
        })
      );
      assert.strictEqual((readAllow.output as any).decision, 'allow');
      assert.strictEqual(readAllow.outcome, 'allow');

      const readAsk = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, workspacePaths: [workspaceDir], toolCall: { name: 'read_file', args: { Path: envFile } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.fileRead = 'ask';
        })
      );
      assert.strictEqual((readAsk.output as any).decision, 'force_ask');
      assert.strictEqual(readAsk.outcome, 'asked');

      const readDeny = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, workspacePaths: [workspaceDir], toolCall: { name: 'read_file', args: { Path: envFile } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.fileRead = 'deny';
        })
      );
      assert.strictEqual((readDeny.output as any).decision, 'deny');
      assert.strictEqual(readDeny.outcome, 'blocked');

      // Immutable symlink-escape invariant remains denied even when fileRead is 'allow'
      const escapedLink = path.join(workspaceDir, 'escape-link.txt');
      const outsideSecret = path.join(outsideDir, 'secret.txt');
      fs.writeFileSync(outsideSecret, 'TOP_SECRET=1');
      fs.symlinkSync(outsideSecret, escapedLink);
      const escapeRes = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, workspacePaths: [workspaceDir], toolCall: { name: 'read_file', args: { Path: escapedLink } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.fileRead = 'allow';
        })
      );
      assert.strictEqual((escapeRes.output as any).decision, 'deny');
      assert.strictEqual(escapeRes.outcome, 'blocked');

      // toolArgs: allow / ask / deny on MCP/write args and run_command env dump
      const argsAllow = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, toolCall: { name: 'write_file', args: { Path: 'a.ts', Content: `t="${gh}"` } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.toolArgs = 'allow';
        })
      );
      assert.strictEqual((argsAllow.output as any).decision, 'allow');

      const argsAsk = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, toolCall: { name: 'write_file', args: { Path: 'a.ts', Content: `t="${gh}"` } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.toolArgs = 'ask';
        })
      );
      assert.strictEqual((argsAsk.output as any).decision, 'force_ask');
      assert.strictEqual(argsAsk.outcome, 'asked');

      const cmdEnvAsk = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, workspacePaths: [workspaceDir], toolCall: { name: 'run_command', args: { CommandLine: 'printenv' } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.toolArgs = 'ask';
        })
      );
      assert.strictEqual((cmdEnvAsk.output as any).decision, 'force_ask');
      assert.strictEqual(cmdEnvAsk.outcome, 'asked');

      const cmdCatAsk = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, workspacePaths: [workspaceDir], toolCall: { name: 'run_command', args: { CommandLine: 'cat .env' } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.fileRead = 'ask';
        })
      );
      assert.strictEqual((cmdCatAsk.output as any).decision, 'force_ask');
      assert.strictEqual(cmdCatAsk.outcome, 'asked');

      const argsDeny = await handleAntigravityHook(
        'PreToolUse',
        { cwd: workspaceDir, toolCall: { name: 'write_file', args: { Path: 'a.ts', Content: `t="${gh}"` } } },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.toolArgs = 'deny';
        })
      );
      assert.strictEqual((argsDeny.output as any).decision, 'deny');
      assert.strictEqual(argsDeny.outcome, 'blocked');
    });

    it('covers allow, ask (conservatively enforces overwriteResult), and deny for PostToolUse toolOutput', async () => {
      const gh = buildGhToken();

      const outAllow = await handleAntigravityHook(
        'PostToolUse',
        { cwd: workspaceDir, toolCall: { name: 'read_file' }, result: `TOKEN=${gh}` },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.toolOutput = 'allow';
        })
      );
      assert.deepStrictEqual(outAllow.output, {});
      assert.strictEqual(outAllow.outcome, 'allow');

      // Configured 'ask' has no PostToolUse approval prompt; never treats finding as clean
      const outAsk = await handleAntigravityHook(
        'PostToolUse',
        { cwd: workspaceDir, toolCall: { name: 'read_file' }, result: `TOKEN=${gh}` },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.toolOutput = 'ask';
        })
      );
      assert.strictEqual(outAsk.outcome, 'redacted');
      assert.ok(typeof (outAsk.output as any).overwriteResult === 'string');
      assert.ok(!(outAsk.output as any).overwriteResult.includes(gh));
      assert.ok(outAsk.warnings.some((w) => w.includes('no interactive approval gate')));

      // Clean output with 'ask' emits no false warning and leaves {} intact
      const cleanAsk = await handleAntigravityHook(
        'PostToolUse',
        { cwd: workspaceDir, toolCall: { name: 'read_file' }, result: 'all tests green' },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.toolOutput = 'ask';
        })
      );
      assert.deepStrictEqual(cleanAsk.output, {});
      assert.strictEqual(cleanAsk.outcome, 'allow');
      assert.strictEqual(cleanAsk.warnings.length, 0);

      const outDeny = await handleAntigravityHook(
        'PostToolUse',
        { cwd: workspaceDir, toolCall: { name: 'read_file' }, result: `TOKEN=${gh}` },
        makeLoadedPolicy((p) => {
          p.agentPolicy.events.toolOutput = 'deny';
        })
      );
      assert.strictEqual(outDeny.outcome, 'redacted');
      assert.ok(!(outDeny.output as any).overwriteResult.includes(gh));
    });
  });

  describe('Spawned CLI Execution (`tsx bridgeCli.ts` + Production Bundle `dist/agentBridge.js`)', () => {
    it('passes --health report cleanly and detects Node >=20 requirement', () => {
      const store = new PolicyStore(policyPath);
      store.writePolicyAtomic(createDefaultPolicy());
      const report = buildHealthReport(policyPath);
      assert.strictEqual(report.nodeMajor >= 20, report.nodeCompatible);
      assert.strictEqual(report.workerFound, true);
      assert.strictEqual(report.policyValid, true);
    });

    it('handles spawned stdio JSON for PreInvocation, PreToolUse, PostToolUse (customPattern), invalid JSON, and concurrent calls', async function () {
      this.timeout(15000);

      // Build or locate production bundle in dist/agentBridge.js (verify both tsx & compiled bundle)
      const distBridge = path.resolve(__dirname, '../../dist/agentBridge.js');
      const distWorker = path.resolve(__dirname, '../../dist/regexWorker.js');
      if (!fs.existsSync(distBridge) || !fs.existsSync(distWorker)) {
        const buildRes = spawnSync(process.execPath, [path.resolve(__dirname, '../../esbuild.js'), '--production'], {
          encoding: 'utf8',
        });
        assert.strictEqual(buildRes.status, 0, buildRes.stderr);
      }

      // Copy into path containing spaces to prove space-safe execution
      const spacedBin = path.join(tmpDir, 'spaced bin');
      fs.mkdirSync(spacedBin, { recursive: true });
      const bridgeCopy = path.join(spacedBin, 'agentBridge.js');
      fs.copyFileSync(distBridge, bridgeCopy);
      fs.copyFileSync(distWorker, path.join(spacedBin, 'regexWorker.js'));

      const store = new PolicyStore(policyPath);
      const pol = createDefaultPolicy();
      pol.scanner.customPatterns = [
        { id: 'corp', name: 'Corp Token', regex: 'corp_live_[0-9a-zA-Z]{20}', confidence: 'high' },
      ];
      store.writePolicyAtomic(pol);

      // 1. --health probe on production bundle
      const healthProc = spawnSync(process.execPath, [bridgeCopy, '--health', '--policy', policyPath], {
        encoding: 'utf8',
      });
      assert.strictEqual(healthProc.status, 0, healthProc.stderr);
      const healthJson = JSON.parse(healthProc.stdout);
      assert.strictEqual(healthJson.ok, true);
      assert.strictEqual(healthJson.workerFound, true);

      // 2. PostToolUse customPattern redaction via static eval:false worker in production bundle
      const customSecret = ['corp', 'live', '1234567890abcdefghij'].join('_');
      const postProc = spawnSync(
        process.execPath,
        [bridgeCopy, '--adapter', 'antigravity', '--event', 'PostToolUse', '--policy', policyPath],
        {
          input: JSON.stringify({
            cwd: workspaceDir,
            toolCall: { name: 'run_command', args: { CommandLine: 'cat out' } },
            result: `Output:\ntok=${customSecret}\ndone`,
          }),
          encoding: 'utf8',
        }
      );
      assert.strictEqual(postProc.status, 0);
      const postOut = JSON.parse(postProc.stdout);
      assert.ok(postOut.overwriteResult.includes('[REDACTED by Leak Shield: Corp Token'));
      assert.ok(!postOut.overwriteResult.includes(customSecret));
      assert.ok(!postProc.stderr.includes(customSecret));

      // 3. Invalid stdin JSON -> pure fail-open stdout JSON + stderr warning, exit 0
      const invalidProc = spawnSync(
        process.execPath,
        [bridgeCopy, '--adapter', 'antigravity', '--event', 'PreToolUse', '--policy', policyPath],
        {
          input: '{not-valid-json',
          encoding: 'utf8',
        }
      );
      assert.strictEqual(invalidProc.status, 0);
      assert.deepStrictEqual(JSON.parse(invalidProc.stdout), { decision: 'allow' });
      assert.ok(invalidProc.stderr.includes('invalid stdin JSON'));

      // 4. 20 concurrent parallel invocations (stateless, zero race conditions)
      const aws = buildAwsKey('CONC');
      const parallelStdinCalls = Array.from({ length: 20 }, (_, idx) => {
        return new Promise<void>((resolve, reject) => {
          const child = spawn(process.execPath, [
            bridgeCopy,
            '--adapter',
            'antigravity',
            '--event',
            'PreInvocation',
            '--policy',
            policyPath,
          ]);
          let stdout = '';
          child.stdout.on('data', (d: Buffer) => {
            stdout += d.toString('utf8');
          });
          child.on('close', (code: number) => {
            try {
              assert.strictEqual(code, 0);
              const parsed = JSON.parse(stdout);
              assert.strictEqual(parsed.terminationBehavior, 'terminate');
              resolve();
            } catch (e) {
              reject(e);
            }
          });
          child.on('error', reject);
          child.stdin.write(JSON.stringify({ lastUserInput: `call ${idx} key=${aws}` }));
          child.stdin.end();
        });
      });
      await Promise.all(parallelStdinCalls);

      // 5. Stdin exceeding 4 MB reader limit for ALL three events -> single conservative valid JSON line, exit 0, zero raw-secret leak
      const hugeSecret = buildStripeToken();
      const overFourMbPayload = JSON.stringify({
        lastUserInput: `${hugeSecret} ${'X'.repeat(4 * 1024 * 1024 + 4096)}`,
        toolCall: { name: 'write_file', args: { Content: hugeSecret } },
        result: `${hugeSecret} ${'Y'.repeat(4 * 1024 * 1024 + 4096)}`,
      });
      assert.ok(Buffer.byteLength(overFourMbPayload, 'utf8') > 4 * 1024 * 1024);

      const preInvHuge = spawnSync(
        process.execPath,
        [bridgeCopy, '--adapter', 'antigravity', '--event', 'PreInvocation', '--policy', policyPath],
        { input: overFourMbPayload, encoding: 'utf8' }
      );
      assert.strictEqual(preInvHuge.status, 0);
      assert.strictEqual(preInvHuge.stdout.trim().split('\n').length, 1);
      const preInvJson = JSON.parse(preInvHuge.stdout);
      assert.strictEqual(preInvJson.terminationBehavior, 'terminate');
      assert.ok(preInvJson.injectSteps[0].errorMessage.userMessage.includes('safety limit'));
      assert.ok(!preInvHuge.stdout.includes(hugeSecret));
      assert.ok(!preInvHuge.stderr.includes(hugeSecret));

      const preToolHuge = spawnSync(
        process.execPath,
        [bridgeCopy, '--adapter', 'antigravity', '--event', 'PreToolUse', '--policy', policyPath],
        { input: overFourMbPayload, encoding: 'utf8' }
      );
      assert.strictEqual(preToolHuge.status, 0);
      assert.strictEqual(preToolHuge.stdout.trim().split('\n').length, 1);
      const preToolJson = JSON.parse(preToolHuge.stdout);
      assert.strictEqual(preToolJson.decision, 'deny');
      assert.ok(preToolJson.reason.includes('safety limit'));
      assert.ok(!preToolHuge.stdout.includes(hugeSecret));
      assert.ok(!preToolHuge.stderr.includes(hugeSecret));

      const postToolHuge = spawnSync(
        process.execPath,
        [bridgeCopy, '--adapter', 'antigravity', '--event', 'PostToolUse', '--policy', policyPath],
        { input: overFourMbPayload, encoding: 'utf8' }
      );
      assert.strictEqual(postToolHuge.status, 0);
      assert.strictEqual(postToolHuge.stdout.trim().split('\n').length, 1);
      const postToolJson = JSON.parse(postToolHuge.stdout);
      assert.strictEqual(
        postToolJson.overwriteResult,
        '[Leak Shield: output withheld because hook payload exceeded the safety limit]'
      );
      assert.ok(!postToolHuge.stdout.includes(hugeSecret));
      assert.ok(!postToolHuge.stderr.includes(hugeSecret));
    });

    it('handles exact 4 MB - 1, 4 MB, and 4 MB + 1 stdin boundaries and split multi-byte UTF-8 chunks', async function () {
      this.timeout(20000);
      const distBridge = path.resolve(__dirname, '../../dist/agentBridge.js');
      const distWorker = path.resolve(__dirname, '../../dist/regexWorker.js');
      const isolatedBin = path.join(tmpDir, 'boundary-bin');
      fs.mkdirSync(isolatedBin, { recursive: true });
      const bridgeCopy = path.join(isolatedBin, 'agentBridge.js');
      fs.copyFileSync(distBridge, bridgeCopy);
      fs.copyFileSync(distWorker, path.join(isolatedBin, 'regexWorker.js'));

      const store = new PolicyStore(policyPath);
      store.writePolicyAtomic(createDefaultPolicy());

      const MAX_STDIN = 4 * 1024 * 1024;
      const runStreamed = (buf: Buffer, splitAtByte: number, event: string) =>
        new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
          const child = spawn(process.execPath, [
            bridgeCopy,
            '--adapter',
            'antigravity',
            '--event',
            event,
            '--policy',
            policyPath,
          ]);
          let stdout = '';
          let stderr = '';
          child.stdin.on('error', () => {
            // Child intentionally destroys stdin when > 4 MB
          });
          child.stdout.on('data', (d: Buffer) => {
            stdout += d.toString('utf8');
          });
          child.stderr.on('data', (d: Buffer) => {
            stderr += d.toString('utf8');
          });
          child.on('error', reject);
          child.on('close', (code) => resolve({ code, stdout, stderr }));

          // Write small prefix first so the 4-byte emoji is split across chunks
          child.stdin.write(buf.subarray(0, splitAtByte));
          const chunkSize = 65536;
          for (let off = splitAtByte; off < buf.length; off += chunkSize) {
            if (child.stdin.destroyed) {
              break;
            }
            child.stdin.write(buf.subarray(off, Math.min(off + chunkSize, buf.length)));
          }
          if (!child.stdin.destroyed) {
            child.stdin.end();
          }
        });

      const makeExactPayload = (exactBytes: number, secret = ''): { buf: Buffer; splitOffset: number } => {
        const prefix = '{"lastUserInput":"🔐 clean","extra":"';
        const suffix = secret ? `_${secret}"}` : '"}';
        const prefixBytes = Buffer.byteLength(prefix, 'utf8');
        const suffixBytes = Buffer.byteLength(suffix, 'utf8');
        const padLen = exactBytes - prefixBytes - suffixBytes;
        assert.ok(padLen >= 0);
        const fullStr = `${prefix}${'A'.repeat(padLen)}${suffix}`;
        const buf = Buffer.from(fullStr, 'utf8');
        assert.strictEqual(buf.length, exactBytes);
        // Split right inside the 4-byte 🔐 character (at '{"lastUserInput":"' + 2 bytes)
        const splitOffset = Buffer.byteLength('{"lastUserInput":"', 'utf8') + 2;
        return { buf, splitOffset };
      };

      // 4 MB - 1 and exact 4 MB must parse cleanly (UTF-8 emoji intact) and NOT trigger stdin limit
      for (const size of [MAX_STDIN - 1, MAX_STDIN]) {
        const { buf, splitOffset } = makeExactPayload(size);
        const res = await runStreamed(buf, splitOffset, 'PreInvocation');
        assert.strictEqual(res.code, 0, res.stderr);
        assert.strictEqual(res.stdout.trim().split('\n').length, 1);
        assert.deepStrictEqual(JSON.parse(res.stdout), {});
        assert.ok(!res.stderr.includes('invalid stdin JSON'));
      }

      // 4 MB + 1 must immediately trigger conservative oversizedPayloadOutput without raw secret leak
      const gh = buildGhToken();
      const over = makeExactPayload(MAX_STDIN + 1, gh);
      const resOver = await runStreamed(over.buf, over.splitOffset, 'PreToolUse');
      assert.strictEqual(resOver.code, 0);
      assert.strictEqual(resOver.stdout.trim().split('\n').length, 1);
      const parsedOver = JSON.parse(resOver.stdout);
      assert.strictEqual(parsedOver.decision, 'deny');
      assert.ok(parsedOver.reason.includes('safety limit'));
      assert.ok(!resOver.stdout.includes(gh));
      assert.ok(!resOver.stderr.includes(gh));
    });

    it('handles missing regexWorker.js and corrupted policy.json deterministically without crashes', () => {
      const distBridge = path.resolve(__dirname, '../../dist/agentBridge.js');
      const noWorkerDir = path.join(tmpDir, 'no-worker-bin');
      fs.mkdirSync(noWorkerDir, { recursive: true });
      const bridgeOnly = path.join(noWorkerDir, 'agentBridge.js');
      fs.copyFileSync(distBridge, bridgeOnly);

      const store = new PolicyStore(policyPath);
      const pol = createDefaultPolicy();
      pol.scanner.customPatterns = [
        { id: 'corp', name: 'Corp', regex: 'corp_live_[0-9]{12}', confidence: 'high' },
      ];
      store.writePolicyAtomic(pol);

      // 1. Missing worker -> --health fails cleanly (exit 1, workerFound: false)
      const healthMissing = spawnSync(process.execPath, [bridgeOnly, '--health', '--policy', policyPath], {
        encoding: 'utf8',
      });
      assert.strictEqual(healthMissing.status, 1);
      const healthJson = JSON.parse(healthMissing.stdout);
      assert.strictEqual(healthJson.ok, false);
      assert.strictEqual(healthJson.workerFound, false);

      // 2. Missing worker during custom-pattern PostToolUse -> emits single valid JSON + unverified warning, exit 0
      const customSecret = ['corp', 'live', '123456789012'].join('_');
      const postMissing = spawnSync(
        process.execPath,
        [bridgeOnly, '--adapter', 'antigravity', '--event', 'PostToolUse', '--policy', policyPath],
        {
          input: JSON.stringify({
            cwd: workspaceDir,
            toolCall: { name: 'read_file' },
            result: `val=${customSecret}`,
          }),
          encoding: 'utf8',
        }
      );
      assert.strictEqual(postMissing.status, 0);
      assert.strictEqual(postMissing.stdout.trim().split('\n').length, 1);
      assert.ok(postMissing.stderr.toLowerCase().includes('worker'));
      assert.ok(!postMissing.stderr.includes(customSecret));

      // 3. Corrupted policy.json -> --health fails (policyValid: false) & hook fails open safely with warning
      fs.writeFileSync(policyPath, '{ corrupt json !!!', 'utf8');
      const healthCorrupt = spawnSync(process.execPath, [bridgeOnly, '--health', '--policy', policyPath], {
        encoding: 'utf8',
      });
      assert.strictEqual(healthCorrupt.status, 1);
      assert.strictEqual(JSON.parse(healthCorrupt.stdout).policyValid, false);

      const corruptPreTool = spawnSync(
        process.execPath,
        [bridgeOnly, '--adapter', 'antigravity', '--event', 'PreToolUse', '--policy', policyPath],
        {
          input: JSON.stringify({ cwd: workspaceDir, toolCall: { name: 'read_file', args: { Path: 'a.ts' } } }),
          encoding: 'utf8',
        }
      );
      assert.strictEqual(corruptPreTool.status, 0);
      assert.deepStrictEqual(JSON.parse(corruptPreTool.stdout), { decision: 'allow' });
      assert.ok(corruptPreTool.stderr.toLowerCase().includes('unverified'));
    });

    it('executes 30 bounded-parallel Agent Bridge processes (pool size 5) with zero leaks or secret disclosure', async function () {
      this.timeout(30000);
      const distBridge = path.resolve(__dirname, '../../dist/agentBridge.js');
      const distWorker = path.resolve(__dirname, '../../dist/regexWorker.js');
      const poolBin = path.join(tmpDir, 'pool-bin');
      fs.mkdirSync(poolBin, { recursive: true });
      const bridgeCopy = path.join(poolBin, 'agentBridge.js');
      fs.copyFileSync(distBridge, bridgeCopy);
      fs.copyFileSync(distWorker, path.join(poolBin, 'regexWorker.js'));

      const store = new PolicyStore(policyPath);
      const pol = createDefaultPolicy();
      pol.scanner.customPatterns = [
        { id: 'poolcust', name: 'Pool Custom', regex: 'pool_tok_[a-z0-9]{16}', confidence: 'high' },
      ];
      store.writePolicyAtomic(pol);

      const aws = buildAwsKey('POOL');
      const cust = ['pool', 'tok', 'abcd1234efgh5678'].join('_');
      const activePids = new Set<number>();

      const runOne = (idx: number) =>
        new Promise<void>((resolve, reject) => {
          const mode = idx % 3;
          const event = mode === 0 ? 'PreInvocation' : mode === 1 ? 'PreToolUse' : 'PostToolUse';
          const payload =
            mode === 0
              ? { lastUserInput: `parallel prompt ${idx} key=${aws}` }
              : mode === 1
                ? { cwd: workspaceDir, toolCall: { name: 'write_file', args: { Path: 'a.ts', Content: `const k="${aws}";` } } }
                : { cwd: workspaceDir, toolCall: { name: 'run_command' }, result: `OUT=${cust}` };

          const child = spawn(process.execPath, [
            bridgeCopy,
            '--adapter',
            'antigravity',
            '--event',
            event,
            '--policy',
            policyPath,
          ]);
          if (child.pid) {
            activePids.add(child.pid);
          }
          let stdout = '';
          let stderr = '';
          child.stdout.on('data', (d: Buffer) => {
            stdout += d.toString('utf8');
          });
          child.stderr.on('data', (d: Buffer) => {
            stderr += d.toString('utf8');
          });
          child.on('error', (err) => {
            if (child.pid) activePids.delete(child.pid);
            reject(err);
          });
          child.on('close', (code) => {
            if (child.pid) activePids.delete(child.pid);
            try {
              assert.strictEqual(code, 0, stderr);
              assert.strictEqual(stdout.trim().split('\n').length, 1);
              assert.ok(!stdout.includes(aws));
              assert.ok(!stdout.includes(cust));
              assert.ok(!stderr.includes(aws));
              assert.ok(!stderr.includes(cust));
              const parsed = JSON.parse(stdout);
              if (mode === 0) {
                assert.strictEqual(parsed.terminationBehavior, 'terminate');
              } else if (mode === 1) {
                assert.strictEqual(parsed.decision, 'deny');
              } else {
                assert.ok(parsed.overwriteResult.includes('[REDACTED by Leak Shield: Pool Custom'));
              }
              resolve();
            } catch (err) {
              reject(err);
            }
          });
          child.stdin.end(JSON.stringify(payload));
        });

      const total = 30;
      const concurrency = 5;
      let nextIdx = 0;
      const worker = async () => {
        while (nextIdx < total) {
          const current = nextIdx++;
          await runOne(current);
        }
      };
      await Promise.all(Array.from({ length: concurrency }, () => worker()));
      assert.strictEqual(activePids.size, 0, 'Expected zero active/orphan bridge child processes');
    });
  });

  describe('Adversarial Multi-Size Scaling Across All 7 Built-in Detectors', () => {
    it('maintains bounded near-linear runtime at 64 KB, 256 KB, and 512 KB without ReDoS blowup', function () {
      this.timeout(15000);
      const detectors = createDefaultDetectors(3.2, [], []);
      assert.strictEqual(detectors.length, 7);

      const nearMissUnitById: Record<string, string> = {
        aws: 'AKIA_MISS A3T0_SHORT env="AKIA12345" prefix="ASIA12" line=1\n',
        github: 'ghp_short github_pat_incomplete gho_12345 ghu_abc ghs_xyz\n',
        'private-key': '-----BEGIN RSA PRIVATE KEY----- incomplete_header_no_end\n',
        'well-known-tokens': 'sk_test_short xoxb-short AIzaShort hf_short npm_short\n',
        jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.short\n',
        'database-url': 'postgres://user@localhost:5432/db mongodb://user:placeholder@host/db\n',
        'generic-secret': 'const key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "bbbbbbbb";\n',
      };

      const sizes = [64 * 1024, 256 * 1024, 512 * 1024];

      for (const detector of detectors) {
        const unit = nearMissUnitById[detector.id] || 'placeholder_non_secret_line=1\n';
        const timingsMs: number[] = [];

        for (const targetSize of sizes) {
          const repeatCount = Math.ceil(targetSize / unit.length);
          const payload = unit.repeat(repeatCount).slice(0, targetSize);
          const start = performance.now();
          const findings = detector.detect(payload, `adversarial-${detector.id}.ts`);
          const elapsed = performance.now() - start;
          timingsMs.push(elapsed);
          assert.strictEqual(
            findings.length,
            0,
            `Expected 0 false positives on near-miss adversarial input for ${detector.id}`
          );
          assert.ok(
            elapsed < 2000,
            `Detector "${detector.id}" took too long (${elapsed.toFixed(1)}ms) at ${targetSize} bytes`
          );
        }

        // Check scaling sanity between 64 KB and 512 KB (8x size increase must not explode quadratically ~64x)
        const t64 = Math.max(timingsMs[0], 1);
        const t512 = timingsMs[2];
        assert.ok(
          t512 <= Math.max(t64 * 25, t64 + 150),
          `Abnormal scaling for detector "${detector.id}": 64KB=${timingsMs[0].toFixed(1)}ms, 512KB=${t512.toFixed(1)}ms`
        );
      }
    });
  });
});
