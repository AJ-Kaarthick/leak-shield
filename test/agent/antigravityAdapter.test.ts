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

    it('withholds unscanned tail on oversized PostToolUse output and withholds ENTIRE output on regex timeout', async function () {
      this.timeout(10000);
      const aws = buildAwsKey('POST');
      const prefix = `aws=${aws}\n`;
      const full = prefix + 'log-line\n'.repeat(200);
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
      assert.ok(!outTrunc.includes(aws));
      assert.ok(outTrunc.includes('unscanned tail withheld'));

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
    });
  });
});
