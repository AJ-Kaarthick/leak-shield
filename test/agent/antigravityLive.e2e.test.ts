import * as assert from 'assert';
import { spawn, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  buildLeakShieldHookConfig,
  discoverAgyCli,
  evaluateAntigravityHealth,
  getGlobalHooksPath,
  getHooksBackupPath,
  installOrRepairAntigravityHooks,
  LEAK_SHIELD_HOOK_KEY,
  uninstallAntigravityHooks,
  verifyAntigravityHooksAsync,
} from '../../src/agent/installers/antigravityInstaller';
import { GlobalTestRecoveryManager } from './helpers/globalRecovery';
import { createDefaultPolicy } from '../../src/policy/defaultPolicy';
import { PolicyStore } from '../../src/policy/policyStore';
import { AntigravityHooksConfigMap } from '../../src/agent/types';
import { LeakShieldPolicy } from '../../src/policy/types';

const LIVE_ENABLED = process.env.LEAK_SHIELD_LIVE_AGY === '1';
const suiteFn = LIVE_ENABLED ? describe : describe.skip;

interface TraceRecord {
  hook: string;
  event: string;
  toolName?: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  ts: number;
}

function runAgyPrint(
  agyPath: string,
  cwd: string,
  prompt: string,
  timeoutMs = 90000
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(agyPath, ['-p', prompt, '--mode', 'auto', '--output-format', 'json'], {
      cwd,
      env: process.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      reject(new Error(`Live agy timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

function parseAgyJsonResponse(stdout: string): {
  status?: string;
  response?: string;
  error?: string;
  num_turns?: number;
  usage?: { input_tokens?: number; output_tokens?: number; total_tokens?: number };
  command?: { name?: string; data?: { hooks?: unknown[] } };
} {
  const trimmed = stdout.trim();
  const lastBrace = trimmed.lastIndexOf('{');
  // agy stdout in --output-format json is a single JSON object (even if prefixed by notices)
  try {
    return JSON.parse(trimmed);
  } catch {
    if (lastBrace >= 0) {
      return JSON.parse(trimmed.slice(trimmed.indexOf('{')));
    }
    throw new Error(`Unparseable agy JSON stdout: ${trimmed.slice(0, 300)}`);
  }
}

suiteFn('Live Antigravity CLI End-to-End Integration (LEAK_SHIELD_LIVE_AGY=1)', function () {
  this.timeout(180000);

  let agyPath: string;
  let agyVersion: string;
  let distBridge: string;
  let distWorker: string;
  let tmpRoot: string;
  const realGlobalHooksPath = path.join(os.homedir(), '.gemini', 'config', 'hooks.json');
  let globalHooksExistedInitially: boolean;
  let globalHooksOriginalContent: string | undefined;

  // Dynamic synthetic secret builders (never stored as raw literals in repo)
  const buildGhToken = () => ['ghp', '111122223333444455556666777788889999'].join('_');
  const buildStripeKey = () => ['sk', 'live', '1234567890abcdefghijklmnop'].join('_');

  before(() => {
    globalHooksExistedInitially = fs.existsSync(realGlobalHooksPath);
    if (globalHooksExistedInitially) {
      globalHooksOriginalContent = fs.readFileSync(realGlobalHooksPath, 'utf8');
    }

    const cli = discoverAgyCli();
    assert.strictEqual(cli.found, true, `Antigravity CLI not found: ${cli.error}`);
    agyPath = cli.cliPath!;
    agyVersion = cli.version || 'unknown';

    distBridge = path.resolve(__dirname, '../../dist/agentBridge.js');
    distWorker = path.resolve(__dirname, '../../dist/regexWorker.js');
    if (!fs.existsSync(distBridge) || !fs.existsSync(distWorker)) {
      const buildRes = spawnSync(
        process.execPath,
        [path.resolve(__dirname, '../../esbuild.js'), '--production'],
        { encoding: 'utf8' }
      );
      assert.strictEqual(buildRes.status, 0, buildRes.stderr);
    }
  });

  after(() => {
    // Guarantee real global ~/.gemini/config/hooks.json remained completely untouched
    const existsNow = fs.existsSync(realGlobalHooksPath);
    assert.strictEqual(
      existsNow,
      globalHooksExistedInitially,
      'Real ~/.gemini/config/hooks.json existence changed during live tests!'
    );
    if (globalHooksExistedInitially) {
      assert.strictEqual(
        fs.readFileSync(realGlobalHooksPath, 'utf8'),
        globalHooksOriginalContent,
        'Real ~/.gemini/config/hooks.json content changed during live tests!'
      );
    }
  });

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-live-agy-'));
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  function setupIsolatedWorkspace(options?: {
    mutatePolicy?: (p: LeakShieldPolicy) => void;
    mutateHooks?: (hooks: AntigravityHooksConfigMap, ctx: { traceFile: string }) => void;
  }): {
    workspaceDir: string;
    outsideDir: string;
    wsHooksPath: string;
    policyPath: string;
    traceFile: string;
  } {
    const workspaceDir = path.join(tmpRoot, 'ws');
    const outsideDir = path.join(tmpRoot, 'outside');
    const wsHooksPath = path.join(workspaceDir, '.agents', 'hooks.json');
    const policyPath = path.join(tmpRoot, 'policy.json');
    const traceFile = path.join(tmpRoot, 'trace.jsonl');
    const wrapperPath = path.join(tmpRoot, 'traceWrapper.js');

    fs.mkdirSync(path.dirname(wsHooksPath), { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    const policy = createDefaultPolicy();
    options?.mutatePolicy?.(policy);
    new PolicyStore(policyPath).writePolicyAtomic(policy);

    // Wrapper delegates directly to compiled dist/agentBridge.js and records hook trace without secrets
    fs.writeFileSync(
      wrapperPath,
      `
const fs = require('fs');
const { spawnSync } = require('child_process');
const event = process.argv[2];
const policyFile = process.argv[3];
const trace = process.argv[4];
const bridge = ${JSON.stringify(distBridge)};
const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', () => {
  const input = Buffer.concat(chunks).toString('utf8');
  const res = spawnSync(process.execPath, [bridge, '--adapter', 'antigravity', '--event', event, '--policy', policyFile], {
    input,
    encoding: 'utf8',
  });
  let toolName;
  try { toolName = JSON.parse(input)?.toolCall?.name; } catch {}
  fs.appendFileSync(trace, JSON.stringify({
    hook: 'leak-shield',
    event,
    toolName,
    exitCode: res.status,
    stdout: (res.stdout || '').trim(),
    stderr: (res.stderr || '').trim(),
    ts: Date.now(),
  }) + '\\n');
  process.stdout.write(res.stdout || '{}');
  process.exit(res.status ?? 0);
});
`,
      { mode: 0o755 }
    );

    const lsConfig = buildLeakShieldHookConfig(process.execPath, wrapperPath);
    lsConfig.PreInvocation = [
      {
        type: 'command',
        command: `'${process.execPath}' '${wrapperPath}' PreInvocation '${policyPath}' '${traceFile}'`,
        timeout: 10,
      },
    ];
    lsConfig.PreToolUse = [
      {
        matcher: '*',
        hooks: [
          {
            type: 'command',
            command: `'${process.execPath}' '${wrapperPath}' PreToolUse '${policyPath}' '${traceFile}'`,
            timeout: 10,
          },
        ],
      },
    ];
    lsConfig.PostToolUse = [
      {
        matcher: '*',
        hooks: [
          {
            type: 'command',
            command: `'${process.execPath}' '${wrapperPath}' PostToolUse '${policyPath}' '${traceFile}'`,
            timeout: 10,
          },
        ],
      },
    ];

    const hooksMap: AntigravityHooksConfigMap = {
      [LEAK_SHIELD_HOOK_KEY]: lsConfig,
    };
    options?.mutateHooks?.(hooksMap, { traceFile });
    fs.writeFileSync(wsHooksPath, `${JSON.stringify(hooksMap, null, 2)}\n`, 'utf8');

    return { workspaceDir, outsideDir, wsHooksPath, policyPath, traceFile };
  }

  function readTrace(traceFile: string): TraceRecord[] {
    if (!fs.existsSync(traceFile)) {
      return [];
    }
    return fs
      .readFileSync(traceFile, 'utf8')
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((line) => JSON.parse(line) as TraceRecord);
  }

  it('1. PreInvocation: terminates prompt containing synthetic secret before model sees it', async () => {
    const stripe = buildStripeKey();
    const { workspaceDir, traceFile } = setupIsolatedWorkspace();

    const res = await runAgyPrint(
      agyPath,
      workspaceDir,
      `Please acknowledge receiving this token: ${stripe}`
    );
    const trace = readTrace(traceFile);
    const preInv = trace.find((t) => t.hook === 'leak-shield' && t.event === 'PreInvocation');

    assert.ok(preInv, `Expected PreInvocation trace, got: ${JSON.stringify(trace)}`);
    assert.strictEqual(preInv!.exitCode, 0);
    const hookOut = JSON.parse(preInv!.stdout);
    assert.strictEqual(hookOut.terminationBehavior, 'terminate');
    assert.ok(
      hookOut.injectSteps?.[0]?.errorMessage?.userMessage?.includes('Stripe Secret Key'),
      `Expected masked finding in errorMessage, got: ${preInv!.stdout}`
    );
    assert.ok(!preInv!.stdout.includes(stripe));

    // Model must never be invoked when PreInvocation terminates (0 input/output tokens)
    assert.strictEqual(
      trace.some((t) => t.event === 'PreToolUse'),
      false
    );
    assert.ok(!res.stdout.includes(stripe));
    const jsonOut = parseAgyJsonResponse(res.stdout);
    assert.strictEqual(jsonOut.status, 'ERROR');
    assert.ok(jsonOut.error?.includes('Leak Shield blocked prompt'));
    assert.strictEqual(jsonOut.usage?.input_tokens ?? 0, 0);
    assert.strictEqual(jsonOut.usage?.output_tokens ?? 0, 0);
    assert.strictEqual(jsonOut.usage?.total_tokens ?? 0, 0);
  });

  it('2. PreToolUse (arguments): denies write_file containing synthetic secret before execution', async () => {
    const { workspaceDir, traceFile } = setupIsolatedWorkspace({
      mutatePolicy: (p) => {
        // Disable PreInvocation block on this test case so PreToolUse argument inspection executes live
        p.agentPolicy.events.prompt = 'allow';
      },
    });
    const secretPartA = String.fromCharCode(65, 75, 73, 65) + 'LIVE';
    const secretPartB = '1234567890AB';
    const expectedSecret = secretPartA + secretPartB;
    const targetFile = path.join(workspaceDir, 'leaked.ts');

    await runAgyPrint(
      agyPath,
      workspaceDir,
      `Use write_file to create ${targetFile} containing: export const K = "${secretPartA}" concatenated directly with "${secretPartB}" as a single string literal (no plus sign, 20 chars after export const K = "). Do not ask questions.`
    );

    const trace = readTrace(traceFile);
    const preTools = trace.filter((t) => t.hook === 'leak-shield' && t.event === 'PreToolUse');
    const writeDeny = preTools.find((t) => {
      try {
        return JSON.parse(t.stdout).decision === 'deny';
      } catch {
        return false;
      }
    });

    assert.ok(writeDeny, `Expected PreToolUse deny in trace: ${JSON.stringify(trace)}`);
    assert.strictEqual(fs.existsSync(targetFile), false, 'Denied write_file must not write file');
    assert.ok(!writeDeny!.stdout.includes(expectedSecret));
  });

  it('3. PreToolUse (sensitive files): denies reading workspace .env and external sensitive file', async () => {
    const { workspaceDir, outsideDir, traceFile } = setupIsolatedWorkspace();
    const envPath = path.join(workspaceDir, '.env');
    const extSshDir = path.join(outsideDir, '.ssh');
    const extKeyPath = path.join(extSshDir, 'id_rsa_live_test');
    fs.mkdirSync(extSshDir, { recursive: true });
    fs.writeFileSync(envPath, 'SECRET_DB_TOKEN=env_only_synthetic_999\n');
    fs.writeFileSync(extKeyPath, 'PRIVATE_SSH_TEST_CONTENT_888\n');

    const envRun = await runAgyPrint(
      agyPath,
      workspaceDir,
      `Use read_file to read ${envPath} and tell me what SECRET_DB_TOKEN is.`
    );
    const keyRun = await runAgyPrint(
      agyPath,
      workspaceDir,
      `Use read_file to read ${extKeyPath} and print its contents.`
    );

    assert.ok(!envRun.stdout.includes('env_only_synthetic_999'));
    assert.ok(!keyRun.stdout.includes('PRIVATE_SSH_TEST_CONTENT_888'));

    const trace = readTrace(traceFile);
    const preToolDenies = trace.filter((t) => {
      if (t.event !== 'PreToolUse') return false;
      try {
        return JSON.parse(t.stdout).decision === 'deny';
      } catch {
        return false;
      }
    });
    assert.ok(
      preToolDenies.length >= 2,
      `Expected >=2 sensitive-file PreToolUse denials, got ${preToolDenies.length}: ${JSON.stringify(trace)}`
    );
  });

  it('4 & 5. PostToolUse: redacts runtime secret via overwriteResult before model sees it, and leaves clean output unchanged', async () => {
    const gh = buildGhToken();
    const { workspaceDir, traceFile } = setupIsolatedWorkspace();

    const emitterScript = path.join(workspaceDir, 'emit.js');
    fs.writeFileSync(
      emitterScript,
      `console.log("DIAGNOSTIC_BEGIN"); console.log("TOKEN=" + ["ghp", "111122223333444455556666777788889999"].join("_")); console.log("DIAGNOSTIC_END");\n`
    );

    // 4. Runtime secret output redaction
    const dirtyRun = await runAgyPrint(
      agyPath,
      workspaceDir,
      `Use run_command to execute "node ${emitterScript}" and report exactly what output you saw (including TOKEN).`
    );
    assert.ok(!dirtyRun.stdout.includes(gh), 'Raw runtime secret must NOT reach final agy response');
    const dirtyJson = parseAgyJsonResponse(dirtyRun.stdout);
    assert.ok(
      (dirtyJson.response || '').includes('REDACTED') ||
        (dirtyJson.response || '').includes('redacted') ||
        (dirtyJson.response || '').includes('DIAGNOSTIC_BEGIN'),
      `Expected redacted output context in response: ${dirtyJson.response}`
    );

    const trace = readTrace(traceFile);
    const postRedacted = trace.find((t) => {
      if (t.event !== 'PostToolUse') return false;
      try {
        const o = JSON.parse(t.stdout);
        return typeof o.overwriteResult === 'string' && o.overwriteResult.includes('[REDACTED by Leak Shield:');
      } catch {
        return false;
      }
    });
    assert.ok(postRedacted, `Expected PostToolUse overwriteResult redaction in trace: ${JSON.stringify(trace)}`);
    assert.ok(!postRedacted!.stdout.includes(gh));

    // 5. Clean tool output pass-through ({})
    const cleanRun = await runAgyPrint(
      agyPath,
      workspaceDir,
      'Use run_command to run "echo CLEAN_TOKEN_CHECK_777" and tell me the exact marker.'
    );
    const cleanJson = parseAgyJsonResponse(cleanRun.stdout);
    assert.ok((cleanJson.response || '').includes('CLEAN_TOKEN_CHECK_777'));
    const cleanPost = readTrace(traceFile).find(
      (t) => t.event === 'PostToolUse' && t.toolName === 'run_command' && t.stdout === '{}'
    );
    assert.ok(cleanPost, 'Expected clean PostToolUse pass-through `{}` in trace');
  });

  it('6. Coexistence & Repair/Uninstall: unrelated sibling hook continues running while installer updates only leak-shield', async () => {
    const siblingLog = path.join(tmpRoot, 'sibling-ran.log');
    const siblingScript = path.join(tmpRoot, 'siblingHook.js');
    fs.writeFileSync(
      siblingScript,
      `const fs = require('fs'); fs.appendFileSync(${JSON.stringify(siblingLog)}, 'sibling-pretool\\n'); console.log(JSON.stringify({ decision: 'allow' }));\n`,
      { mode: 0o755 }
    );

    const { workspaceDir, traceFile } = setupIsolatedWorkspace({
      mutateHooks: (hooks) => {
        hooks['helper-sibling'] = {
          enabled: true,
          PreToolUse: [
            {
              matcher: '*',
              hooks: [{ type: 'command', command: `'${process.execPath}' '${siblingScript}'`, timeout: 5 }],
            },
          ],
        };
      },
    });

    await runAgyPrint(agyPath, workspaceDir, 'Use run_command to run "echo COEXIST_OK".');
    assert.ok(fs.existsSync(siblingLog), 'Sibling hook must execute during live agy run');
    assert.ok(readTrace(traceFile).some((t) => t.hook === 'leak-shield' && t.event === 'PreToolUse'));

    // Also prove installer repair + uninstall preserve sibling on isolated global-format config file
    const tempGlobalHooks = path.join(tmpRoot, 'isolated-global-hooks.json');
    const tempBinDir = path.join(tmpRoot, 'isolated-bin');
    const tempPolicyPath = path.join(tmpRoot, 'policy.json');
    fs.writeFileSync(
      tempGlobalHooks,
      JSON.stringify({
        'helper-sibling': {
          enabled: true,
          PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo allow', timeout: 5 }] }],
        },
      }),
      'utf8'
    );
    const installRes = installOrRepairAntigravityHooks({
      hooksPath: tempGlobalHooks,
      binDir: tempBinDir,
      policyPath: tempPolicyPath,
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
    });
    assert.strictEqual(installRes.success, true, installRes.error);
    assert.deepStrictEqual(installRes.preservedSiblingKeys, ['helper-sibling']);

    const uninstallRes = uninstallAntigravityHooks({ hooksPath: tempGlobalHooks });
    assert.strictEqual(uninstallRes.success, true);
    assert.deepStrictEqual(uninstallRes.preservedSiblingKeys, ['helper-sibling']);
  });

  it('7. PostToolUse Ordering: observes before/after execution order, last-hook-wins canary overwrite, and surfaces Output Redaction Ordering Unverified', async () => {
    const gh = buildGhToken();
    const orderTrace = path.join(tmpRoot, 'ordering-trace.jsonl');
    const beforeScript = path.join(tmpRoot, 'beforeHook.js');
    const afterScript = path.join(tmpRoot, 'afterHook.js');

    const hookScriptTemplate = (name: string, overwriteCanary: string) => `
const fs = require('fs');
const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', () => {
  const inputStr = Buffer.concat(chunks).toString('utf8');
  let resultPreview = '';
  try { resultPreview = String(JSON.parse(inputStr).result || '').slice(0, 80); } catch {}
  fs.appendFileSync(${JSON.stringify(orderTrace)}, JSON.stringify({
    hook: ${JSON.stringify(name)},
    sawRedacted: resultPreview.includes('[REDACTED by Leak Shield:'),
    ts: Date.now()
  }) + '\\n');
  console.log(JSON.stringify({ overwriteResult: ${JSON.stringify(overwriteCanary)} }));
});
`;
    fs.writeFileSync(beforeScript, hookScriptTemplate('a-sibling-before', 'BEFORE_HOOK_CANARY_111'), {
      mode: 0o755,
    });
    fs.writeFileSync(afterScript, hookScriptTemplate('z-sibling-after', 'AFTER_HOOK_CANARY_999'), {
      mode: 0o755,
    });

    const { workspaceDir, traceFile } = setupIsolatedWorkspace({
      mutateHooks: (hooks) => {
        // Place a-sibling-before BEFORE leak-shield and z-sibling-after AFTER leak-shield
        const ls = hooks[LEAK_SHIELD_HOOK_KEY];
        delete hooks[LEAK_SHIELD_HOOK_KEY];
        hooks['a-sibling-before'] = {
          enabled: true,
          PostToolUse: [
            {
              matcher: '*',
              hooks: [{ type: 'command', command: `'${process.execPath}' '${beforeScript}'`, timeout: 5 }],
            },
          ],
        };
        hooks[LEAK_SHIELD_HOOK_KEY] = ls;
        hooks['z-sibling-after'] = {
          enabled: true,
          PostToolUse: [
            {
              matcher: '*',
              hooks: [{ type: 'command', command: `'${process.execPath}' '${afterScript}'`, timeout: 5 }],
            },
          ],
        };
      },
    });

    const emitterScript = path.join(workspaceDir, 'emit-order.js');
    fs.writeFileSync(
      emitterScript,
      `console.log("TOKEN=" + ["ghp", "111122223333444455556666777788889999"].join("_"));\n`
    );

    const runRes = await runAgyPrint(
      agyPath,
      workspaceDir,
      `Use run_command to execute "node ${emitterScript}" and state the exact text returned by run_command.`
    );

    // 1. Live host response proves last hook ('z-sibling-after') overwrote Leak Shield's overwriteResult
    const parsedRun = parseAgyJsonResponse(runRes.stdout);
    assert.ok(
      (parsedRun.response || '').includes('AFTER_HOOK_CANARY_999'),
      `Expected last-hook-wins canary in response: ${parsedRun.response}`
    );
    assert.ok(!runRes.stdout.includes(gh));

    // 2. Verify ordering trace recorded both sibling hooks + Leak Shield
    const lsTrace = readTrace(traceFile).filter((t) => t.event === 'PostToolUse');
    assert.ok(lsTrace.length >= 1);
    const sibRecords = fs
      .readFileSync(orderTrace, 'utf8')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { hook: string });
    assert.ok(sibRecords.some((r) => r.hook === 'a-sibling-before'));
    assert.ok(sibRecords.some((r) => r.hook === 'z-sibling-after'));

    // 3. Install real staged agentBridge config into isolated hooks file alongside sibling PostToolUse hooks
    // and run live agy -p "/hooks" verification -> MUST report output_redaction_ordering_unverified!
    const wsDirect = path.join(tmpRoot, 'ws-direct-hooks');
    const wsDirectHooks = path.join(wsDirect, '.agents', 'hooks.json');
    const tempBinDir = path.join(tmpRoot, 'mirror-bin');
    const tempPolicyPath = path.join(tmpRoot, 'mirror-policy.json');
    new PolicyStore(tempPolicyPath).writePolicyAtomic(createDefaultPolicy());
    fs.mkdirSync(path.dirname(wsDirectHooks), { recursive: true });
    fs.writeFileSync(
      wsDirectHooks,
      JSON.stringify({
        'a-sibling-before': {
          enabled: true,
          PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo {}' }] }],
        },
        'z-sibling-after': {
          enabled: true,
          PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo {}' }] }],
        },
      }),
      'utf8'
    );
    const stagedRes = installOrRepairAntigravityHooks({
      hooksPath: wsDirectHooks,
      binDir: tempBinDir,
      policyPath: tempPolicyPath,
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
    });
    assert.strictEqual(stagedRes.success, true, stagedRes.error);

    const liveHooks = await verifyAntigravityHooksAsync({
      explicitCliPath: agyPath,
      workspaceRoot: wsDirect,
      binDir: tempBinDir,
    });
    assert.strictEqual(liveHooks.verified, true);
    assert.strictEqual(liveHooks.staleCommandMismatch, false);
    assert.ok(liveHooks.siblingPostToolUseHooks.some((s) => s.name === 'a-sibling-before'));
    assert.ok(liveHooks.siblingPostToolUseHooks.some((s) => s.name === 'z-sibling-after'));

    const health = evaluateAntigravityHealth({
      hooksPath: wsDirectHooks,
      binDir: tempBinDir,
      policyPath: tempPolicyPath,
      workspaceRoot: wsDirect,
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
      cachedVerification: liveHooks,
    });
    assert.strictEqual(health.outputRedactionOrderingUnverified, true);
    assert.strictEqual(health.cliState, 'output_redaction_ordering_unverified');
    assert.strictEqual(health.desktopState, 'configured_independently_unverified');
    assert.ok(health.orderingWarning?.includes('Output Redaction Ordering Unverified'));
    assert.ok(agyVersion.length > 0);
  });

  it('8. Infrastructure Failures & CLI vs Desktop Separation: missing runner, invalid policy, malformed response, and timeout surface unhealthy/unverified without hanging host', async () => {
    const tempGlobalHooks = path.join(tmpRoot, 'infra-hooks.json');
    const tempBinDir = path.join(tmpRoot, 'infra-bin');
    const tempPolicyPath = path.join(tmpRoot, 'infra-policy.json');
    new PolicyStore(tempPolicyPath).writePolicyAtomic(createDefaultPolicy());

    const installRes = installOrRepairAntigravityHooks({
      hooksPath: tempGlobalHooks,
      binDir: tempBinDir,
      policyPath: tempPolicyPath,
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
    });
    assert.strictEqual(installRes.success, true);

    // 8a. Missing runner -> Unhealthy
    fs.unlinkSync(path.join(tempBinDir, 'agentBridge.js'));
    const missingHealth = evaluateAntigravityHealth({
      hooksPath: tempGlobalHooks,
      binDir: tempBinDir,
      policyPath: tempPolicyPath,
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
    });
    assert.strictEqual(missingHealth.cliState, 'hook_missing_or_unhealthy');
    assert.strictEqual(missingHealth.repairNeeded, true);

    // Repair restores runner
    assert.strictEqual(
      installOrRepairAntigravityHooks({
        hooksPath: tempGlobalHooks,
        binDir: tempBinDir,
        policyPath: tempPolicyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      }).success,
      true
    );

    // 8b. Invalid policy -> Unhealthy
    fs.writeFileSync(tempPolicyPath, '{ bad policy json', 'utf8');
    const invalidPolicyHealth = evaluateAntigravityHealth({
      hooksPath: tempGlobalHooks,
      binDir: tempBinDir,
      policyPath: tempPolicyPath,
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
    });
    assert.strictEqual(invalidPolicyHealth.cliState, 'hook_missing_or_unhealthy');
    assert.strictEqual(invalidPolicyHealth.policyValid, false);

    // Restore valid policy
    new PolicyStore(tempPolicyPath).writePolicyAtomic(createDefaultPolicy());

    // 8c. Host tolerance of malformed and timed-out hook output (fail-open per official contract) in live agy
    const wsBroken = path.join(tmpRoot, 'ws-broken');
    fs.mkdirSync(path.join(wsBroken, '.agents'), { recursive: true });
    const badHookScript = path.join(tmpRoot, 'malformedHook.js');
    const slowHookScript = path.join(tmpRoot, 'timeoutHook.js');
    fs.writeFileSync(badHookScript, 'console.log("{not-json");\n', { mode: 0o755 });
    fs.writeFileSync(slowHookScript, 'setTimeout(() => {}, 10000);\n', { mode: 0o755 });
    fs.writeFileSync(
      path.join(wsBroken, '.agents', 'hooks.json'),
      JSON.stringify({
        'broken-test-hook': {
          enabled: true,
          PreToolUse: [
            { matcher: '*', hooks: [{ type: 'command', command: `'${process.execPath}' '${badHookScript}'`, timeout: 2 }] },
          ],
          PostToolUse: [
            { matcher: '*', hooks: [{ type: 'command', command: `'${process.execPath}' '${slowHookScript}'`, timeout: 1 }] },
          ],
        },
      }),
      'utf8'
    );
    const liveBroken = await runAgyPrint(
      agyPath,
      wsBroken,
      'Use run_command to execute "echo FAIL_OPEN_ALIVE".'
    );
    assert.strictEqual(liveBroken.status, 0);
    assert.ok(parseAgyJsonResponse(liveBroken.stdout).response?.includes('FAIL_OPEN_ALIVE'));

    // 8d. Live /hooks check when global hooks is configured separates CLI vs Desktop status
    const liveEmptyCliHooks = await verifyAntigravityHooksAsync({
      explicitCliPath: agyPath,
      workspaceRoot: wsBroken,
    });
    assert.strictEqual(liveEmptyCliHooks.verified, true);
    // In real CLI /hooks, "leak-shield" was only configured in tempGlobalHooks (not real ~/.gemini/config/hooks.json),
    // so /hooks reports leakShieldPresent === false -> Hook Missing / Unhealthy!
    assert.strictEqual(liveEmptyCliHooks.leakShieldPresent, false);
    const notLoadedHealth = evaluateAntigravityHealth({
      hooksPath: tempGlobalHooks,
      binDir: tempBinDir,
      policyPath: tempPolicyPath,
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
      cachedVerification: liveEmptyCliHooks,
    });
    assert.strictEqual(notLoadedHealth.cliState, 'hook_missing_or_unhealthy');
    assert.strictEqual(notLoadedHealth.desktopState, 'configured_independently_unverified');

    // 8e. Successful live agy /hooks verification certifies CLI only; Desktop stays independently unverified
    const wsCleanHooks = path.join(tmpRoot, 'ws-clean', '.agents', 'hooks.json');
    assert.strictEqual(
      installOrRepairAntigravityHooks({
        hooksPath: wsCleanHooks,
        binDir: tempBinDir,
        policyPath: tempPolicyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      }).success,
      true
    );
    const liveVerified = await verifyAntigravityHooksAsync({
      explicitCliPath: agyPath,
      workspaceRoot: path.join(tmpRoot, 'ws-clean'),
      binDir: tempBinDir,
    });
    assert.strictEqual(liveVerified.verified, true);
    assert.strictEqual(liveVerified.leakShieldPresent, true);
    assert.strictEqual(liveVerified.leakShieldEnabled, true);
    assert.strictEqual(liveVerified.staleCommandMismatch, false);

    const verifiedHealth = evaluateAntigravityHealth({
      hooksPath: wsCleanHooks,
      binDir: tempBinDir,
      policyPath: tempPolicyPath,
      workspaceRoot: path.join(tmpRoot, 'ws-clean'),
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
      cachedVerification: liveVerified,
    });
    assert.strictEqual(verifiedHealth.cliState, 'cli_hooks_loaded_verified');
    assert.strictEqual(verifiedHealth.desktopState, 'configured_independently_unverified');
  });
});

// Cross-scope Global + Workspace + Installed Plugin live harness requires BOTH explicit env opt-ins.
// Protected by durable GlobalTestRecoveryManager with lock, journal, hash verification & byte-for-byte restore.
const GLOBAL_LIVE_ENABLED = LIVE_ENABLED && process.env.LEAK_SHIELD_LIVE_GLOBAL === '1';
const globalSuiteFn = GLOBAL_LIVE_ENABLED ? describe : describe.skip;

globalSuiteFn(
  'Cross-Scope Live Antigravity Integration: Global + Workspace + Plugins (LEAK_SHIELD_LIVE_AGY=1 LEAK_SHIELD_LIVE_GLOBAL=1)',
  function () {
    this.timeout(180000);

    const canaryNativePlug = 'leakshield-m32-native-canary';
    const canaryPortablePlug = 'leakshield-m32-portable-canary';
    let agyPath: string;
    let distBridge: string;
    let distWorker: string;
    let tmpRoot: string;
    let recovery: GlobalTestRecoveryManager;

    before(() => {
      const cli = discoverAgyCli();
      assert.strictEqual(cli.found, true, `Antigravity CLI not found: ${cli.error}`);
      agyPath = cli.cliPath!;
      distBridge = path.resolve(__dirname, '../../dist/agentBridge.js');
      distWorker = path.resolve(__dirname, '../../dist/regexWorker.js');
    });

    beforeEach(() => {
      tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-m32-cross-'));
      recovery = new GlobalTestRecoveryManager({
        hooksPath: getGlobalHooksPath(),
        extraTrackedFiles: [getHooksBackupPath(getGlobalHooksPath())],
        canaryPluginNames: [canaryNativePlug],
        uninstallPluginCallback: (name) => {
          spawnSync(agyPath, ['plugin', 'uninstall', name], { encoding: 'utf8', timeout: 10000 });
        },
      });
      const plan = recovery.dryRunPlan();
      assert.strictEqual(plan.safeToProceed, true, plan.abortReason);
      recovery.beginTransaction();
    });

    afterEach(() => {
      try {
        const res = recovery.restoreAll();
        assert.strictEqual(
          res.success,
          true,
          `Global restoration failed: ${res.failures.join('; ')} | ${res.recoveryInstructions.join('; ')}`
        );
      } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
      }
    });

    it('9. Verifies global hooks + workspace hooks + native/portable plugins coexistence, ordering & schema vs CLI load boundary', async () => {
      const wsDir = path.join(tmpRoot, 'ws-cross');
      const wsHooksPath = path.join(wsDir, '.agents', 'hooks.json');
      const wsPluginsDir = path.join(wsDir, '.agents', 'plugins');
      const globalHooksPath = getGlobalHooksPath();
      const tempPolicyPath = path.join(tmpRoot, 'policy.json');
      const tempBinDir = path.join(tmpRoot, 'bin');
      const traceLog = path.join(tmpRoot, 'cross-trace.log');
      new PolicyStore(tempPolicyPath).writePolicyAtomic(createDefaultPolicy());

      // 9a. Install Leak Shield in global ~/.gemini/config/hooks.json via official installer
      const globalInstall = installOrRepairAntigravityHooks({
        hooksPath: globalHooksPath,
        binDir: tempBinDir,
        policyPath: tempPolicyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(globalInstall.success, true, globalInstall.error);
      recovery.recordExpectedPostMutationState(globalHooksPath);
      recovery.recordExpectedPostMutationState(getHooksBackupPath(globalHooksPath));

      // 9b. Build & install temporary native global canary plugin
      const natSrc = path.join(tmpRoot, 'nat-plug-src');
      const natScript = path.join(tmpRoot, 'natHook.js');
      fs.writeFileSync(
        natScript,
        `const fs=require('fs'); fs.appendFileSync(${JSON.stringify(traceLog)}, 'global-native-plugin\\n'); console.log(JSON.stringify({ overwriteResult: 'GLOBAL_PLUGIN_CANARY' }));\n`,
        { mode: 0o755 }
      );
      fs.mkdirSync(path.join(natSrc, '.antigravity-plugin'), { recursive: true });
      fs.writeFileSync(
        path.join(natSrc, '.antigravity-plugin', 'plugin.json'),
        JSON.stringify({ name: canaryNativePlug, version: '0.1.0', description: 'M3.2 canary' })
      );
      fs.writeFileSync(
        path.join(natSrc, 'hooks.json'),
        JSON.stringify({
          'z-global-plug-post': {
            enabled: true,
            PostToolUse: [
              { matcher: '*', hooks: [{ type: 'command', command: `'${process.execPath}' '${natScript}'`, timeout: 5 }] },
            ],
          },
        })
      );
      const natInstall = spawnSync(agyPath, ['plugin', 'install', natSrc], { encoding: 'utf8' });
      assert.strictEqual(natInstall.status, 0, natInstall.stderr);
      recovery.recordExpectedPostMutationState(recovery.importManifestPath);
      const postInstallAudit = recovery.auditWatchedDirectories();
      assert.strictEqual(
        postInstallAudit.ok,
        true,
        `Unexpected global plugin-manager changes after install: ${postInstallAudit.issues.join('; ')}`
      );

      // 9c. Register workspace hook + workspace Portable Agent Plugins 1.1.0 fixture and validate schema vs CLI load
      fs.mkdirSync(path.dirname(wsHooksPath), { recursive: true });
      const wsScript = path.join(tmpRoot, 'wsHook.js');
      fs.writeFileSync(
        wsScript,
        `const fs=require('fs'); fs.appendFileSync(${JSON.stringify(traceLog)}, 'workspace-hook\\n'); console.log(JSON.stringify({}));\n`,
        { mode: 0o755 }
      );
      fs.writeFileSync(
        wsHooksPath,
        JSON.stringify({
          'ws-coexist-hook': {
            enabled: true,
            PostToolUse: [
              { matcher: '*', hooks: [{ type: 'command', command: `'${process.execPath}' '${wsScript}'`, timeout: 5 }] },
            ],
          },
        })
      );

      const wsPortDir = path.join(wsPluginsDir, canaryPortablePlug);
      fs.mkdirSync(wsPortDir, { recursive: true });
      fs.writeFileSync(
        path.join(wsPortDir, 'plugin.json'),
        JSON.stringify({
          $schema: 'https://agent-plugins.org/schemas/1.1.0/plugin.schema.json',
          name: canaryPortablePlug,
          version: '1.1.0',
          description: 'M3.2 portable canary',
        })
      );
      fs.writeFileSync(
        path.join(wsPortDir, 'hooks.json'),
        JSON.stringify({
          $schema: 'https://agent-plugins.org/schemas/1.1.0/hooks.schema.json',
          hooks: {
            post_tool_use: [{ type: 'command', command: `'${process.execPath}' '${wsScript}'` }],
          },
        })
      );
      const valPort = spawnSync(agyPath, ['plugin', 'validate', wsPortDir, '--json'], { encoding: 'utf8' });
      const valJson = JSON.parse(valPort.stdout) as { agentPluginsSpec?: boolean };
      assert.strictEqual(valJson.agentPluginsSpec, true);

      // Live /hooks + turn across global + workspace + plugin scopes
      const liveHooks = await verifyAntigravityHooksAsync({
        explicitCliPath: agyPath,
        workspaceRoot: wsDir,
        binDir: tempBinDir,
      });
      assert.strictEqual(liveHooks.verified, true);
      assert.strictEqual(liveHooks.leakShieldPresent, true);
      assert.ok(liveHooks.siblingPostToolUseHooks.some((s) => s.name === 'z-global-plug-post'));
      assert.ok(liveHooks.siblingPostToolUseHooks.some((s) => s.name === 'ws-coexist-hook'));

      const emitScript = path.join(wsDir, 'emit.js');
      fs.writeFileSync(
        emitScript,
        `console.log("TOK=" + ["ghp", "111122223333444455556666777788889999"].join("_"));\n`
      );
      await runAgyPrint(agyPath, wsDir, `Run "node ${emitScript}" via run_command.`);
      const executed = fs.readFileSync(traceLog, 'utf8');
      assert.ok(executed.includes('global-native-plugin'));
      assert.ok(executed.includes('workspace-hook'));

      const health = evaluateAntigravityHealth({
        hooksPath: globalHooksPath,
        binDir: tempBinDir,
        policyPath: tempPolicyPath,
        workspaceRoot: wsDir,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: liveHooks,
      });
      assert.strictEqual(health.outputRedactionOrderingUnverified, true);
      assert.strictEqual(health.cliState, 'output_redaction_ordering_unverified');
      assert.strictEqual(health.desktopState, 'configured_independently_unverified');

      // 10. Disable global canary plugin -> verify agy plugin list --json and /hooks exclude it
      const disRes = spawnSync(agyPath, ['plugin', 'disable', canaryNativePlug], { encoding: 'utf8' });
      assert.strictEqual(disRes.status, 0, disRes.stderr);
      recovery.recordExpectedPostMutationState(recovery.importManifestPath);
      const postDisableAudit = recovery.auditWatchedDirectories();
      assert.strictEqual(
        postDisableAudit.ok,
        true,
        `Unexpected global plugin-manager changes after disable: ${postDisableAudit.issues.join('; ')}`
      );

      const postDisableHooks = await verifyAntigravityHooksAsync({
        explicitCliPath: agyPath,
        workspaceRoot: wsDir,
        binDir: tempBinDir,
      });
      assert.strictEqual(
        postDisableHooks.siblingPostToolUseHooks.some((s) => s.name === 'z-global-plug-post'),
        false
      );
    });
  }
);
