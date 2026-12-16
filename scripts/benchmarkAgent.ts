import { ChildProcess, spawn } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { performance } from 'perf_hooks';
import { handleAntigravityHook } from '../src/agent/adapters/antigravity';
import { AntigravityHookEventName } from '../src/agent/types';
import { createDefaultPolicy } from '../src/policy/defaultPolicy';
import { PolicyStore } from '../src/policy/policyStore';
import { LeakShieldPolicy, PolicyLoadResult } from '../src/policy/types';
import { createDefaultDetectors } from '../src/scanner/detectors';

interface SpawnTimingResult {
  ms: number;
  stdout: string;
  stderr: string;
}

interface LatencyStats {
  coldMs: number;
  warmMedianMs: number;
  warmP95Ms: number;
  warmMinMs: number;
  warmMaxMs: number;
  samples: number;
}

const PAYLOAD_SIZES = [
  { label: '1 KB', bytes: 1024 },
  { label: '64 KB', bytes: 64 * 1024 },
  { label: '256 KB', bytes: 256 * 1024 },
  { label: '500 KB', bytes: 500 * 1024 },
] as const;

const SCALING_SIZES = [
  { label: '64 KB', bytes: 64 * 1024 },
  { label: '256 KB', bytes: 256 * 1024 },
  { label: '512 KB', bytes: 512 * 1024 },
] as const;

const EVENTS: AntigravityHookEventName[] = ['PreInvocation', 'PreToolUse', 'PostToolUse'];
const CHILD_TIMEOUT_MS = 15000;

const activeChildren = new Set<ChildProcess>();

function cleanupChildren(): void {
  for (const child of activeChildren) {
    try {
      child.kill('SIGTERM');
    } catch {
      // Ignore cleanup errors
    }
  }
  activeChildren.clear();
}

function buildSyntheticAws(): string {
  return String.fromCharCode(65, 75, 73, 65) + ['BENCH', '9876', '5432', '10'].join('');
}

function buildSyntheticCustom(): string {
  return ['bench', 'cust', '0123456789abcdef0123'].join('_');
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) {
    return 0;
  }
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)
  );
  return sorted[idx];
}

function summarize(coldMs: number, warmTimings: number[]): LatencyStats {
  const sorted = [...warmTimings].sort((a, b) => a - b);
  return {
    coldMs,
    warmMedianMs: percentile(sorted, 50),
    warmP95Ms: percentile(sorted, 95),
    warmMinMs: sorted[0] ?? 0,
    warmMaxMs: sorted[sorted.length - 1] ?? 0,
    samples: warmTimings.length,
  };
}

function formatMs(val: number): string {
  return `${val.toFixed(1)} ms`;
}

function formatMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function readOsPrettyName(): string {
  if (process.platform === 'linux' && fs.existsSync('/etc/os-release')) {
    const raw = fs.readFileSync('/etc/os-release', 'utf8');
    const match = raw.match(/^PRETTY_NAME="([^"]+)"/m);
    if (match?.[1]) {
      return match[1];
    }
  }
  return `${os.platform()} ${os.release()}`;
}

function buildTextOfBytes(targetBytes: number, secretToken?: string): string {
  const unit = 'const safeConfigLine = "non_secret_bench_value_0001";\n';
  if (!secretToken) {
    return unit.repeat(Math.ceil(targetBytes / unit.length)).slice(0, targetBytes);
  }
  const marker = `const token = "${secretToken}";\n`;
  if (targetBytes <= marker.length) {
    return marker.slice(0, targetBytes);
  }
  const padBytes = targetBytes - marker.length;
  const pad = unit.repeat(Math.ceil(padBytes / unit.length)).slice(0, padBytes);
  return `${pad}${marker}`;
}

function buildEventPayload(
  event: AntigravityHookEventName,
  workspaceDir: string,
  text: string
): string {
  if (event === 'PreInvocation') {
    return JSON.stringify({
      cwd: workspaceDir,
      workspacePaths: [workspaceDir],
      lastUserInput: text,
    });
  }
  if (event === 'PreToolUse') {
    return JSON.stringify({
      cwd: workspaceDir,
      workspacePaths: [workspaceDir],
      toolCall: {
        id: 'bench-call',
        name: 'write_file',
        args: {
          Path: path.join(workspaceDir, 'bench-out.ts'),
          Content: text,
        },
      },
    });
  }
  return JSON.stringify({
    cwd: workspaceDir,
    workspacePaths: [workspaceDir],
    toolCall: {
      id: 'bench-call',
      name: 'run_command',
      args: { CommandLine: 'cat bench.log' },
    },
    result: text,
  });
}

function spawnBridge(
  bridgePath: string,
  args: string[],
  stdinJson?: string,
  forbiddenRawSecrets: string[] = []
): Promise<SpawnTimingResult> {
  return new Promise((resolve, reject) => {
    const start = performance.now();
    const child = spawn(process.execPath, [bridgePath, ...args], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    activeChildren.add(child);

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) {
        return;
      }
      settled = true;
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore kill error
      }
      activeChildren.delete(child);
      reject(new Error(`agentBridge timed out after ${CHILD_TIMEOUT_MS}ms (args: ${args.join(' ')})`));
    }, CHILD_TIMEOUT_MS);

    child.stdin.on('error', () => {
      // Ignore EPIPE when child destroys oversized stdin early
    });
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      activeChildren.delete(child);
      reject(err);
    });
    child.on('close', (code) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      activeChildren.delete(child);
      const ms = performance.now() - start;

      if (code !== 0) {
        reject(new Error(`agentBridge exited with code ${code}: ${stderr || stdout}`));
        return;
      }
      for (const secret of forbiddenRawSecrets) {
        if (stdout.includes(secret) || stderr.includes(secret)) {
          reject(new Error('Raw synthetic secret leaked into process stdout/stderr!'));
          return;
        }
      }
      try {
        JSON.parse(stdout);
      } catch {
        reject(new Error(`Invalid JSON emitted by agentBridge: ${stdout}`));
        return;
      }
      resolve({ ms, stdout, stderr });
    });

    if (stdinJson !== undefined) {
      child.stdin.end(stdinJson);
    } else {
      child.stdin.end();
    }
  });
}

async function runBenchmark(): Promise<void> {
  const repoRoot = path.resolve(__dirname, '..');
  const distBridge = path.join(repoRoot, 'dist', 'agentBridge.js');
  const distWorker = path.join(repoRoot, 'dist', 'regexWorker.js');

  if (!fs.existsSync(distBridge) || !fs.existsSync(distWorker)) {
    throw new Error(
      `Missing production bundle (${distBridge} or ${distWorker}). Run "npm run build" first.`
    );
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8')) as {
    version: string;
  };
  const cpus = os.cpus();
  const cpuSummary = `${cpus[0]?.model || 'unknown'} (${cpus.length} cores)`;
  const timestamp = new Date().toISOString();

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-bench-'));
  const binDir = path.join(tmpRoot, 'bin');
  const workspaceDir = path.join(tmpRoot, 'workspace');
  const builtInPolicyPath = path.join(tmpRoot, 'policy-builtin.json');
  const customPolicyPath = path.join(tmpRoot, 'policy-custom.json');

  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(workspaceDir, { recursive: true });

  const bridgeBin = path.join(binDir, 'agentBridge.js');
  const workerBin = path.join(binDir, 'regexWorker.js');
  fs.copyFileSync(distBridge, bridgeBin);
  fs.copyFileSync(distWorker, workerBin);

  const builtInPolicy = createDefaultPolicy();
  new PolicyStore(builtInPolicyPath).writePolicyAtomic(builtInPolicy);

  const customPolicy: LeakShieldPolicy = createDefaultPolicy();
  customPolicy.scanner.customPatterns = [
    {
      id: 'bench_cust',
      name: 'Benchmark Custom Pattern',
      regex: 'bench_cust_[0-9a-f]{20}',
      confidence: 'high',
    },
  ];
  new PolicyStore(customPolicyPath).writePolicyAtomic(customPolicy);

  const synthAws = buildSyntheticAws();
  const synthCustom = buildSyntheticCustom();
  const forbiddenSecrets = [synthAws, synthCustom];

  const signalCleanup = () => {
    cleanupChildren();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    process.exit(130);
  };
  process.once('SIGINT', signalCleanup);
  process.once('SIGTERM', signalCleanup);

  try {
    console.log('========================================================================');
    console.log('Leak Shield Agent Bridge Benchmark Report (Production dist/ Bundle)');
    console.log('========================================================================');
    console.log(`Timestamp       : ${timestamp}`);
    console.log(`OS / Arch       : ${readOsPrettyName()} (${process.platform} ${os.arch()})`);
    console.log(`CPU             : ${cpuSummary}`);
    console.log(`Node.js         : ${process.version}`);
    console.log(`Package Version : ${pkg.version}`);
    console.log(`Bundle Under Test: ${distBridge} + ${distWorker}`);
    console.log(
      `Policy Config   : maxPayloadBytes=${builtInPolicy.agentPolicy.maxPayloadBytes}, ` +
        `customRegexTimeoutMs=${builtInPolicy.agentPolicy.customRegexTimeoutMs}, ` +
        `minEntropy=${builtInPolicy.scanner.minEntropy}, maxFileSizeKB=${builtInPolicy.scanner.maxFileSizeKB}`
    );
    console.log('');

    // 1. Baseline process startup (--health without scanning)
    const healthCold = (await spawnBridge(bridgeBin, ['--health', '--policy', builtInPolicyPath])).ms;
    const healthWarm: number[] = [];
    for (let i = 0; i < 9; i++) {
      healthWarm.push((await spawnBridge(bridgeBin, ['--health', '--policy', builtInPolicyPath])).ms);
    }
    const healthStats = summarize(healthCold, healthWarm);

    console.log('1. Baseline Process Startup Overhead (--health, no scanning)');
    console.log(
      `   Cold: ${formatMs(healthStats.coldMs)} | Warm p50: ${formatMs(healthStats.warmMedianMs)} | ` +
        `Warm p95: ${formatMs(healthStats.warmP95Ms)} (n=${healthStats.samples})`
    );
    console.log('');

    // 2. Per-Event Latency Matrix (Cold vs Warm p50/p95 across sizes and modes)
    console.log('2. Spawned End-to-End Latency Matrix (Cold = 1st call per scenario; Warm = next 5 calls)');
    console.log(
      '   Event          | Mode                  | Size   | Cold      | Warm p50  | Warm p95'
    );
    console.log(
      '   ---------------+-----------------------+--------+-----------+-----------+----------'
    );

    const modeConfigs = [
      { label: 'Built-in Clean', policy: builtInPolicyPath, custom: false, secret: undefined },
      { label: 'Built-in Secret', policy: builtInPolicyPath, custom: false, secret: synthAws },
      { label: 'Custom Worker Clean', policy: customPolicyPath, custom: true, secret: undefined },
      { label: 'Custom Worker Secret', policy: customPolicyPath, custom: true, secret: synthCustom },
    ] as const;

    const cleanWarmComparison: Array<{
      event: string;
      size: string;
      builtInP50: number;
      customP50: number;
    }> = [];

    for (const event of EVENTS) {
      for (const size of PAYLOAD_SIZES) {
        let builtInCleanP50 = 0;
        let customCleanP50 = 0;

        for (const mode of modeConfigs) {
          const text = buildTextOfBytes(size.bytes, mode.secret);
          const payload = buildEventPayload(event, workspaceDir, text);
          const args = ['--adapter', 'antigravity', '--event', event, '--policy', mode.policy];

          const cold = (await spawnBridge(bridgeBin, args, payload, forbiddenSecrets)).ms;
          const warm: number[] = [];
          for (let i = 0; i < 5; i++) {
            warm.push((await spawnBridge(bridgeBin, args, payload, forbiddenSecrets)).ms);
          }
          const stats = summarize(cold, warm);
          if (mode.label === 'Built-in Clean') {
            builtInCleanP50 = stats.warmMedianMs;
          } else if (mode.label === 'Custom Worker Clean') {
            customCleanP50 = stats.warmMedianMs;
          }

          console.log(
            `   ${event.padEnd(14)} | ${mode.label.padEnd(21)} | ${size.label.padEnd(6)} | ` +
              `${formatMs(stats.coldMs).padStart(9)} | ${formatMs(stats.warmMedianMs).padStart(9)} | ` +
              `${formatMs(stats.warmP95Ms).padStart(8)}`
          );
        }

        cleanWarmComparison.push({
          event,
          size: size.label,
          builtInP50: builtInCleanP50,
          customP50: customCleanP50,
        });
      }
    }
    console.log('');

    // 3. Worker Startup Overhead (spawned delta) & In-Process Scanning Separation + Memory Usage
    console.log('3. Custom-Regex Worker Overhead & In-Process Scan Separation');
    for (const row of cleanWarmComparison.filter((r) => r.size === '1 KB' || r.size === '64 KB')) {
      const overhead = row.customP50 - row.builtInP50;
      console.log(
        `   Spawned worker delta (${row.event.padEnd(13)} ${row.size.padEnd(5)}): ` +
          `${formatMs(overhead)} (Custom ${formatMs(row.customP50)} vs Built-in ${formatMs(row.builtInP50)})`
      );
    }

    const builtInLoad: PolicyLoadResult = {
      policy: builtInPolicy,
      source: 'canonical-file',
      valid: true,
      errors: [],
      warnings: [],
      regexIssues: [],
    };
    const text500k = buildTextOfBytes(500 * 1024);
    const payload500k = JSON.parse(buildEventPayload('PostToolUse', workspaceDir, text500k)) as unknown;

    if (typeof global.gc === 'function') {
      global.gc();
    }
    const memBefore = process.memoryUsage();
    const inProcTimings: number[] = [];
    for (let i = 0; i < 5; i++) {
      const t0 = performance.now();
      await handleAntigravityHook('PostToolUse', payload500k, builtInLoad);
      inProcTimings.push(performance.now() - t0);
    }
    const memAfter = process.memoryUsage();
    const sortedInProc = [...inProcTimings].sort((a, b) => a - b);

    console.log(
      `   In-process scan only (PostToolUse 500 KB built-in): ` +
        `p50=${formatMs(percentile(sortedInProc, 50))}, p95=${formatMs(percentile(sortedInProc, 95))}`
    );
    console.log(
      `   Host process memory (500 KB scan loop): ` +
        `RSS=${formatMb(memAfter.rss)} (delta ${formatMb(memAfter.rss - memBefore.rss)}), ` +
        `HeapUsed=${formatMb(memAfter.heapUsed)} (delta ${formatMb(memAfter.heapUsed - memBefore.heapUsed)})`
    );
    console.log('');

    // 4. Bounded Parallel Throughput (30 invocations, concurrency 5)
    console.log('4. Bounded Parallel Throughput (30 invocations, concurrency = 5)');
    const poolTotal = 30;
    const poolConcurrency = 5;
    const poolPayloads = [
      {
        event: 'PreInvocation' as const,
        policy: builtInPolicyPath,
        payload: buildEventPayload('PreInvocation', workspaceDir, buildTextOfBytes(8192, synthAws)),
      },
      {
        event: 'PreToolUse' as const,
        policy: builtInPolicyPath,
        payload: buildEventPayload('PreToolUse', workspaceDir, buildTextOfBytes(8192)),
      },
      {
        event: 'PostToolUse' as const,
        policy: customPolicyPath,
        payload: buildEventPayload('PostToolUse', workspaceDir, buildTextOfBytes(8192, synthCustom)),
      },
    ];

    const poolLatencies: number[] = [];
    let nextTask = 0;
    const poolStart = performance.now();
    const runPoolWorker = async () => {
      while (nextTask < poolTotal) {
        const idx = nextTask++;
        const item = poolPayloads[idx % poolPayloads.length];
        const res = await spawnBridge(
          bridgeBin,
          ['--adapter', 'antigravity', '--event', item.event, '--policy', item.policy],
          item.payload,
          forbiddenSecrets
        );
        poolLatencies.push(res.ms);
      }
    };
    await Promise.all(Array.from({ length: poolConcurrency }, () => runPoolWorker()));
    const poolWallMs = performance.now() - poolStart;
    const sortedPool = [...poolLatencies].sort((a, b) => a - b);
    const throughput = (poolTotal / poolWallMs) * 1000;

    console.log(
      `   Completed: ${poolTotal}/${poolTotal} | Wall time: ${formatMs(poolWallMs)} | ` +
        `Throughput: ${throughput.toFixed(2)} calls/sec | ` +
        `p50: ${formatMs(percentile(sortedPool, 50))} | p95: ${formatMs(percentile(sortedPool, 95))}`
    );
    console.log('');

    // 5. Seven-Detector Adversarial Scaling Matrix (64 KB, 256 KB, 512 KB)
    console.log('5. Seven Built-in Detector Scaling Matrix (64 KB, 256 KB, 512 KB, median of 5 runs)');
    console.log('   Detector                 | 64 KB     | 256 KB    | 512 KB    | 512/64 Ratio');
    console.log('   -------------------------+-----------+-----------+-----------+-------------');

    const nearMissById: Record<string, string> = {
      'aws-credentials': 'AKIA_MISS A3T0_SHORT env="AKIA12345" prefix="ASIA12" line=1\n',
      'github-token': 'ghp_short github_pat_incomplete gho_12345 ghu_abc ghs_xyz\n',
      'private-key': '-----BEGIN RSA PRIVATE KEY----- incomplete_header_no_end\n',
      'well-known-tokens': 'sk_test_short xoxb-short AIzaShort hf_short npm_short\n',
      'jwt-token': ['eyJhb', 'GciOiJIUzI1NiJ9.', 'eyJzdWIiOiIxIn0.', 'short\n'].join(''),
      'database-url-credentials': 'postgres://user@localhost:5432/db mongodb://user:placeholder@host/db\n',
      'generic-secret': 'const key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "bbbbbbbb";\n',
    };

    const detectors = createDefaultDetectors(builtInPolicy.scanner.minEntropy, [], []);
    for (const detector of detectors) {
      const unit = nearMissById[detector.id] || 'placeholder_non_secret_line=1\n';
      const medians: number[] = [];

      for (const sz of SCALING_SIZES) {
        const text = unit.repeat(Math.ceil(sz.bytes / unit.length)).slice(0, sz.bytes);
        const runs: number[] = [];
        for (let r = 0; r < 5; r++) {
          const t0 = performance.now();
          detector.detect(text, `bench-${detector.id}.ts`);
          runs.push(performance.now() - t0);
        }
        runs.sort((a, b) => a - b);
        medians.push(percentile(runs, 50));
      }

      const ratio = medians[2] / Math.max(medians[0], 0.05);
      console.log(
        `   ${detector.id.padEnd(24)} | ${formatMs(medians[0]).padStart(9)} | ` +
          `${formatMs(medians[1]).padStart(9)} | ${formatMs(medians[2]).padStart(9)} | ` +
          `${ratio.toFixed(1)}x`
      );
    }

    console.log('========================================================================');
  } finally {
    process.removeListener('SIGINT', signalCleanup);
    process.removeListener('SIGTERM', signalCleanup);
    cleanupChildren();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

runBenchmark().catch((err) => {
  cleanupChildren();
  console.error('Benchmark failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
