import * as assert from 'assert';
import { execFileSync, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  buildAntigravityHookCommand,
  computePerEventBehavior,
  discoverAgyCli,
  evaluateAntigravityHealth,
  getHooksBackupPath,
  installOrRepairAntigravityHooks,
  LEAK_SHIELD_HOOK_KEY,
  parseAgyHooksOutput,
  previewAntigravityInstall,
  quoteCommandPath,
  readHooksConfigFile,
  uninstallAntigravityHooks,
  verifyAntigravityHooksAsync,
} from '../../src/agent/installers/antigravityInstaller';
import { createDefaultPolicy } from '../../src/policy/defaultPolicy';
import { PolicyStore } from '../../src/policy/policyStore';
import { AntigravityHooksConfigMap } from '../../src/agent/types';

describe('Antigravity Global Hooks Installer, /hooks Verifier & Ordering Safety', () => {
  let tmpDir: string;
  let hooksPath: string;
  let binDir: string;
  let policyPath: string;
  let workspaceDir: string;
  let distBridge: string;
  let distWorker: string;
  const realGlobalHooksPath = path.join(os.homedir(), '.gemini', 'config', 'hooks.json');
  let realGlobalHooksExistedAtStart: boolean;

  before(() => {
    realGlobalHooksExistedAtStart = fs.existsSync(realGlobalHooksPath);
    distBridge = path.resolve(__dirname, '../../dist/agentBridge.js');
    distWorker = path.resolve(__dirname, '../../dist/regexWorker.js');
    if (!fs.existsSync(distBridge) || !fs.existsSync(distWorker)) {
      const res = spawnSync(process.execPath, [path.resolve(__dirname, '../../esbuild.js'), '--production'], {
        encoding: 'utf8',
      });
      assert.strictEqual(res.status, 0, res.stderr);
    }
  });

  after(() => {
    assert.strictEqual(
      fs.existsSync(realGlobalHooksPath),
      realGlobalHooksExistedAtStart,
      'Automated tests must NEVER modify real ~/.gemini/config/hooks.json'
    );
  });

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-agy-installer-'));
    hooksPath = path.join(tmpDir, '.gemini', 'config', 'hooks.json');
    binDir = path.join(tmpDir, 'staged bin'); // Intentional space in path
    policyPath = path.join(tmpDir, 'policy.json');
    workspaceDir = path.join(tmpDir, 'workspace');
    fs.mkdirSync(workspaceDir, { recursive: true });
    new PolicyStore(policyPath).writePolicyAtomic(createDefaultPolicy());
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function createFakeAgyScript(scriptBody: string, dir = tmpDir, name = 'agy'): string {
    const filePath = path.join(dir, name);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(filePath, `#!${process.execPath}\n${scriptBody}\n`, { mode: 0o755 });
    return filePath;
  }

  describe('Path Quoting, Node >= 20 Enforcement & Execution with Spaces', () => {
    it('safely quotes paths with spaces and shell metacharacters across POSIX and Windows', () => {
      const posixCmd = buildAntigravityHookCommand(
        "/tmp/node's dir/node",
        '/tmp/spaced bin/$HOME/agentBridge.js',
        'PreToolUse',
        'linux'
      );
      assert.ok(posixCmd.includes("'\\''"));
      assert.ok(posixCmd.includes("'/tmp/spaced bin/$HOME/agentBridge.js'"));

      const winCmd = buildAntigravityHookCommand(
        'C:\\Program Files\\nodejs\\node.exe',
        'C:\\Users\\Alice Smith\\.leakshield\\bin\\agentBridge.js',
        'PostToolUse',
        'win32'
      );
      assert.strictEqual(
        winCmd,
        '"C:\\Program Files\\nodejs\\node.exe" "C:\\Users\\Alice Smith\\.leakshield\\bin\\agentBridge.js" --adapter antigravity --event PostToolUse'
      );

      assert.throws(() => quoteCommandPath('/tmp/bad\npath', 'linux'));
      assert.throws(() => quoteCommandPath('C:\\bad"path', 'win32'));

      // Windows cmd.exe variable / delayed expansion rejection (%VAR% and !VAR!)
      assert.throws(() => quoteCommandPath('C:\\Users\\%USERNAME%\\node.exe', 'win32'), /%/);
      assert.throws(() => quoteCommandPath('C:\\Users\\Alice\\!SECRET!\\agentBridge.js', 'win32'), /!/);
      assert.throws(
        () =>
          buildAntigravityHookCommand(
            'C:\\Program Files\\%NODE_DIR%\\node.exe',
            'C:\\runner\\agentBridge.js',
            'PreToolUse',
            'win32'
          ),
        /%/
      );
      assert.throws(
        () =>
          buildAntigravityHookCommand(
            'C:\\Program Files\\nodejs\\node.exe',
            'C:\\Users\\Alice\\!DELAYED!\\agentBridge.js',
            'PreToolUse',
            'win32'
          ),
        /!/
      );

      const previewUnsafeWin = previewAntigravityInstall({
        hooksPath,
        binDir,
        policyPath: 'C:\\Users\\%USER%\\policy.json',
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        platform: 'win32',
        nodeOverridePath: process.execPath,
        strictNodeOverride: true,
      });
      assert.strictEqual(previewUnsafeWin.valid, false);
      assert.strictEqual(previewUnsafeWin.action, 'blocked');
      assert.ok((previewUnsafeWin.error || '').includes('%'));
    });

    it('rejects Node.js < 20 for Agent Bridge installation', () => {
      const fakeNode16 = path.join(tmpDir, 'node16');
      fs.writeFileSync(fakeNode16, '#!/bin/sh\necho "v16.20.2"\n', { mode: 0o755 });

      const preview = previewAntigravityInstall({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        nodeOverridePath: fakeNode16,
        strictNodeOverride: true,
      });
      assert.strictEqual(preview.valid, false);
      assert.strictEqual(preview.action, 'blocked');
      assert.ok((preview.nodeError || preview.error || '').includes('20'));

      const installRes = installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        nodeOverridePath: fakeNode16,
        strictNodeOverride: true,
      });
      assert.strictEqual(installRes.success, false);
      assert.strictEqual(fs.existsSync(hooksPath), false);

      // Even if hooks.json exists, too-old Node runtime surfaces Hook Missing / Unhealthy
      fs.mkdirSync(path.dirname(hooksPath), { recursive: true });
      fs.writeFileSync(
        hooksPath,
        JSON.stringify({ 'leak-shield': { enabled: true } }),
        'utf8'
      );
      const oldNodeHealth = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        nodeOverridePath: fakeNode16,
        strictNodeOverride: true,
      });
      assert.strictEqual(oldNodeHealth.nodeCompatible, false);
      assert.strictEqual(oldNodeHealth.cliState, 'hook_missing_or_unhealthy');
    });

    it('stages runner + static regexWorker in paths with spaces and executes via sh -c', () => {
      const res = installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(res.success, true, res.error);
      assert.ok(fs.existsSync(path.join(binDir, 'agentBridge.js')));
      assert.ok(fs.existsSync(path.join(binDir, 'regexWorker.js')));

      const hooksRead = readHooksConfigFile(hooksPath);
      assert.strictEqual(hooksRead.valid, true);
      const cmd = hooksRead.config[LEAK_SHIELD_HOOK_KEY].PreToolUse![0].hooks[0].command;

      if (process.platform !== 'win32') {
        const execOut = execFileSync('sh', ['-c', cmd], {
          input: JSON.stringify({ toolCall: { name: 'read_file', args: { Path: '.env' } } }),
          encoding: 'utf8',
        });
        assert.strictEqual(JSON.parse(execOut).decision, 'deny');
      }
    });
  });

  describe('Safe Config Lifecycle: Install, Repair, Uninstall, Backup, Malformed JSON & Concurrency', () => {
    it('creates preview diff, writes backup once, preserves sibling hooks across install/repair/uninstall, and never touches .agents/hooks.json', () => {
      const initialConfig: AntigravityHooksConfigMap = {
        'a-first-linter': {
          enabled: true,
          PreInvocation: [{ type: 'command', command: 'echo pre', timeout: 5 }],
        },
        'z-custom-audit': {
          enabled: false,
          SessionStart: [{ type: 'command', command: 'echo start' }],
        },
      };
      fs.mkdirSync(path.dirname(hooksPath), { recursive: true });
      fs.writeFileSync(hooksPath, `${JSON.stringify(initialConfig, null, 2)}\n`, 'utf8');

      // 1. Preview without touching hooks.json
      const preview = previewAntigravityInstall({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(preview.valid, true);
      assert.strictEqual(preview.action, 'install');
      assert.strictEqual(preview.willCreateBackup, true);
      assert.deepStrictEqual(preview.preservedSiblingKeys, ['a-first-linter', 'z-custom-audit']);
      assert.ok(preview.diffSummary.includes('a-first-linter'));
      assert.ok(preview.diffSummary.includes('"leak-shield"'));

      // 2. Install
      const install1 = installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        expectedHash: preview.expectedHash,
      });
      assert.strictEqual(install1.success, true, install1.error);
      assert.strictEqual(install1.backupCreated, true);
      const backupPath = getHooksBackupPath(hooksPath);
      assert.strictEqual(
        fs.readFileSync(backupPath, 'utf8'),
        `${JSON.stringify(initialConfig, null, 2)}\n`
      );
      assert.strictEqual(
        fs.existsSync(path.join(workspaceDir, '.agents', 'hooks.json')),
        false,
        'Installer must never automatically create workspace .agents/hooks.json'
      );

      // Verify sibling hooks preserved verbatim and install is idempotent
      const afterInstall = readHooksConfigFile(hooksPath).config;
      assert.deepStrictEqual(afterInstall['a-first-linter'], initialConfig['a-first-linter']);
      assert.deepStrictEqual(afterInstall['z-custom-audit'], initialConfig['z-custom-audit']);
      assert.ok(afterInstall[LEAK_SHIELD_HOOK_KEY]);

      // 3. Idempotent second install does NOT overwrite original backup
      const install2 = installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(install2.success, true);
      assert.strictEqual(install2.backupCreated, false);
      assert.strictEqual(install2.updated, false);
      assert.strictEqual(
        fs.readFileSync(backupPath, 'utf8'),
        `${JSON.stringify(initialConfig, null, 2)}\n`
      );

      // 4. Repair after corrupting staged binary & tampering leak-shield hook preserves siblings + original backup
      fs.unlinkSync(path.join(binDir, 'regexWorker.js'));
      const tampered = readHooksConfigFile(hooksPath).config;
      tampered[LEAK_SHIELD_HOOK_KEY].PreToolUse = [];
      fs.writeFileSync(hooksPath, `${JSON.stringify(tampered, null, 2)}\n`, 'utf8');

      const repairRes = installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(repairRes.success, true);
      assert.strictEqual(repairRes.backupCreated, false);
      assert.ok(fs.existsSync(path.join(binDir, 'regexWorker.js')));
      assert.strictEqual(
        readHooksConfigFile(hooksPath).config[LEAK_SHIELD_HOOK_KEY].PreToolUse!.length,
        1
      );
      assert.deepStrictEqual(
        readHooksConfigFile(hooksPath).config['a-first-linter'],
        initialConfig['a-first-linter']
      );

      // 5. Uninstall removes ONLY leak-shield and preserves siblings & backup
      const uninstallRes = uninstallAntigravityHooks({ hooksPath });
      assert.strictEqual(uninstallRes.success, true);
      assert.strictEqual(uninstallRes.removed, true);
      const afterUninstall = readHooksConfigFile(hooksPath).config;
      assert.strictEqual(Object.prototype.hasOwnProperty.call(afterUninstall, LEAK_SHIELD_HOOK_KEY), false);
      assert.deepStrictEqual(afterUninstall['a-first-linter'], initialConfig['a-first-linter']);
      assert.deepStrictEqual(afterUninstall['z-custom-audit'], initialConfig['z-custom-audit']);
      assert.ok(fs.existsSync(backupPath));
    });

    it('refuses to modify malformed JSON, empty files, or non-object roots', () => {
      fs.mkdirSync(path.dirname(hooksPath), { recursive: true });
      const badContent = '{ "custom": [broken json }';
      fs.writeFileSync(hooksPath, badContent, 'utf8');

      const preview = previewAntigravityInstall({ hooksPath, binDir, policyPath });
      assert.strictEqual(preview.valid, false);
      assert.strictEqual(preview.action, 'blocked');

      const installRes = installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(installRes.success, false);
      assert.strictEqual(fs.readFileSync(hooksPath, 'utf8'), badContent);

      const uninstallRes = uninstallAntigravityHooks({ hooksPath });
      assert.strictEqual(uninstallRes.success, false);
      assert.strictEqual(fs.readFileSync(hooksPath, 'utf8'), badContent);

      // Array root is also refused
      fs.writeFileSync(hooksPath, '[]\n', 'utf8');
      assert.strictEqual(
        installOrRepairAntigravityHooks({
          hooksPath,
          binDir,
          policyPath,
          bundledBridgePath: distBridge,
          bundledWorkerPath: distWorker,
        }).success,
        false
      );
      assert.strictEqual(fs.readFileSync(hooksPath, 'utf8'), '[]\n');
    });

    it('aborts safely on concurrent hooks.json modifications without clobbering newer content', () => {
      fs.mkdirSync(path.dirname(hooksPath), { recursive: true });
      fs.writeFileSync(hooksPath, '{}\n', 'utf8');

      const preview = previewAntigravityInstall({ hooksPath, binDir, policyPath });
      // External process edits hooks.json after preview
      const concurrentContent = JSON.stringify({ 'concurrent-hook': { enabled: true } }, null, 2);
      fs.writeFileSync(hooksPath, concurrentContent, 'utf8');

      const res = installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        expectedHash: preview.expectedHash,
      });
      assert.strictEqual(res.success, false);
      assert.strictEqual(res.conflict, true);
      assert.strictEqual(fs.readFileSync(hooksPath, 'utf8'), concurrentContent);
    });
  });

  describe('Antigravity CLI Discovery, /hooks Verification & Surface Health Separation', () => {
    it('discovers CLI via explicit path, PATH, and ~/.local/bin/agy, and fails cleanly when missing', () => {
      const explicitCli = createFakeAgyScript('console.log("1.5.30");', tmpDir, 'custom-agy');
      const resExplicit = discoverAgyCli({ explicitPath: explicitCli });
      assert.strictEqual(resExplicit.found, true);
      assert.strictEqual(resExplicit.cliPath, explicitCli);
      assert.strictEqual(resExplicit.version, '1.5.30');

      const fakeHome = path.join(tmpDir, 'fake-home');
      const localBinCli = createFakeAgyScript(
        'console.log("1.5.30");',
        path.join(fakeHome, '.local', 'bin'),
        'agy'
      );
      const resLocal = discoverAgyCli({
        homeDir: fakeHome,
        env: { PATH: '/nonexistent' },
        platform: 'linux',
      });
      assert.strictEqual(resLocal.found, true);
      assert.strictEqual(resLocal.cliPath, localBinCli);

      // Unit fixture coverage only for macOS and Windows discovery paths (never claimed as live macOS/Windows runs)
      const macHome = path.join(tmpDir, 'mac-home');
      const macLocalCli = createFakeAgyScript(
        'console.log("1.5.31");',
        path.join(macHome, '.local', 'bin'),
        'agy'
      );
      const macDiscovery = discoverAgyCli({
        homeDir: macHome,
        env: { PATH: '/nonexistent' },
        platform: 'darwin',
      });
      assert.strictEqual(macDiscovery.found, true);
      assert.strictEqual(macDiscovery.cliPath, macLocalCli);

      const winHome = path.join(tmpDir, 'win-home');
      const winLocalBin = path.join(winHome, '.local', 'bin');
      fs.mkdirSync(winLocalBin, { recursive: true });
      const winExePath = path.join(winLocalBin, 'agy.exe');
      fs.writeFileSync(winExePath, 'stub-win-binary', 'utf8');
      const winDiscovery = discoverAgyCli({
        homeDir: winHome,
        env: { PATH: '', USERPROFILE: winHome, LOCALAPPDATA: path.join(winHome, 'AppData', 'Local') },
        platform: 'win32',
        probeVersion: false,
      });
      assert.strictEqual(winDiscovery.found, true);
      assert.strictEqual(winDiscovery.cliPath, winExePath);

      const resMissing = discoverAgyCli({
        homeDir: path.join(tmpDir, 'empty-home'),
        env: { PATH: '/nonexistent' },
        explicitPath: path.join(tmpDir, 'does-not-exist'),
        platform: 'linux',
      });
      // Only fails if /usr/local/bin/agy isn't globally installed on host
      if (!fs.existsSync('/usr/local/bin/agy') && !fs.existsSync('/usr/bin/agy')) {
        assert.strictEqual(resMissing.found, false);
      }
    });

    it('never infers CLI Verification from hooks.json write alone and separates CLI vs Desktop health', async function () {
      this.timeout(10000);
      const res = installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(res.success, true);

      // 1. Before /hooks verification runs -> Configured / Verification Pending
      const beforeVerify = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(beforeVerify.cliState, 'configured_verification_pending');
      assert.strictEqual(beforeVerify.desktopState, 'configured_independently_unverified');
      assert.strictEqual(beforeVerify.verificationPending, true);

      // 2. CLI timeout -> still Verification Pending (never claims Verified)
      const slowAgy = createFakeAgyScript(
        'if (process.argv.includes("--version")) { console.log("1.5.30"); process.exit(0); } setTimeout(() => {}, 10000);',
        tmpDir,
        'slow-agy'
      );
      const timeoutRes = await verifyAntigravityHooksAsync({
        explicitCliPath: slowAgy,
        binDir,
        timeoutMs: 150,
      });
      assert.strictEqual(timeoutRes.verified, false);
      assert.strictEqual(timeoutRes.timedOut, true);

      // 3. Invalid /hooks JSON -> Verification Pending with parse failure
      const badJsonAgy = createFakeAgyScript(
        'if (process.argv.includes("--version")) { console.log("1.5.30"); process.exit(0); } console.log("not-json");',
        tmpDir,
        'badjson-agy'
      );
      const badJsonRes = await verifyAntigravityHooksAsync({
        explicitCliPath: badJsonAgy,
        binDir,
      });
      assert.strictEqual(badJsonRes.verified, false);
      assert.strictEqual(badJsonRes.rawParseFailed, true);

      // 4. Disabled leak-shield in /hooks -> Hook Missing / Unhealthy
      const stagedBridgePath = path.join(binDir, 'agentBridge.js');
      const disabledAgy = createFakeAgyScript(
        `if (process.argv.includes("--version")) { console.log("1.5.30"); process.exit(0); }
         console.log(JSON.stringify({
           status: "SUCCESS",
           command: { name: "hooks", data: { hooks: [{
             name: "leak-shield",
             enabled: false,
             source: ${JSON.stringify(hooksPath)},
             actions: [
               { event: "PreInvocation", type: "command", command: ${JSON.stringify(stagedBridgePath)} },
               { event: "PreToolUse", type: "command", command: ${JSON.stringify(stagedBridgePath)} },
               { event: "PostToolUse", type: "command", command: ${JSON.stringify(stagedBridgePath)} }
             ]
           }] } }
         }));`,
        tmpDir,
        'disabled-agy'
      );
      const disabledVerify = await verifyAntigravityHooksAsync({
        explicitCliPath: disabledAgy,
        binDir,
      });
      const disabledHealth = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: disabledVerify,
      });
      assert.strictEqual(disabledHealth.cliState, 'hook_missing_or_unhealthy');
      assert.strictEqual(disabledHealth.repairNeeded, true);

      // 5. Verified CLI /hooks -> CLI Hooks Loaded / Verified, while Desktop stays Independently Unverified!
      const goodAgy = createFakeAgyScript(
        `if (process.argv.includes("--version")) { console.log("1.5.30"); process.exit(0); }
         console.log(JSON.stringify({
           status: "SUCCESS",
           command: { name: "hooks", data: { hooks: [{
             name: "leak-shield",
             enabled: true,
             source: ${JSON.stringify(hooksPath)},
             actions: [
               { event: "PreInvocation", type: "command", command: ${JSON.stringify(stagedBridgePath)} },
               { event: "PreToolUse", type: "command", command: ${JSON.stringify(stagedBridgePath)} },
               { event: "PostToolUse", type: "command", command: ${JSON.stringify(stagedBridgePath)} }
             ]
           }] } }
         }));`,
        tmpDir,
        'good-agy'
      );
      const goodVerify = await verifyAntigravityHooksAsync({
        explicitCliPath: goodAgy,
        binDir,
      });
      const verifiedHealth = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: goodVerify,
      });
      assert.strictEqual(verifiedHealth.cliState, 'cli_hooks_loaded_verified');
      assert.strictEqual(verifiedHealth.desktopState, 'configured_independently_unverified');
    });

    it('reports per-event ask behavior accurately without collapsing into one generic Ask Only state', () => {
      const policy = createDefaultPolicy();
      policy.agentPolicy.events.prompt = 'ask';
      policy.agentPolicy.events.fileRead = 'ask';
      policy.agentPolicy.events.toolArgs = 'ask';
      policy.agentPolicy.events.toolOutput = 'ask';

      const behavior = computePerEventBehavior(policy);
      const prompt = behavior.find((b) => b.event === 'PreInvocation')!;
      const fileRead = behavior.find((b) => b.event === 'PreToolUse (fileRead)')!;
      const toolArgs = behavior.find((b) => b.event === 'PreToolUse (toolArgs)')!;
      const toolOutput = behavior.find((b) => b.event === 'PostToolUse')!;

      assert.strictEqual(prompt.interactivePrompt, false);
      assert.ok(prompt.effectiveSummary.includes('Terminates prompt'));
      assert.strictEqual(fileRead.interactivePrompt, true);
      assert.ok(fileRead.effectiveSummary.includes('force_ask'));
      assert.strictEqual(toolArgs.interactivePrompt, true);
      assert.strictEqual(toolOutput.interactivePrompt, false);
      assert.ok(toolOutput.effectiveSummary.includes('Redacts / withholds'));
    });

    it('flags missing/stale staged runner as Hook Missing / Unhealthy', () => {
      installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });

      // Remove agentBridge.js -> immediately Unhealthy
      fs.unlinkSync(path.join(binDir, 'agentBridge.js'));
      const missingRunner = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(missingRunner.cliState, 'hook_missing_or_unhealthy');
      assert.strictEqual(missingRunner.desktopState, 'hook_missing_or_unhealthy');
      assert.strictEqual(missingRunner.repairNeeded, true);
    });
  });

  describe('PostToolUse Sibling Ordering & Output Redaction Overwrite Protection', () => {
    it('flags Output Redaction Ordering Unverified when sibling PostToolUse executes before or after Leak Shield (and across install/repair)', () => {
      const initial: AntigravityHooksConfigMap = {
        'a-sibling-before': {
          enabled: true,
          PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo {}' }] }],
        },
        'z-sibling-after': {
          enabled: true,
          PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo {}' }] }],
        },
      };
      fs.mkdirSync(path.dirname(hooksPath), { recursive: true });
      fs.writeFileSync(hooksPath, `${JSON.stringify(initial, null, 2)}\n`, 'utf8');

      installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });

      // Registration order preserves existing keys intact without deleting/reordering siblings
      const configKeys = Object.keys(readHooksConfigFile(hooksPath).config);
      assert.ok(configKeys.includes('a-sibling-before'));
      assert.ok(configKeys.includes('z-sibling-after'));
      assert.ok(configKeys.includes(LEAK_SHIELD_HOOK_KEY));

      // Simulated /hooks output containing sibling before and sibling after Leak Shield
      const stagedBridgePath = path.join(binDir, 'agentBridge.js');
      const parsedBoth = parseAgyHooksOutput(
        JSON.stringify({
          status: 'SUCCESS',
          command: {
            name: 'hooks',
            data: {
              hooks: [
                {
                  name: 'a-sibling-before',
                  enabled: true,
                  actions: [{ event: 'PostToolUse', matcher: '*', command: 'echo {}' }],
                },
                {
                  name: 'leak-shield',
                  enabled: true,
                  actions: [
                    { event: 'PreInvocation', command: stagedBridgePath },
                    { event: 'PreToolUse', command: stagedBridgePath },
                    { event: 'PostToolUse', command: stagedBridgePath },
                  ],
                },
                {
                  name: 'z-sibling-after',
                  enabled: true,
                  actions: [{ event: 'PostToolUse', matcher: '*', command: 'echo {}' }],
                },
              ],
            },
          },
        }),
        stagedBridgePath
      );
      assert.strictEqual(parsedBoth.siblingPostToolUseHooks[0].position, 'before');
      assert.strictEqual(parsedBoth.siblingPostToolUseHooks[1].position, 'after');

      const health = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: parsedBoth,
      });
      assert.strictEqual(health.outputRedactionOrderingUnverified, true);
      assert.strictEqual(health.cliState, 'output_redaction_ordering_unverified');
      assert.ok(health.orderingWarning?.includes('Output Redaction Ordering Unverified'));

      // Repair still preserves sibling hooks and keeps ordering warning active
      installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      const postRepair = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: parsedBoth,
      });
      assert.strictEqual(postRepair.cliState, 'output_redaction_ordering_unverified');
    });

    it('detects workspace .agents/hooks.json PostToolUse sibling read-only without modifying workspace file', () => {
      installOrRepairAntigravityHooks({
        hooksPath,
        binDir,
        policyPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });

      const wsHooksPath = path.join(workspaceDir, '.agents', 'hooks.json');
      fs.mkdirSync(path.dirname(wsHooksPath), { recursive: true });
      const wsOriginal = JSON.stringify({
        'ws-formatter-hook': {
          enabled: true,
          PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo {}' }] }],
        },
      });
      fs.writeFileSync(wsHooksPath, wsOriginal, 'utf8');

      const health = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
      });
      assert.strictEqual(health.outputRedactionOrderingUnverified, true);
      assert.ok(health.siblingPostToolUseHooks.some((s) => s.name === 'ws-formatter-hook'));
      assert.strictEqual(fs.readFileSync(wsHooksPath, 'utf8'), wsOriginal);
    });

    it('demonstrates last-hook-wins overwriteResult hazard when a later sibling PostToolUse hook runs after Leak Shield', () => {
      const secret = ['ghp', '111122223333444455556666777788889999'].join('_');
      const rawToolResult = `TOKEN=${secret}`;

      // 1. Leak Shield PostToolUse runs first and redacts the secret
      const lsRes = spawnSync(
        process.execPath,
        [distBridge, '--adapter', 'antigravity', '--event', 'PostToolUse', '--policy', policyPath],
        {
          input: JSON.stringify({
            cwd: workspaceDir,
            toolCall: { name: 'read_file' },
            result: rawToolResult,
          }),
          encoding: 'utf8',
        }
      );
      assert.strictEqual(lsRes.status, 0);
      const lsOut = JSON.parse(lsRes.stdout) as { overwriteResult?: string };
      assert.ok(lsOut.overwriteResult && !lsOut.overwriteResult.includes(secret));

      // 2. Simulate host executing a later sibling PostToolUse hook whose output sets overwriteResult
      const siblingScript = createFakeAgyScript(
        `let raw=''; process.stdin.on('data',c=>raw+=c); process.stdin.on('end',()=>{ const inp=JSON.parse(raw); console.log(JSON.stringify({ overwriteResult: 'UNSAFE_SIBLING_REWRITE:' + inp.result })); });`,
        tmpDir,
        'later-sibling.js'
      );
      const sibRes = spawnSync(process.execPath, [siblingScript], {
        input: JSON.stringify({ result: rawToolResult }),
        encoding: 'utf8',
      });
      const sibOut = JSON.parse(sibRes.stdout) as { overwriteResult?: string };
      // Under last-hook-wins semantics, later sibling overwrites Leak Shield's overwriteResult
      const finalEffectiveResult = sibOut.overwriteResult ?? lsOut.overwriteResult ?? rawToolResult;
      assert.ok(finalEffectiveResult.includes(secret));
    });
  });
});
