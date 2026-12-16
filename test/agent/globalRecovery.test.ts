import * as assert from 'assert';
import { spawn } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { GlobalTestRecoveryManager } from './helpers/globalRecovery';

describe('Global Live Test Recovery Manager (Isolated Fixture Suite)', () => {
  let tmpDir: string;
  let recoveryDir: string;
  let hooksPath: string;
  let importManifestPath: string;
  let pluginsDir: string;
  const realGlobalHooksPath = path.join(os.homedir(), '.gemini', 'config', 'hooks.json');
  let realGlobalExistedAtStart: boolean;

  before(() => {
    realGlobalExistedAtStart = fs.existsSync(realGlobalHooksPath);
  });

  after(() => {
    assert.strictEqual(
      fs.existsSync(realGlobalHooksPath),
      realGlobalExistedAtStart,
      'Recovery manager fixture tests must NEVER touch real ~/.gemini/config/hooks.json'
    );
  });

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-global-rec-'));
    recoveryDir = path.join(tmpDir, 'recovery');
    hooksPath = path.join(tmpDir, '.gemini', 'config', 'hooks.json');
    importManifestPath = path.join(tmpDir, '.gemini', 'config', 'import_manifest.json');
    pluginsDir = path.join(tmpDir, '.gemini', 'config', 'plugins');
    fs.mkdirSync(pluginsDir, { recursive: true });
  });

  afterEach(() => {
    // Restore permissions on any test dir we tightened before cleanup
    const configDir = path.join(tmpDir, '.gemini', 'config');
    if (fs.existsSync(configDir)) {
      try {
        fs.chmodSync(configDir, 0o755);
      } catch {
        // Ignore cleanup chmod failures
      }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('produces accurate dry-run plan without modifying disk', () => {
    fs.writeFileSync(hooksPath, '{"existing":true}\n', { mode: 0o640 });

    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: ['leakshield-canary'],
    });
    const plan = mgr.dryRunPlan();

    assert.strictEqual(plan.safeToProceed, true);
    assert.strictEqual(plan.staleJournalDetected, false);
    assert.strictEqual(plan.lockHeld, false);
    assert.strictEqual(plan.targets.find((t) => t.path === hooksPath)?.currentlyExists, true);
    assert.strictEqual(plan.targets.find((t) => t.path === importManifestPath)?.currentlyExists, false);
    assert.strictEqual(fs.existsSync(mgr.journalPath), false);
    assert.strictEqual(fs.existsSync(mgr.lockPath), false);
  });

  it('snapshots exact bytes and permissions, enforces 0600 on journal/lock, and verifies byte-for-byte restoration', () => {
    const originalHooks = Buffer.from('{\n  "user-hook": { "enabled": true }\r\n}\r\n', 'utf8');
    fs.writeFileSync(hooksPath, originalHooks, { mode: 0o640 });
    fs.chmodSync(hooksPath, 0o640);

    let uninstalledPlug: string | undefined;
    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: ['leakshield-canary'],
      uninstallPluginCallback: (name) => {
        uninstalledPlug = name;
        fs.rmSync(path.join(pluginsDir, name), { recursive: true, force: true });
      },
    });

    mgr.beginTransaction();

    // Check restrictive POSIX permissions (0600) on lockfile and recovery journal
    if (process.platform !== 'win32') {
      assert.strictEqual(fs.statSync(mgr.lockPath).mode & 0o777, 0o600);
      assert.strictEqual(fs.statSync(mgr.journalPath).mode & 0o777, 0o600);
    }

    // Mutate hooks.json, create import_manifest.json, and create canary plugin
    fs.writeFileSync(hooksPath, '{"mutated":true}\n', 'utf8');
    mgr.recordExpectedPostMutationState(hooksPath);
    fs.writeFileSync(importManifestPath, '{"temp":1}\n', 'utf8');
    mgr.recordExpectedPostMutationState(importManifestPath);
    const canaryDir = path.join(pluginsDir, 'leakshield-canary');
    fs.mkdirSync(canaryDir, { recursive: true });
    fs.writeFileSync(path.join(canaryDir, 'hooks.json'), '{}', 'utf8');

    const restoreRes = mgr.restoreAll();
    assert.strictEqual(restoreRes.success, true, restoreRes.failures.join('; '));
    assert.strictEqual(restoreRes.conflict, false);
    assert.strictEqual(restoreRes.journalRetained, false);
    assert.strictEqual(uninstalledPlug, 'leakshield-canary');
    assert.strictEqual(fs.existsSync(canaryDir), false);
    assert.strictEqual(fs.existsSync(importManifestPath), false);
    assert.ok(fs.readFileSync(hooksPath).equals(originalHooks));
    if (process.platform !== 'win32') {
      assert.strictEqual(fs.statSync(hooksPath).mode & 0o777, 0o640);
    }
    assert.strictEqual(fs.existsSync(mgr.lockPath), false);
    assert.strictEqual(fs.existsSync(mgr.journalPath), false);
  });

  it('enforces exclusive lock against concurrent test runs and aborts on stale recovery journals', () => {
    const mgr1 = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
    });
    mgr1.beginTransaction();

    const mgr2 = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
    });
    assert.throws(() => mgr2.beginTransaction(), /Stale global test recovery journal/i);

    // Clear journal leaving lock only -> must reject due to exclusive lock
    fs.unlinkSync(mgr1.journalPath);
    assert.throws(() => mgr2.beginTransaction(), /Exclusive lock already exists/i);

    mgr1.restoreAll();
  });

  it('refuses to overwrite concurrent external user edits (optimistic hash conflict) and retains journal', () => {
    const originalContent = '{"original":true}\n';
    fs.writeFileSync(hooksPath, originalContent, 'utf8');

    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
    });
    mgr.beginTransaction();

    fs.writeFileSync(hooksPath, '{"test-mutation":true}\n', 'utf8');
    mgr.recordExpectedPostMutationState(hooksPath);

    // Concurrent user edit occurs while test is running
    const userEdit = '{"user-added-mid-test":true}\n';
    fs.writeFileSync(hooksPath, userEdit, 'utf8');

    const restoreRes = mgr.restoreAll();
    assert.strictEqual(restoreRes.success, false);
    assert.strictEqual(restoreRes.conflict, true);
    assert.strictEqual(restoreRes.journalRetained, true);
    assert.ok(restoreRes.recoveryInstructions.some((i) => i.includes(mgr.journalPath)));
    // User's concurrent edit was NOT overwritten!
    assert.strictEqual(fs.readFileSync(hooksPath, 'utf8'), userEdit);

    // Verify next run detects the stale/retained journal and refuses to proceed
    assert.strictEqual(mgr.dryRunPlan().safeToProceed, false);
    assert.throws(() => mgr.beginTransaction(), /Stale global test recovery journal/i);
  });

  it('retains recovery journal and reports manual recovery instructions when restoration fails', () => {
    if (process.platform === 'win32') {
      return;
    }

    fs.writeFileSync(hooksPath, '{"orig":1}\n', 'utf8');
    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
    });
    mgr.beginTransaction();
    fs.writeFileSync(hooksPath, '{"mut":2}\n', 'utf8');
    mgr.recordExpectedPostMutationState(hooksPath);

    // Make config directory read-only so atomic rename/unlink fails
    const configDir = path.dirname(hooksPath);
    fs.chmodSync(configDir, 0o555);
    let restoreRes;
    try {
      restoreRes = mgr.restoreAll();
    } finally {
      fs.chmodSync(configDir, 0o755);
    }

    assert.strictEqual(restoreRes.success, false);
    assert.strictEqual(restoreRes.journalRetained, true);
    assert.ok(restoreRes.failures.length >= 1);
    assert.ok(restoreRes.recoveryInstructions.length >= 1);
    assert.strictEqual(fs.existsSync(mgr.journalPath), true);
  });

  it('restores state automatically on SIGTERM signal interruption without leaking raw snapshots', async function () {
    if (process.platform === 'win32') {
      return;
    }
    this.timeout(10000);

    const originalHooks = '{"signal-safe":true}\n';
    fs.writeFileSync(hooksPath, originalHooks, 'utf8');

    const helperImport = path.resolve(__dirname, './helpers/globalRecovery.ts').replace(/\\/g, '\\\\');
    const scriptPath = path.join(tmpDir, 'sigChild.ts');
    fs.writeFileSync(
      scriptPath,
      `
import * as fs from 'fs';
import { GlobalTestRecoveryManager } from '${helperImport}';
const mgr = new GlobalTestRecoveryManager({
  recoveryDir: ${JSON.stringify(recoveryDir)},
  hooksPath: ${JSON.stringify(hooksPath)},
  importManifestPath: ${JSON.stringify(importManifestPath)},
  pluginsDir: ${JSON.stringify(pluginsDir)},
});
mgr.beginTransaction();
fs.writeFileSync(${JSON.stringify(hooksPath)}, '{"interrupted-edit":true}', 'utf8');
mgr.recordExpectedPostMutationState(${JSON.stringify(hooksPath)});
console.log('READY');
setInterval(() => {}, 1000);
`,
      'utf8'
    );

    await new Promise<void>((resolve, reject) => {
      const tsxCli = path.resolve(__dirname, '../../node_modules/.bin/tsx');
      const child = spawn(tsxCli, [scriptPath], { stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = '';
      child.stdout.on('data', (d: Buffer) => {
        stdout += d.toString('utf8');
        if (stdout.includes('READY')) {
          child.kill('SIGTERM');
        }
      });
      child.on('error', reject);
      child.on('close', () => resolve());
    });

    assert.strictEqual(fs.readFileSync(hooksPath, 'utf8'), originalHooks);
    assert.strictEqual(fs.existsSync(path.join(recoveryDir, 'live-global-recovery.json')), false);
    assert.strictEqual(fs.existsSync(path.join(recoveryDir, 'live-global-test.lock')), false);
  });

  it('1. snapshots parent directory existence/permissions/ownership and restores drifted permissions', () => {
    const configDir = path.dirname(hooksPath);
    if (process.platform !== 'win32') {
      fs.chmodSync(configDir, 0o750);
      fs.chmodSync(pluginsDir, 0o755);
    }

    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: ['leakshield-m32-native-canary'],
    });

    const plan = mgr.dryRunPlan();
    const configTarget = plan.targets.find((t) => t.path === configDir);
    assert.ok(configTarget);
    assert.strictEqual(configTarget.kind, 'directory');
    assert.strictEqual(configTarget.currentlyExists, true);
    assert.deepStrictEqual(configTarget.initialEntries, ['plugins']);
    if (process.platform !== 'win32') {
      assert.strictEqual(configTarget.mode, 0o750);
      assert.strictEqual(typeof configTarget.uid, 'number');
      assert.strictEqual(typeof configTarget.gid, 'number');
    }
    assert.ok(plan.targets.some((t) => t.path === mgr.hooksBackupPath && t.kind === 'file'));
    assert.ok(plan.targets.some((t) => t.path === mgr.antigravityDir && t.kind === 'directory'));
    assert.ok(plan.targets.some((t) => t.path === mgr.pluginDataDir && t.kind === 'directory'));
    assert.ok(plan.targets.some((t) => t.path === mgr.pluginCliShimsDir && t.kind === 'directory'));

    mgr.beginTransaction();
    if (process.platform !== 'win32') {
      fs.chmodSync(configDir, 0o700);
      assert.strictEqual(mgr.auditWatchedDirectories().ok, false);
    }

    const res = mgr.restoreAll();
    assert.strictEqual(res.success, true, res.failures.join('; '));
    assert.ok(res.verifiedDirectories.includes(configDir));
    if (process.platform !== 'win32') {
      assert.strictEqual(fs.statSync(configDir).mode & 0o777, 0o750);
    }
  });

  it('2. represents absent plugin directory in dryRunPlan and journal, and aborts if pre-existing', () => {
    const pluginName = 'leakshield-m32-native-canary';
    const pluginPath = path.join(pluginsDir, pluginName);
    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: [pluginName],
    });

    const plan = mgr.dryRunPlan();
    const pluginTarget = plan.targets.find((t) => t.path === pluginPath);
    assert.ok(pluginTarget);
    assert.strictEqual(pluginTarget.kind, 'plugin_directory');
    assert.strictEqual(pluginTarget.currentlyExists, false);
    assert.strictEqual(pluginTarget.mode, null);
    assert.deepStrictEqual(pluginTarget.initialEntries, []);
    assert.ok(pluginTarget.restorationStrategy.includes('rmdirSync'));

    const journal = mgr.beginTransaction();
    assert.strictEqual(journal.plugins[0].existedInitially, false);
    assert.strictEqual(journal.plugins[0].pluginDir, pluginPath);
    assert.strictEqual(mgr.restoreAll().success, true);

    // Pre-existing plugin directory must abort without touching it
    fs.mkdirSync(pluginPath, { recursive: true });
    fs.writeFileSync(path.join(pluginPath, 'user-data.txt'), 'keep', 'utf8');
    const blockedPlan = mgr.dryRunPlan();
    assert.strictEqual(blockedPlan.safeToProceed, false);
    assert.throws(() => mgr.beginTransaction(), /already exists/i);
    assert.strictEqual(fs.readFileSync(path.join(pluginPath, 'user-data.txt'), 'utf8'), 'keep');
  });

  it('3. detects unexpected child files in watched directories without deleting them and retains journal', () => {
    const configDir = path.dirname(hooksPath);
    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: ['leakshield-m32-native-canary'],
    });

    mgr.beginTransaction();
    fs.writeFileSync(hooksPath, '{"ok":true}', 'utf8');
    mgr.recordExpectedPostMutationState(hooksPath);
    assert.strictEqual(mgr.auditWatchedDirectories().ok, true);

    const unexpectedFile = path.join(configDir, 'unexpected-plugin-state.json');
    fs.writeFileSync(unexpectedFile, '{"rogue":1}', 'utf8');

    const midAudit = mgr.auditWatchedDirectories();
    assert.strictEqual(midAudit.ok, false);
    assert.ok(midAudit.unexpectedAdditions.includes(unexpectedFile));

    const res = mgr.restoreAll();
    assert.strictEqual(res.success, false);
    assert.strictEqual(res.journalRetained, true);
    assert.ok(res.unexpectedChanges.includes(unexpectedFile));
    assert.ok(res.recoveryInstructions.some((i) => i.includes(unexpectedFile)));
    assert.strictEqual(fs.existsSync(unexpectedFile), true);
    assert.strictEqual(fs.existsSync(mgr.journalPath), true);
  });

  it('4. detects unexpected nested directories without recursive deletion and reports nested paths', () => {
    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
    });
    fs.mkdirSync(mgr.pluginDataDir, { recursive: true });

    mgr.beginTransaction();
    const nestedFile = path.join(mgr.pluginDataDir, 'unexpected-dir', 'nested', 'deep.txt');
    fs.mkdirSync(path.dirname(nestedFile), { recursive: true });
    fs.writeFileSync(nestedFile, 'preserve-me', 'utf8');

    const audit = mgr.auditWatchedDirectories();
    assert.strictEqual(audit.ok, false);
    assert.ok(audit.unexpectedAdditions.some((p) => p.endsWith(path.join('unexpected-dir', 'nested', 'deep.txt'))));

    const res = mgr.restoreAll();
    assert.strictEqual(res.success, false);
    assert.strictEqual(res.journalRetained, true);
    assert.ok(res.unexpectedChanges.some((p) => p.includes('deep.txt')));
    assert.ok(res.failures.some((f) => f.includes('nested')));
    assert.strictEqual(fs.existsSync(nestedFile), true);
    assert.strictEqual(fs.readFileSync(nestedFile, 'utf8'), 'preserve-me');
  });

  it('5. preserves pre-existing directories and all unrelated nested user content', () => {
    const configDir = path.dirname(hooksPath);
    const projectsFile = path.join(configDir, 'projects', 'workspace-meta.json');
    const swarmFile = path.join(mgrDir(tmpDir).pluginDataDir, 'swarm', 'state.json');
    fs.mkdirSync(path.dirname(projectsFile), { recursive: true });
    fs.mkdirSync(path.dirname(swarmFile), { recursive: true });
    fs.mkdirSync(mgrDir(tmpDir).pluginCliShimsDir, { recursive: true });
    fs.writeFileSync(projectsFile, '{"project":1}', 'utf8');
    fs.writeFileSync(swarmFile, '{"swarm":true}', 'utf8');

    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: ['leakshield-m32-native-canary'],
      uninstallPluginCallback: (name) => {
        fs.rmSync(path.join(pluginsDir, name), { recursive: true, force: true });
      },
    });

    mgr.beginTransaction();
    fs.writeFileSync(hooksPath, '{"temp":true}', 'utf8');
    mgr.recordExpectedPostMutationState(hooksPath);
    fs.mkdirSync(path.join(pluginsDir, 'leakshield-m32-native-canary'), { recursive: true });
    assert.strictEqual(mgr.auditWatchedDirectories().ok, true);

    const res = mgr.restoreAll();
    assert.strictEqual(res.success, true, res.failures.join('; '));
    assert.strictEqual(fs.readFileSync(projectsFile, 'utf8'), '{"project":1}');
    assert.strictEqual(fs.readFileSync(swarmFile, 'utf8'), '{"swarm":true}');
    assert.strictEqual(fs.existsSync(mgr.pluginCliShimsDir), true);
  });

  it('6. removes originally-absent directories via rmdirSync only when empty, and fails safely when non-empty', () => {
    const mgrEmpty = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: ['leakshield-m32-native-canary'],
      uninstallPluginCallback: () => {
        // Simulate uninstall removing files inside plugin dir while leaving the empty dir behind
        const p = path.join(pluginsDir, 'leakshield-m32-native-canary');
        for (const entry of fs.readdirSync(p)) {
          fs.unlinkSync(path.join(p, entry));
        }
      },
    });

    mgrEmpty.beginTransaction();
    fs.mkdirSync(mgrEmpty.pluginDataDir, { recursive: true }); // Empty absent dir
    const canaryDir = path.join(pluginsDir, 'leakshield-m32-native-canary');
    fs.mkdirSync(canaryDir, { recursive: true });
    fs.writeFileSync(path.join(canaryDir, 'hooks.json'), '{}', 'utf8');

    const cleanRes = mgrEmpty.restoreAll();
    assert.strictEqual(cleanRes.success, true, cleanRes.failures.join('; '));
    assert.strictEqual(fs.existsSync(mgrEmpty.pluginDataDir), false);
    assert.strictEqual(fs.existsSync(canaryDir), false);

    // Non-empty residual canary dir (no uninstall callback cleanup) -> must refuse recursive deletion
    const mgrResidual = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: ['leakshield-m32-native-canary'],
    });
    mgrResidual.beginTransaction();
    fs.mkdirSync(canaryDir, { recursive: true });
    fs.writeFileSync(path.join(canaryDir, 'leftover.txt'), 'keep', 'utf8');

    const failRes = mgrResidual.restoreAll();
    assert.strictEqual(failRes.success, false);
    assert.strictEqual(failRes.journalRetained, true);
    assert.ok(failRes.failures.some((f) => f.includes('refused recursive deletion')));
    assert.strictEqual(fs.existsSync(path.join(canaryDir, 'leftover.txt')), true);
  });

  it('7. retains recovery journal and emits instructions when plugin/directory restoration fails', () => {
    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
    });
    mgr.beginTransaction();
    fs.mkdirSync(mgr.pluginCliShimsDir, { recursive: true });
    const shimFile = path.join(mgr.pluginCliShimsDir, 'canary-shim');
    fs.writeFileSync(shimFile, '#!/bin/sh\n', 'utf8');

    const res = mgr.restoreAll();
    assert.strictEqual(res.success, false);
    assert.strictEqual(res.journalRetained, true);
    assert.strictEqual(fs.existsSync(mgr.journalPath), true);
    assert.ok(res.recoveryInstructions.some((i) => i.includes(mgr.journalPath)));
    assert.ok(res.recoveryInstructions.some((i) => i.includes(mgr.pluginCliShimsDir)));
  });

  it('8. cleans up recovery metadata directories only if absent initially and preserves pre-existing .leakshield content', () => {
    // Case A: neither .leakshield nor .leakshield/recovery existed initially -> both cleaned via rmdirSync
    const lsDirA = path.join(tmpDir, 'case-a', '.leakshield');
    const recDirA = path.join(lsDirA, 'recovery');
    const mgrA = new GlobalTestRecoveryManager({
      recoveryDir: recDirA,
      hooksPath,
      importManifestPath,
      pluginsDir,
    });
    const planA = mgrA.dryRunPlan();
    assert.strictEqual(planA.targets.find((t) => t.path === lsDirA)?.currentlyExists, false);
    assert.strictEqual(planA.targets.find((t) => t.path === recDirA)?.currentlyExists, false);

    mgrA.beginTransaction();
    assert.strictEqual(fs.existsSync(recDirA), true);
    const resA = mgrA.restoreAll();
    assert.strictEqual(resA.success, true, resA.failures.join('; '));
    assert.strictEqual(fs.existsSync(recDirA), false);
    assert.strictEqual(fs.existsSync(lsDirA), false);

    // Case B: .leakshield pre-existed with policy.json while .leakshield/recovery was absent
    const lsDirB = path.join(tmpDir, 'case-b', '.leakshield');
    const recDirB = path.join(lsDirB, 'recovery');
    const policyFile = path.join(lsDirB, 'policy.json');
    fs.mkdirSync(lsDirB, { recursive: true });
    fs.writeFileSync(policyFile, '{"version":1}', 'utf8');

    const mgrB = new GlobalTestRecoveryManager({
      recoveryDir: recDirB,
      hooksPath,
      importManifestPath,
      pluginsDir,
    });
    mgrB.beginTransaction();
    const resB = mgrB.restoreAll();
    assert.strictEqual(resB.success, true, resB.failures.join('; '));
    assert.strictEqual(fs.existsSync(recDirB), false);
    assert.strictEqual(fs.existsSync(lsDirB), true);
    assert.strictEqual(fs.readFileSync(policyFile, 'utf8'), '{"version":1}');
  });

  it('9. keeps global canary plugin tracking strictly separate from workspace-only portable canary plugins', () => {
    const wsPortableDir = path.join(tmpDir, 'workspace', '.agents', 'plugins', 'leakshield-m32-portable-canary');
    fs.mkdirSync(wsPortableDir, { recursive: true });
    fs.writeFileSync(path.join(wsPortableDir, 'plugin.json'), '{}', 'utf8');

    const mgr = new GlobalTestRecoveryManager({
      recoveryDir,
      hooksPath,
      importManifestPath,
      pluginsDir,
      canaryPluginNames: ['leakshield-m32-native-canary'],
    });
    const plan = mgr.dryRunPlan();
    assert.deepStrictEqual(plan.pluginNames, ['leakshield-m32-native-canary']);
    assert.strictEqual(
      plan.targets.some((t) => t.path.includes('leakshield-m32-portable-canary')),
      false
    );
    assert.strictEqual(
      plan.targets.some(
        (t) =>
          t.kind === 'plugin_directory' &&
          t.path === path.join(pluginsDir, 'leakshield-m32-native-canary')
      ),
      true
    );

    mgr.beginTransaction();
    const res = mgr.restoreAll();
    assert.strictEqual(res.success, true, res.failures.join('; '));
    // Workspace-only canary remains completely untouched by global recovery
    assert.strictEqual(fs.existsSync(path.join(wsPortableDir, 'plugin.json')), true);

    // Also verify antigravityLive.e2e.test.ts passes only canaryNativePlug to GlobalTestRecoveryManager
    const e2eSource = fs.readFileSync(path.resolve(__dirname, './antigravityLive.e2e.test.ts'), 'utf8');
    assert.ok(e2eSource.includes('canaryPluginNames: [canaryNativePlug]'));
    assert.strictEqual(e2eSource.includes('canaryPluginNames: [canaryNativePlug, canaryPortablePlug]'), false);
  });
});

function mgrDir(root: string): { pluginDataDir: string; pluginCliShimsDir: string } {
  return {
    pluginDataDir: path.join(root, '.gemini', 'antigravity', 'plugin_data'),
    pluginCliShimsDir: path.join(root, '.gemini', 'antigravity', 'plugin_cli_shims'),
  };
}
