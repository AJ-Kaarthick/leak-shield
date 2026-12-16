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
});
