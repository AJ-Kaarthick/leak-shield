import * as assert from 'assert';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  determineGitActivationAction,
  disableGitProtection,
  enableGitProtection,
  isGitProtectionEnabled,
  resolveGitHooksDirectory,
} from '../../src/git/gitProtection';

describe('Git Protection Activation & Lifecycle UX', () => {
  let tmpRepo: string;
  let tmpBinDir: string;
  const dummyRunner = 'console.log("runner");\n';

  beforeEach(() => {
    tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-activation-test-'));
    tmpBinDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-activation-bin-'));
    execFileSync('git', ['init'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.name', 'TestUser'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmpRepo });
  });

  afterEach(() => {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
    fs.rmSync(tmpBinDir, { recursive: true, force: true });
  });

  describe('Activation Decision Logic', () => {
    it('returns "none" if workspace is not a Git repository', () => {
      const action = determineGitActivationAction({
        isGitRepo: false,
        isEnabled: false,
        isPromptDismissed: false,
        globalAutoEnable: false,
      });
      assert.strictEqual(action, 'none');
    });

    it('returns "auto_enable" when globalAutoEnable is true', () => {
      const action = determineGitActivationAction({
        isGitRepo: true,
        isEnabled: false,
        isPromptDismissed: false,
        globalAutoEnable: true,
      });
      assert.strictEqual(action, 'auto_enable');
    });

    it('returns "none" when protection is already enabled', () => {
      const action = determineGitActivationAction({
        isGitRepo: true,
        isEnabled: true,
        isPromptDismissed: false,
        globalAutoEnable: false,
      });
      assert.strictEqual(action, 'none');
    });

    it('returns "none" when user previously dismissed the prompt (Not Now)', () => {
      const action = determineGitActivationAction({
        isGitRepo: true,
        isEnabled: false,
        isPromptDismissed: true,
        globalAutoEnable: false,
      });
      assert.strictEqual(action, 'none');
    });

    it('returns "prompt" for a fresh Git repository without configuration', () => {
      const action = determineGitActivationAction({
        isGitRepo: true,
        isEnabled: false,
        isPromptDismissed: false,
        globalAutoEnable: false,
      });
      assert.strictEqual(action, 'prompt');
    });
  });

  describe('Repository Auto-Provisioning & Coexistence', () => {
    it('provisions pre-commit hook seamlessly when action is auto_enable', () => {
      const resolution = resolveGitHooksDirectory(tmpRepo);
      assert.strictEqual(resolution.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo, { binDir: tmpBinDir }), false);

      const action = determineGitActivationAction({
        isGitRepo: resolution.success,
        isEnabled: isGitProtectionEnabled(tmpRepo, { binDir: tmpBinDir }),
        isPromptDismissed: false,
        globalAutoEnable: true,
      });
      assert.strictEqual(action, 'auto_enable');

      const result = enableGitProtection(tmpRepo, dummyRunner, {
        binDir: tmpBinDir,
        nodePath: process.execPath,
      });
      assert.strictEqual(result.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo, { binDir: tmpBinDir }), true);

      const hooksDir = resolution.hooksDir!;
      assert.ok(fs.existsSync(path.join(hooksDir, 'pre-commit')));
      assert.ok(fs.existsSync(path.join(tmpBinDir, 'hookRunner.js')));
    });

    it('preserves existing pre-commit hook during auto-provisioning and uninstallation', () => {
      const resolution = resolveGitHooksDirectory(tmpRepo);
      const hooksDir = resolution.hooksDir!;
      if (!fs.existsSync(hooksDir)) {
        fs.mkdirSync(hooksDir, { recursive: true });
      }

      const preCommitPath = path.join(hooksDir, 'pre-commit');
      const customHook = '#!/bin/sh\necho "Running linter"\nexit 0\n';
      fs.writeFileSync(preCommitPath, customHook, { mode: 0o755 });

      const enableRes = enableGitProtection(tmpRepo, dummyRunner, {
        binDir: tmpBinDir,
        nodePath: process.execPath,
      });
      assert.strictEqual(enableRes.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo, { binDir: tmpBinDir }), true);

      const modifiedHook = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(modifiedHook.includes('echo "Running linter"'));
      assert.ok(modifiedHook.includes('# BEGIN LEAK SHIELD PRE-COMMIT HOOK'));

      const disableRes = disableGitProtection(tmpRepo);
      assert.strictEqual(disableRes.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo, { binDir: tmpBinDir }), false);

      const restoredHook = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(restoredHook.includes('echo "Running linter"'));
      assert.ok(!restoredHook.includes('LEAK SHIELD'));
    });
  });
});
