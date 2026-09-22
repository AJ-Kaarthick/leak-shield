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
  const dummyRunner = 'console.log("runner");\n';

  beforeEach(() => {
    tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-activation-test-'));
    execFileSync('git', ['init'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.name', 'TestUser'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmpRepo });
  });

  afterEach(() => {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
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
      assert.strictEqual(isGitProtectionEnabled(tmpRepo), false);

      // Simulate auto_enable action
      const action = determineGitActivationAction({
        isGitRepo: resolution.success,
        isEnabled: isGitProtectionEnabled(tmpRepo),
        isPromptDismissed: false,
        globalAutoEnable: true,
      });
      assert.strictEqual(action, 'auto_enable');

      const result = enableGitProtection(tmpRepo, dummyRunner);
      assert.strictEqual(result.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo), true);

      // Verify files exist in hooks directory
      const hooksDir = resolution.hooksDir!;
      assert.ok(fs.existsSync(path.join(hooksDir, 'pre-commit')));
      assert.ok(fs.existsSync(path.join(hooksDir, 'leak-shield-runner.js')));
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

      // Enable protection
      const enableRes = enableGitProtection(tmpRepo, dummyRunner);
      assert.strictEqual(enableRes.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo), true);

      const modifiedHook = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(modifiedHook.includes('echo "Running linter"'));
      assert.ok(modifiedHook.includes('# BEGIN LEAK SHIELD PRE-COMMIT HOOK'));

      // Disable protection
      const disableRes = disableGitProtection(tmpRepo);
      assert.strictEqual(disableRes.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo), false);

      const restoredHook = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(restoredHook.includes('echo "Running linter"'));
      assert.ok(!restoredHook.includes('LEAK SHIELD'));
    });
  });
});
