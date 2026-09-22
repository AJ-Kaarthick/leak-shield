import * as assert from 'assert';
import {
  buildStatusBarMenuItems,
  getStatusBarDisplay,
  StatusBarMenuOptions,
} from '../../src/ui/statusBarMenuBuilder';

describe('Status Bar Menu & Display', () => {
  describe('getStatusBarDisplay', () => {
    it('returns default text when no active file is present', () => {
      const display = getStatusBarDisplay(0, false);
      assert.strictEqual(display.text, '$(shield) Leak Shield');
      assert.ok(display.tooltip.includes('Click for actions and status'));
    });

    it('returns default text with clean tooltip when active file has 0 findings', () => {
      const display = getStatusBarDisplay(0, true);
      assert.strictEqual(display.text, '$(shield) Leak Shield');
      assert.ok(display.tooltip.includes('No secrets detected in active file'));
    });

    it('returns singular count when 1 finding is detected', () => {
      const display = getStatusBarDisplay(1, true);
      assert.strictEqual(display.text, '$(shield) 1 secret');
      assert.ok(display.tooltip.includes('1 potential secret(s) flagged'));
    });

    it('returns plural count when multiple findings are detected', () => {
      const display = getStatusBarDisplay(4, true);
      assert.strictEqual(display.text, '$(shield) 4 secrets');
      assert.ok(display.tooltip.includes('4 potential secret(s) flagged'));
    });
  });

  describe('buildStatusBarMenuItems', () => {
    it('builds menu items for active file with detected secrets', () => {
      const opts: StatusBarMenuOptions = {
        activeFileName: 'config.ts',
        findingsCount: 3,
        isGitRepo: true,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
      };

      const items = buildStatusBarMenuItems(opts);
      const actions = items.map((i) => i.action).filter(Boolean);

      assert.ok(actions.includes('leak-shield.remediateCurrentFile'));
      assert.ok(actions.includes('leak-shield.remediateWorkspace'));
      assert.ok(actions.includes('leak-shield.scanCurrentFile'));
      assert.ok(actions.includes('leak-shield.clearDiagnostics'));
      assert.ok(actions.includes('workbench.action.openSettings'));

      // Check current file remediation item has file description
      const remediateItem = items.find((i) => i.action === 'leak-shield.remediateCurrentFile');
      assert.ok(remediateItem?.description?.includes('3 secrets in config.ts'));
    });

    it('builds clean menu items when no secrets are detected in active file', () => {
      const opts: StatusBarMenuOptions = {
        activeFileName: 'clean.ts',
        findingsCount: 0,
        isGitRepo: true,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
      };

      const items = buildStatusBarMenuItems(opts);
      const actions = items.map((i) => i.action).filter(Boolean);

      assert.ok(actions.includes('leak-shield.scanCurrentFile'));
      assert.ok(actions.includes('leak-shield.scanWorkspace'));
      assert.ok(actions.includes('leak-shield.remediateWorkspace'));
      assert.strictEqual(actions.includes('leak-shield.remediateCurrentFile'), false);
      assert.strictEqual(actions.includes('leak-shield.clearDiagnostics'), false);
    });

    it('displays Not a Git Repository when outside git workspace', () => {
      const opts: StatusBarMenuOptions = {
        findingsCount: 0,
        isGitRepo: false,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
      };

      const items = buildStatusBarMenuItems(opts);
      const gitItem = items.find((i) => i.label.includes('Not a Git Repository'));
      assert.ok(gitItem);
      assert.strictEqual(gitItem.action, undefined);
    });

    it('displays Disabled Git state with Enable options', () => {
      const opts: StatusBarMenuOptions = {
        findingsCount: 0,
        isGitRepo: true,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
      };

      const items = buildStatusBarMenuItems(opts);
      assert.ok(items.some((i) => i.label.includes('Git Protection: Disabled')));
      assert.ok(items.some((i) => i.action === 'leak-shield.enableGitProtection'));
      assert.ok(items.some((i) => i.action === 'leak-shield.enableGitProtectionAll'));
    });

    it('displays Workspace-Enabled Git state with Disable & Global-Enable options', () => {
      const opts: StatusBarMenuOptions = {
        findingsCount: 0,
        isGitRepo: true,
        gitProtectionWorkspaceEnabled: true,
        gitProtectionGlobalAutoEnable: false,
      };

      const items = buildStatusBarMenuItems(opts);
      assert.ok(items.some((i) => i.label.includes('Git Protection: Enabled for This Workspace')));
      assert.ok(items.some((i) => i.action === 'leak-shield.disableGitProtection'));
      assert.ok(items.some((i) => i.action === 'leak-shield.enableGitProtectionAll'));
    });

    it('displays Global-Enabled Git state with Disable options', () => {
      const opts: StatusBarMenuOptions = {
        findingsCount: 0,
        isGitRepo: true,
        gitProtectionWorkspaceEnabled: true,
        gitProtectionGlobalAutoEnable: true,
      };

      const items = buildStatusBarMenuItems(opts);
      assert.ok(items.some((i) => i.label.includes('Git Protection: Enabled for All Workspaces')));
      assert.ok(items.some((i) => i.action === 'leak-shield.disableGitProtectionAll'));
      assert.ok(items.some((i) => i.action === 'leak-shield.disableGitProtection'));
    });

    it('includes separators and settings action', () => {
      const opts: StatusBarMenuOptions = {
        findingsCount: 1,
        isGitRepo: true,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
      };

      const items = buildStatusBarMenuItems(opts);
      const separators = items.filter((i) => i.kind === -1);
      assert.strictEqual(separators.length, 2);
      assert.strictEqual(separators[0].label, 'Git Protection');
      assert.strictEqual(separators[1].label, 'Settings');

      const settingsItem = items.find((i) => i.action === 'workbench.action.openSettings');
      assert.ok(settingsItem);
      assert.deepStrictEqual(settingsItem.args, ['leakShield']);
    });
  });
});
