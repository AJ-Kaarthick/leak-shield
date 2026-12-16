import * as assert from 'assert';
import { AntigravityProtectionHealth } from '../../src/agent/types';
import {
  buildStatusBarMenuItems,
  getStatusBarDisplay,
  StatusBarMenuOptions,
} from '../../src/ui/statusBarMenuBuilder';

function makeAgentHealth(overrides?: Partial<AntigravityProtectionHealth>): AntigravityProtectionHealth {
  return {
    cliState: 'not_configured',
    desktopState: 'not_configured',
    cliStatusLabel: 'CLI Hooks: Not Configured',
    desktopStatusLabel: 'Desktop Hooks: Not Configured',
    outputRedactionOrderingUnverified: false,
    repairNeeded: false,
    configuredInHooksJson: false,
    hooksJsonValid: true,
    hooksJsonPath: '/home/user/.gemini/config/hooks.json',
    runnerHealthy: true,
    nodeCompatible: true,
    policyValid: true,
    verificationCached: false,
    verificationPending: false,
    perEventBehavior: [
      {
        event: 'PreInvocation',
        configuredAction: 'deny',
        effectiveSummary: 'Terminates prompt on finding',
        interactivePrompt: false,
      },
      {
        event: 'PreToolUse (fileRead)',
        configuredAction: 'deny',
        effectiveSummary: 'Denies sensitive reads',
        interactivePrompt: false,
      },
      {
        event: 'PreToolUse (toolArgs)',
        configuredAction: 'deny',
        effectiveSummary: 'Denies secret tool arguments',
        interactivePrompt: false,
      },
      {
        event: 'PostToolUse',
        configuredAction: 'deny',
        effectiveSummary: 'Redacts / withholds output via overwriteResult',
        interactivePrompt: false,
      },
    ],
    siblingPostToolUseHooks: [],
    reasons: [],
    warnings: [],
    ...overrides,
  };
}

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

  describe('Agent Protection (Antigravity) Status Bar Section', () => {
    it('renders Not Configured state with Enable and Open Hooks actions', () => {
      const items = buildStatusBarMenuItems({
        findingsCount: 0,
        isGitRepo: false,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
        agentProtection: makeAgentHealth({ cliState: 'not_configured' }),
      });

      assert.ok(items.some((i) => i.kind === -1 && i.label === 'Agent Protection (Antigravity)'));
      assert.ok(items.some((i) => i.label.includes('CLI Hooks: Not Configured')));
      assert.ok(items.some((i) => i.action === 'leak-shield.enableAntigravityProtection'));
      assert.ok(items.some((i) => i.action === 'leak-shield.openAntigravityHooksConfig'));
      assert.strictEqual(
        items.some((i) => i.action === 'leak-shield.uninstallAntigravityProtection'),
        false
      );
    });

    it('distinguishes Configured / Verification Pending from CLI Loaded / Verified and separates Desktop state', () => {
      const pendingItems = buildStatusBarMenuItems({
        findingsCount: 0,
        isGitRepo: false,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
        agentProtection: makeAgentHealth({
          cliState: 'configured_verification_pending',
          desktopState: 'configured_independently_unverified',
          cliStatusLabel: 'CLI Hooks: Configured / Verification Pending',
          desktopStatusLabel: 'Desktop Hooks: Configured / Independently Unverified',
          verificationPending: true,
        }),
      });

      assert.ok(pendingItems.some((i) => i.label.includes('Configured / Verification Pending')));
      assert.ok(pendingItems.some((i) => i.label.includes('Desktop Hooks: Configured / Independently Unverified')));
      assert.strictEqual(
        pendingItems.some((i) => i.label.includes('Loaded / Verified')),
        false
      );

      const verifiedItems = buildStatusBarMenuItems({
        findingsCount: 0,
        isGitRepo: false,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
        agentProtection: makeAgentHealth({
          cliState: 'cli_hooks_loaded_verified',
          desktopState: 'configured_independently_unverified',
          cliStatusLabel: 'CLI Hooks: Loaded / Verified',
          desktopStatusLabel: 'Desktop Hooks: Configured / Independently Unverified',
        }),
      });

      assert.ok(verifiedItems.some((i) => i.label.includes('CLI Hooks: Loaded / Verified')));
      assert.ok(verifiedItems.some((i) => i.label.includes('Desktop Hooks: Configured / Independently Unverified')));
      assert.ok(verifiedItems.some((i) => i.action === 'leak-shield.verifyAntigravityHooks'));
      assert.ok(verifiedItems.some((i) => i.action === 'leak-shield.repairAntigravityProtection'));
      assert.ok(verifiedItems.some((i) => i.action === 'leak-shield.uninstallAntigravityProtection'));
    });

    it('surfaces Output Redaction Ordering Unverified warning and per-event ask behavior accurately', () => {
      const items = buildStatusBarMenuItems({
        findingsCount: 0,
        isGitRepo: false,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
        agentProtection: makeAgentHealth({
          cliState: 'output_redaction_ordering_unverified',
          desktopState: 'configured_independently_unverified',
          cliStatusLabel: 'CLI Hooks: Loaded (Output Redaction Ordering Unverified)',
          desktopStatusLabel: 'Desktop Hooks: Configured / Independently Unverified',
          outputRedactionOrderingUnverified: true,
          orderingWarning: 'Output Redaction Ordering Unverified: sibling PostToolUse hook present.',
          perEventBehavior: [
            {
              event: 'PreInvocation',
              configuredAction: 'ask',
              effectiveSummary: 'Terminates prompt (no host approval dialog)',
              interactivePrompt: false,
            },
            {
              event: 'PreToolUse (fileRead)',
              configuredAction: 'ask',
              effectiveSummary: 'Prompts user (force_ask)',
              interactivePrompt: true,
            },
            {
              event: 'PreToolUse (toolArgs)',
              configuredAction: 'ask',
              effectiveSummary: 'Prompts user (force_ask)',
              interactivePrompt: true,
            },
            {
              event: 'PostToolUse',
              configuredAction: 'ask',
              effectiveSummary: 'Redacts / withholds output (no host approval gate)',
              interactivePrompt: false,
            },
          ],
        }),
      });

      const cliItem = items.find((i) => i.label.includes('Output Redaction Ordering Unverified'));
      assert.ok(cliItem);
      assert.ok(cliItem.detail?.includes('Output Redaction Ordering Unverified'));
      assert.strictEqual(
        items.some((i) => i.label.includes('CLI Hooks: Loaded / Verified')),
        false
      );

      const policyItem = items.find((i) => i.label.includes('Effective Policy Per Event'));
      assert.ok(policyItem?.detail?.includes('Terminates prompt (no host approval dialog)'));
      assert.ok(policyItem?.detail?.includes('Prompts user (force_ask)'));
      assert.ok(policyItem?.detail?.includes('Redacts / withholds output (no host approval gate)'));
    });

    it('surfaces legacy plugin informational notes without losing CLI Verified status', () => {
      const items = buildStatusBarMenuItems({
        findingsCount: 0,
        isGitRepo: false,
        gitProtectionWorkspaceEnabled: false,
        gitProtectionGlobalAutoEnable: false,
        agentProtection: makeAgentHealth({
          cliState: 'cli_hooks_loaded_verified',
          desktopState: 'configured_independently_unverified',
          cliStatusLabel: 'CLI Hooks: Loaded / Verified',
          desktopStatusLabel: 'Desktop Hooks: Configured / Independently Unverified',
          pluginInspection: {
            globalPluginsChecked: 1,
            workspacePluginsChecked: 0,
            enabledPluginPostToolUseCount: 0,
            disabledPluginsExcluded: [],
            disabledHookGroupsExcluded: [],
            unverifiedPlugins: [],
            informationalNotes: [
              'Plugin "legacy-plug" (global-plugin) has legacy hooks/hooks.json without root hooks.json; ignored by Antigravity.',
            ],
          },
        }),
      });

      assert.ok(items.some((i) => i.label.includes('CLI Hooks: Loaded / Verified')));
      const noteItem = items.find((i) => i.label.includes('Plugin Hook Notes'));
      assert.ok(noteItem?.detail?.includes('legacy hooks/hooks.json'));
    });
  });
});
