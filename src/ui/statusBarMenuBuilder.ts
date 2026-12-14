export interface StatusBarMenuOptions {
  activeFileName?: string;
  findingsCount: number;
  isGitRepo: boolean;
  gitProtectionWorkspaceEnabled: boolean;
  gitProtectionGlobalAutoEnable: boolean;
}

export interface MenuItemWithAction {
  label: string;
  description?: string;
  detail?: string;
  kind?: number; // -1 represents Separator (QuickPickItemKind.Separator)
  action?: string;
  args?: any[];
}

/**
 * Builds the contextual status bar menu items based on current active file findings,
 * workspace status, and Git protection state.
 */
export function buildStatusBarMenuItems(options: StatusBarMenuOptions): MenuItemWithAction[] {
  const items: MenuItemWithAction[] = [];

  // 1. Primary Remediation / Scanning actions
  if (options.findingsCount > 0) {
    items.push(
      {
        label: '$(tools) Remediate All Secrets in This File',
        description: options.activeFileName
          ? `${options.findingsCount} secret${options.findingsCount === 1 ? '' : 's'} in ${options.activeFileName}`
          : `${options.findingsCount} secret${options.findingsCount === 1 ? '' : 's'}`,
        detail: 'Move all detected secrets in this file to environment variables',
        action: 'leak-shield.remediateCurrentFile',
      },
      {
        label: '$(repo) Remediate All Secrets in Workspace',
        description: 'Scan and remediate secrets across workspace',
        detail: 'Move secrets across all workspace files to environment variables',
        action: 'leak-shield.remediateWorkspace',
      },
      {
        label: '$(shield) Rescan Current File',
        description: options.activeFileName,
        action: 'leak-shield.scanCurrentFile',
      }
    );
  } else {
    items.push(
      {
        label: '$(shield) Scan Current File',
        description: options.activeFileName ? options.activeFileName : 'No active file',
        action: 'leak-shield.scanCurrentFile',
      },
      {
        label: '$(search) Scan Workspace',
        description: 'Scan all workspace files for secrets',
        action: 'leak-shield.scanWorkspace',
      },
      {
        label: '$(repo) Remediate All Secrets in Workspace',
        description: 'Scan workspace and bulk remediate any detected secrets',
        detail: 'Directly remediate secrets across all workspace files',
        action: 'leak-shield.remediateWorkspace',
      }
    );
  }

  // 2. Git Protection section
  items.push({
    label: 'Git Protection',
    kind: -1,
  });

  if (!options.isGitRepo) {
    items.push({
      label: '$(git-commit) Git Protection: Not a Git Repository',
      detail: 'Open a Git repository to configure pre-commit secret protection',
    });
  } else if (options.gitProtectionGlobalAutoEnable) {
    items.push(
      {
        label: '$(check) Git Protection: Enabled for All Workspaces',
        detail: 'Pre-commit secret scanning runs automatically for all Git repositories',
      },
      {
        label: '$(close) Disable Git Protection for All Workspaces',
        detail: 'Turn off automatic Git pre-commit protection across all workspaces',
        action: 'leak-shield.disableGitProtectionAll',
      }
    );
    if (options.gitProtectionWorkspaceEnabled) {
      items.push({
        label: '$(dash) Disable Git Protection for This Workspace',
        detail: 'Remove Leak Shield hook from this repository only',
        action: 'leak-shield.disableGitProtection',
      });
    }
  } else if (options.gitProtectionWorkspaceEnabled) {
    items.push(
      {
        label: '$(check) Git Protection: Enabled for This Workspace',
        detail: 'Pre-commit hook is active in .git/hooks/pre-commit',
      },
      {
        label: '$(close) Disable Git Protection for This Workspace',
        detail: 'Remove Leak Shield pre-commit hook from this repository',
        action: 'leak-shield.disableGitProtection',
      },
      {
        label: '$(git-commit) Enable Git Protection for All Workspaces',
        detail: 'Automatically protect all Git repositories opened in VS Code',
        action: 'leak-shield.enableGitProtectionAll',
      }
    );
  } else {
    items.push(
      {
        label: '$(circle-slash) Git Protection: Disabled',
        detail: 'Staged commits are not currently checked for secrets',
      },
      {
        label: '$(pass) Enable Git Protection for This Workspace',
        detail: 'Install pre-commit hook to scan staged files before committing',
        action: 'leak-shield.enableGitProtection',
      },
      {
        label: '$(git-commit) Enable Git Protection for All Workspaces',
        detail: 'Automatically protect current and all future Git repositories',
        action: 'leak-shield.enableGitProtectionAll',
      }
    );
  }

  // 3. Settings & Diagnostic tools section
  items.push({
    label: 'Settings',
    kind: -1,
  });

  items.push(
    {
      label: '$(shield) Open Policy File',
      description: '~/.leakshield/policy.json',
      detail: 'Edit shared rules for Editor, Git Pre-Commit, and Agent Bridge',
      action: 'leak-shield.openPolicyFile',
    },
    {
      label: '$(gear) Open Leak Shield Settings',
      detail: 'Configure UI preferences, severity, debounce, and Git protection',
      action: 'workbench.action.openSettings',
      args: ['leakShield'],
    }
  );

  if (options.findingsCount > 0) {
    items.push({
      label: '$(clear-all) Clear Diagnostics',
      detail: 'Clear all active Leak Shield problems in the editor',
      action: 'leak-shield.clearDiagnostics',
    });
  }

  return items;
}

/**
 * Returns the status bar item text and tooltip based on findings count and active file state.
 */
export function getStatusBarDisplay(
  findingsCount: number,
  hasActiveFile: boolean
): { text: string; tooltip: string } {
  if (!hasActiveFile) {
    return {
      text: '$(shield) Leak Shield',
      tooltip: 'Leak Shield: Click for actions and status',
    };
  }

  if (findingsCount === 0) {
    return {
      text: '$(shield) Leak Shield',
      tooltip: 'Leak Shield: No secrets detected in active file (Click for actions)',
    };
  }

  return {
    text: `$(shield) ${findingsCount} secret${findingsCount === 1 ? '' : 's'}`,
    tooltip: `Leak Shield: ${findingsCount} potential secret(s) flagged (Click for actions)`,
  };
}
