import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import {
  determineGitActivationAction,
  disableGitProtection,
  enableGitProtection,
  isGitProtectionEnabled,
  resolveGitHooksDirectory,
  syncExistingGitHookIfEnabled,
} from '../git/gitProtection';
import { resolveNodeRuntime } from '../runtime/nodeResolver';

function buildInstallOptions(context: vscode.ExtensionContext) {
  const version = String(context.extension?.packageJSON?.version || '1.1.0');
  const nodeRes = resolveNodeRuntime({ minMajor: 16 });
  return {
    version,
    nodePath: nodeRes.found ? nodeRes.nodePath : undefined,
    minNodeMajor: 16,
  };
}

/**
 * Checks if the current workspace is a Git repository and displays a contextual prompt
 * or automatically provisions protection if globalAutoEnable is set.
 */
export async function checkAndPromptGitProtection(
  context: vscode.ExtensionContext,
  workspaceRoot: string
): Promise<void> {
  const resolution = resolveGitHooksDirectory(workspaceRoot);
  const isGitRepo = resolution.success;

  const config = vscode.workspace.getConfiguration('leakShield');
  const globalAutoEnable = config.get<boolean>('gitProtection.globalAutoEnable', false);
  const workspaceEnabled = config.get<boolean>('gitProtection.enabled', false);
  const isEnabled = workspaceEnabled || isGitProtectionEnabled(workspaceRoot);

  const dismissedInState = context.workspaceState.get<boolean>(
    'leakShield.gitProtection.promptDismissed',
    false
  );
  const dismissedInConfig = config.get<boolean>('gitProtection.promptDismissed', false);
  const isPromptDismissed = dismissedInState || dismissedInConfig;

  const action = determineGitActivationAction({
    isGitRepo,
    isEnabled,
    isPromptDismissed,
    globalAutoEnable,
  });

  if (action === 'none') {
    return;
  }

  const bundledRunnerPath = context.asAbsolutePath('dist/hookRunner.js');
  const installOpts = buildInstallOptions(context);

  // Sync/upgrade any existing repo hook from legacy local runner to current staged global runner
  if (isGitRepo && fs.existsSync(bundledRunnerPath)) {
    syncExistingGitHookIfEnabled(workspaceRoot, bundledRunnerPath, installOpts);
  }

  if (action === 'auto_enable') {
    if (fs.existsSync(bundledRunnerPath) && !isGitProtectionEnabled(workspaceRoot)) {
      enableGitProtection(workspaceRoot, bundledRunnerPath, installOpts);
    }
    return;
  }

  // Display contextual first-time prompt
  const choice = await vscode.window.showInformationMessage(
    'Leak Shield detected a Git repository. Protect staged commits from accidentally containing secrets.',
    'Enable for This Workspace',
    'Enable for All Workspaces',
    'Not Now'
  );

  if (choice === 'Enable for This Workspace') {
    if (!fs.existsSync(bundledRunnerPath)) {
      vscode.window.showErrorMessage(
        'Leak Shield: Hook runner bundle (dist/hookRunner.js) not found. Please rebuild the extension.'
      );
      return;
    }
    const result = enableGitProtection(workspaceRoot, bundledRunnerPath, installOpts);
    if (result.success) {
      await vscode.workspace
        .getConfiguration('leakShield')
        .update('gitProtection.enabled', true, vscode.ConfigurationTarget.Workspace);
      vscode.window.showInformationMessage('Leak Shield: Git pre-commit protection enabled for this workspace.');
    } else {
      vscode.window.showErrorMessage(`Leak Shield: ${result.message}`);
    }
  } else if (choice === 'Enable for All Workspaces') {
    if (!fs.existsSync(bundledRunnerPath)) {
      vscode.window.showErrorMessage(
        'Leak Shield: Hook runner bundle (dist/hookRunner.js) not found. Please rebuild the extension.'
      );
      return;
    }
    const result = enableGitProtection(workspaceRoot, bundledRunnerPath, installOpts);
    if (result.success) {
      await vscode.workspace
        .getConfiguration('leakShield')
        .update('gitProtection.enabled', true, vscode.ConfigurationTarget.Global);
      await vscode.workspace
        .getConfiguration('leakShield')
        .update('gitProtection.globalAutoEnable', true, vscode.ConfigurationTarget.Global);
      vscode.window.showInformationMessage('Leak Shield: Git pre-commit protection enabled for all workspaces.');
    } else {
      vscode.window.showErrorMessage(`Leak Shield: ${result.message}`);
    }
  } else if (choice === 'Not Now') {
    await context.workspaceState.update('leakShield.gitProtection.promptDismissed', true);
    await vscode.workspace
      .getConfiguration('leakShield')
      .update('gitProtection.promptDismissed', true, vscode.ConfigurationTarget.Workspace);
  }
}

export function registerGitProtectionCommands(context: vscode.ExtensionContext): void {
  // Command: Enable Git Protection (Workspace)
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.enableGitProtection', async () => {
      const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
      if (!workspaceFolder) {
        vscode.window.showWarningMessage(
          'Leak Shield: Open a workspace containing a Git repository to configure Git protection.'
        );
        return;
      }

      const workspaceRoot = workspaceFolder.uri.fsPath;
      const resolution = resolveGitHooksDirectory(workspaceRoot);
      if (!resolution.success) {
        vscode.window.showErrorMessage(`Leak Shield: ${resolution.reason}`);
        return;
      }

      const repoName = path.basename(workspaceRoot);
      const confirm = await vscode.window.showInformationMessage(
        `Enable Leak Shield Git pre-commit protection for repository "${repoName}"?\n\nThis will configure a Git pre-commit hook to scan staged files before every commit and block commits containing detected secrets.`,
        { modal: true },
        'Enable Protection',
        'Cancel'
      );

      if (confirm !== 'Enable Protection') {
        return;
      }

      const bundledRunnerPath = context.asAbsolutePath('dist/hookRunner.js');
      if (!fs.existsSync(bundledRunnerPath)) {
        vscode.window.showErrorMessage(
          'Leak Shield: Hook runner bundle (dist/hookRunner.js) not found. Please rebuild the extension.'
        );
        return;
      }

      const result = enableGitProtection(
        workspaceRoot,
        bundledRunnerPath,
        buildInstallOptions(context)
      );
      if (result.success) {
        await vscode.workspace
          .getConfiguration('leakShield')
          .update('gitProtection.enabled', true, vscode.ConfigurationTarget.Workspace);
        vscode.window.showInformationMessage(`Leak Shield: ${result.message}`);
      } else {
        vscode.window.showErrorMessage(`Leak Shield: ${result.message}`);
      }
    })
  );

  // Command: Disable Git Protection (Workspace)
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.disableGitProtection', async () => {
      const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
      if (!workspaceFolder) {
        vscode.window.showWarningMessage('Leak Shield: No active workspace folder found.');
        return;
      }

      const workspaceRoot = workspaceFolder.uri.fsPath;
      const repoName = path.basename(workspaceRoot);

      const confirm = await vscode.window.showWarningMessage(
        `Disable Leak Shield Git pre-commit protection for repository "${repoName}"? Staged files will no longer be verified prior to commits.`,
        { modal: true },
        'Disable Protection',
        'Cancel'
      );

      if (confirm !== 'Disable Protection') {
        return;
      }

      const result = disableGitProtection(workspaceRoot);
      if (result.success) {
        await vscode.workspace
          .getConfiguration('leakShield')
          .update('gitProtection.enabled', false, vscode.ConfigurationTarget.Workspace);
        vscode.window.showInformationMessage(`Leak Shield: ${result.message}`);
      } else {
        vscode.window.showErrorMessage(`Leak Shield: ${result.message}`);
      }
    })
  );

  // Command: Enable Git Protection for All Workspaces
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.enableGitProtectionAll', async () => {
      const confirm = await vscode.window.showInformationMessage(
        'Enable Leak Shield Git pre-commit protection for all workspaces?\n\nThis enables automatic pre-commit protection whenever a Git repository is opened in VS Code.',
        { modal: true },
        'Enable for All Workspaces',
        'Cancel'
      );

      if (confirm !== 'Enable for All Workspaces') {
        return;
      }

      await vscode.workspace
        .getConfiguration('leakShield')
        .update('gitProtection.enabled', true, vscode.ConfigurationTarget.Global);
      await vscode.workspace
        .getConfiguration('leakShield')
        .update('gitProtection.globalAutoEnable', true, vscode.ConfigurationTarget.Global);

      // Also provision current workspace if available
      const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
      if (workspaceFolder) {
        const workspaceRoot = workspaceFolder.uri.fsPath;
        const resolution = resolveGitHooksDirectory(workspaceRoot);
        if (resolution.success) {
          const bundledRunnerPath = context.asAbsolutePath('dist/hookRunner.js');
          if (fs.existsSync(bundledRunnerPath)) {
            enableGitProtection(workspaceRoot, bundledRunnerPath, buildInstallOptions(context));
          }
        }
      }

      vscode.window.showInformationMessage(
        'Leak Shield: Git pre-commit protection enabled for all workspaces.'
      );
    })
  );

  // Command: Disable Git Protection for All Workspaces
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.disableGitProtectionAll', async () => {
      const confirm = await vscode.window.showWarningMessage(
        'Disable Leak Shield Git pre-commit protection for all workspaces?',
        { modal: true },
        'Disable for All Workspaces',
        'Cancel'
      );

      if (confirm !== 'Disable for All Workspaces') {
        return;
      }

      await vscode.workspace
        .getConfiguration('leakShield')
        .update('gitProtection.globalAutoEnable', false, vscode.ConfigurationTarget.Global);

      // Also disable in current workspace if active
      const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
      if (workspaceFolder) {
        disableGitProtection(workspaceFolder.uri.fsPath);
        await vscode.workspace
          .getConfiguration('leakShield')
          .update('gitProtection.enabled', false, vscode.ConfigurationTarget.Workspace);
      }

      vscode.window.showInformationMessage(
        'Leak Shield: Git pre-commit protection disabled for all workspaces.'
      );
    })
  );
}
