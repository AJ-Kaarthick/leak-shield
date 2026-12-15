import * as path from 'path';
import * as vscode from 'vscode';
import { AntigravityVerificationController } from '../commands/agentProtectionCommands';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';
import { isGitProtectionEnabled, resolveGitHooksDirectory } from '../git/gitProtection';
import { buildStatusBarMenuItems, MenuItemWithAction } from './statusBarMenuBuilder';

/**
 * Presents the interactive native VS Code status-bar QuickPick menu immediately
 * without waiting on any blocking `/hooks` subprocess execution.
 */
export async function showStatusBarMenu(
  diagnosticManager: DiagnosticManager,
  agentVerifier?: AntigravityVerificationController
): Promise<void> {
  const activeEditor = vscode.window.activeTextEditor;
  const hasActiveFile =
    !!activeEditor &&
    (activeEditor.document.uri.scheme === 'file' || activeEditor.document.uri.scheme === 'untitled');

  const activeFileName = hasActiveFile
    ? path.basename(activeEditor.document.uri.fsPath || activeEditor.document.fileName)
    : undefined;

  const findings = hasActiveFile
    ? diagnosticManager.getFindingsForUri(activeEditor.document.uri)
    : [];

  const workspaceFolders = vscode.workspace.workspaceFolders;
  const workspaceRoot = workspaceFolders?.[0]?.uri.fsPath;

  const isGitRepo = workspaceRoot ? resolveGitHooksDirectory(workspaceRoot).success : false;
  const config = vscode.workspace.getConfiguration('leakShield');
  const gitProtectionGlobalAutoEnable = config.get<boolean>('gitProtection.globalAutoEnable', false);
  const gitProtectionWorkspaceEnabled =
    config.get<boolean>('gitProtection.enabled', false) ||
    (workspaceRoot ? isGitProtectionEnabled(workspaceRoot) : false);

  const agentProtection = agentVerifier?.getHealth(workspaceRoot);

  const menuItems = buildStatusBarMenuItems({
    activeFileName,
    findingsCount: findings.length,
    isGitRepo,
    gitProtectionWorkspaceEnabled,
    gitProtectionGlobalAutoEnable,
    agentProtection,
    agentVerificationInProgress: agentVerifier?.isVerifying(),
  });

  const quickPick = vscode.window.createQuickPick<MenuItemWithAction & vscode.QuickPickItem>();
  quickPick.title = '🛡️ Leak Shield';
  quickPick.placeholder = 'Select a Leak Shield action...';
  quickPick.ignoreFocusOut = false;

  quickPick.items = menuItems.map((item) => ({
    ...item,
    kind: item.kind === -1 ? vscode.QuickPickItemKind.Separator : vscode.QuickPickItemKind.Default,
  }));

  quickPick.onDidAccept(async () => {
    const selected = quickPick.selectedItems[0];
    quickPick.hide();

    if (selected && selected.action) {
      const args = selected.args || [];
      await vscode.commands.executeCommand(selected.action, ...args);
    }
  });

  quickPick.onDidHide(() => {
    quickPick.dispose();
  });

  quickPick.show();
}
