import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';
import { getConfiguration } from '../config/configuration';

export function registerScanWorkspaceCommand(
  context: vscode.ExtensionContext,
  diagnosticManager: DiagnosticManager
): void {
  const disposable = vscode.commands.registerCommand('leak-shield.scanWorkspace', async () => {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders || workspaceFolders.length === 0) {
      vscode.window.showInformationMessage('Leak Shield: No open workspace to scan.');
      return;
    }

    const config = getConfiguration();
    const excludePattern = `{${config.ignoredPatterns.join(',')}}`;

    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: 'Leak Shield: Scanning workspace for secrets...',
        cancellable: true,
      },
      async (progress, token) => {
        // Find files using VS Code workspace API respecting exclude patterns
        const files = await vscode.workspace.findFiles('**/*', excludePattern, 5000, token);

        if (token.isCancellationRequested) {
          vscode.window.showInformationMessage('Leak Shield: Workspace scan was cancelled.');
          return;
        }

        let scannedCount = 0;
        let totalFindingsCount = 0;
        let filesWithFindingsCount = 0;
        const totalFiles = files.length;

        for (let i = 0; i < totalFiles; i++) {
          if (token.isCancellationRequested) {
            vscode.window.showInformationMessage('Leak Shield: Workspace scan was cancelled.');
            break;
          }

          const fileUri = files[i];
          progress.report({
            message: `Scanning file ${i + 1} of ${totalFiles}`,
            increment: (1 / totalFiles) * 100,
          });

          try {
            const document = await vscode.workspace.openTextDocument(fileUri);
            const findings = diagnosticManager.scanDocument(document);

            scannedCount++;
            if (findings.length > 0) {
              totalFindingsCount += findings.length;
              filesWithFindingsCount++;
            }
          } catch {
            // Skip unreadable / binary files cleanly
          }
        }

        if (totalFindingsCount === 0) {
          vscode.window.showInformationMessage(
            `Leak Shield: Workspace scan complete. No secrets found across ${scannedCount} files.`
          );
        } else {
          vscode.window.showWarningMessage(
            `Leak Shield: Workspace scan complete. Found ${totalFindingsCount} potential secret(s) across ${filesWithFindingsCount} file(s).`
          );
        }
      }
    );
  });

  context.subscriptions.push(disposable);
}
