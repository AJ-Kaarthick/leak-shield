import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';

export function registerClearDiagnosticsCommand(
  context: vscode.ExtensionContext,
  diagnosticManager: DiagnosticManager
): void {
  const disposable = vscode.commands.registerCommand('leak-shield.clearDiagnostics', () => {
    diagnosticManager.clearAll();
    vscode.window.showInformationMessage('Leak Shield: All secret diagnostics cleared.');
  });

  context.subscriptions.push(disposable);
}
