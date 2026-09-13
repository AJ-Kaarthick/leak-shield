import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';

export function registerScanCurrentFileCommand(
  context: vscode.ExtensionContext,
  diagnosticManager: DiagnosticManager
): void {
  const disposable = vscode.commands.registerCommand('leak-shield.scanCurrentFile', async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      vscode.window.showInformationMessage('Leak Shield: No active editor to scan.');
      return;
    }

    const document = editor.document;
    const findings = diagnosticManager.scanDocument(document);

    if (findings.length === 0) {
      vscode.window.showInformationMessage('Leak Shield: No secrets detected in the current file.');
    } else {
      const count = findings.length;
      vscode.window.showWarningMessage(
        `Leak Shield: Detected ${count} potential secret${count === 1 ? '' : 's'} in ${document.fileName.split('/').pop()}.`
      );
    }
  });

  context.subscriptions.push(disposable);
}
