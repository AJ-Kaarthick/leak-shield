import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';
import { SecretFinding } from '../types';

export function registerExplainFindingCommand(
  context: vscode.ExtensionContext,
  diagnosticManager: DiagnosticManager
): void {
  const disposable = vscode.commands.registerCommand(
    'leak-shield.explainFinding',
    async (providedFinding?: SecretFinding) => {
      let finding = providedFinding;

      if (!finding) {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
          vscode.window.showInformationMessage('Leak Shield: Open a file with flagged secrets to inspect findings.');
          return;
        }

        const position = editor.selection.active;
        finding = diagnosticManager.getFindingAtPosition(editor.document.uri, position);

        if (!finding) {
          // If cursor is not on a finding, show list of findings in current file
          const allInFile = diagnosticManager.getFindingsForUri(editor.document.uri);
          if (allInFile.length === 0) {
            vscode.window.showInformationMessage('Leak Shield: No secrets flagged in this file.');
            return;
          }

          const items = allInFile.map((f) => ({
            label: `Line ${f.range.startLine + 1}: ${f.detectorName}`,
            description: `[${f.confidence} confidence] ${f.matchedValueMasked}`,
            detail: f.description,
            finding: f,
          }));

          const selected = await vscode.window.showQuickPick(items, {
            placeHolder: 'Select a flagged secret to inspect safe details',
          });

          if (!selected) {
            return;
          }

          finding = selected.finding;
        }
      }

      const items: vscode.QuickPickItem[] = [
        {
          label: '🛡️ Secret Type',
          description: finding.detectorName,
        },
        {
          label: '🔍 Confidence',
          description: finding.confidence.toUpperCase(),
        },
        {
          label: '📁 Category',
          description: finding.detectorCategory || 'Credentials',
        },
        {
          label: '🔒 Safe Masked Preview',
          description: finding.matchedValueMasked,
        },
        {
          label: '📍 Location',
          description: `Lines ${finding.range.startLine + 1}:${finding.range.startCharacter + 1} - ${finding.range.endLine + 1}:${finding.range.endCharacter + 1}`,
        },
        {
          label: '💡 Recommended Remediation',
          description: finding.remediationAdvice || 'Move to environment variables or secret manager.',
        },
      ];

      if (finding.entropy !== undefined) {
        items.push({
          label: '📊 Shannon Entropy',
          description: `${finding.entropy} bits/char`,
        });
      }

      await vscode.window.showQuickPick(items, {
        title: `Leak Shield: ${finding.detectorName}`,
        placeHolder: 'Review finding details (raw secrets are never displayed or stored)',
      });
    }
  );

  context.subscriptions.push(disposable);
}
