import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';

export class LeakShieldStatusBar implements vscode.Disposable {
  private statusBarItem: vscode.StatusBarItem;
  private diagnosticManager: DiagnosticManager;
  private disposables: vscode.Disposable[] = [];

  constructor(diagnosticManager: DiagnosticManager) {
    this.diagnosticManager = diagnosticManager;
    this.statusBarItem = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Right,
      100
    );
    this.statusBarItem.command = 'leak-shield.scanCurrentFile';
    this.statusBarItem.tooltip = 'Leak Shield: Click to scan current file for secrets';

    this.disposables.push(
      vscode.window.onDidChangeActiveTextEditor(() => this.update()),
      vscode.workspace.onDidChangeTextDocument((e) => {
        if (vscode.window.activeTextEditor?.document.uri.toString() === e.document.uri.toString()) {
          this.update();
        }
      })
    );

    this.update();
    this.statusBarItem.show();
  }

  public update(): void {
    const editor = vscode.window.activeTextEditor;
    if (!editor || editor.document.uri.scheme !== 'file') {
      this.statusBarItem.text = '$(shield) Leak Shield';
      this.statusBarItem.tooltip = 'Leak Shield: Click to scan current file';
      return;
    }

    const findings = this.diagnosticManager.getFindingsForUri(editor.document.uri);
    if (findings.length === 0) {
      this.statusBarItem.text = '$(shield) Leak Shield';
      this.statusBarItem.tooltip = 'Leak Shield: No secrets detected in active file (Click to scan)';
    } else {
      this.statusBarItem.text = `$(shield) ${findings.length} secret${findings.length === 1 ? '' : 's'}`;
      this.statusBarItem.tooltip = `Leak Shield: ${findings.length} potential secret(s) flagged in this file`;
    }
  }

  public dispose(): void {
    this.statusBarItem.dispose();
    this.disposables.forEach((d) => d.dispose());
  }
}
