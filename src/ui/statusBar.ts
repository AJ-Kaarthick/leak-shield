import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';
import { getStatusBarDisplay } from './statusBarMenuBuilder';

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
    this.statusBarItem.command = 'leak-shield.showMenu';

    this.disposables.push(
      vscode.window.onDidChangeActiveTextEditor(() => this.update()),
      vscode.workspace.onDidChangeTextDocument((e) => {
        if (vscode.window.activeTextEditor?.document.uri.toString() === e.document.uri.toString()) {
          this.update();
        }
      }),
      vscode.workspace.onDidSaveTextDocument((doc) => {
        if (vscode.window.activeTextEditor?.document.uri.toString() === doc.uri.toString()) {
          this.update();
        }
      }),
      vscode.workspace.onDidOpenTextDocument((doc) => {
        if (vscode.window.activeTextEditor?.document.uri.toString() === doc.uri.toString()) {
          this.update();
        }
      })
    );

    this.update();
    this.statusBarItem.show();
  }

  public update(): void {
    const editor = vscode.window.activeTextEditor;
    const hasActiveFile =
      !!editor &&
      (editor.document.uri.scheme === 'file' || editor.document.uri.scheme === 'untitled');

    if (!hasActiveFile) {
      const display = getStatusBarDisplay(0, false);
      this.statusBarItem.text = display.text;
      this.statusBarItem.tooltip = display.tooltip;
      return;
    }

    const findings = this.diagnosticManager.getFindingsForUri(editor.document.uri);
    const display = getStatusBarDisplay(findings.length, true);
    this.statusBarItem.text = display.text;
    this.statusBarItem.tooltip = display.tooltip;
  }

  public dispose(): void {
    this.statusBarItem.dispose();
    this.disposables.forEach((d) => d.dispose());
  }
}
