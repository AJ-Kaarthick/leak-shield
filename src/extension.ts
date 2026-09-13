import * as vscode from 'vscode';
import { registerClearDiagnosticsCommand } from './commands/clearDiagnostics';
import { registerExplainFindingCommand } from './commands/explainFinding';
import { registerScanCurrentFileCommand } from './commands/scanCurrentFile';
import { registerScanWorkspaceCommand } from './commands/scanWorkspace';
import { getConfiguration } from './config/configuration';
import { DiagnosticManager } from './diagnostics/diagnosticManager';
import { LeakShieldCodeActionProvider } from './ui/codeActionProvider';
import { LeakShieldHoverProvider } from './ui/hoverProvider';
import { LeakShieldStatusBar } from './ui/statusBar';

export function activate(context: vscode.ExtensionContext): void {
  const diagnosticManager = new DiagnosticManager();
  context.subscriptions.push(diagnosticManager);

  // Register commands
  registerScanCurrentFileCommand(context, diagnosticManager);
  registerScanWorkspaceCommand(context, diagnosticManager);
  registerClearDiagnosticsCommand(context, diagnosticManager);
  registerExplainFindingCommand(context, diagnosticManager);

  // Register document event listeners
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((document) => {
      const config = getConfiguration();
      if (config.enabled && config.scanOnOpen) {
        diagnosticManager.scanDocument(document);
      }
    }),

    vscode.workspace.onDidChangeTextDocument((event) => {
      const config = getConfiguration();
      if (config.enabled && config.scanOnChange) {
        diagnosticManager.queueDocumentScan(event.document);
      }
    }),

    vscode.workspace.onDidSaveTextDocument((document) => {
      const config = getConfiguration();
      if (config.enabled && config.scanOnSave) {
        diagnosticManager.scanDocument(document);
      }
    }),

    vscode.workspace.onDidCloseTextDocument((document) => {
      diagnosticManager.clearDocument(document.uri);
    }),

    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('leakShield')) {
        diagnosticManager.reloadConfiguration();
        // Rescan currently active editor if available
        if (vscode.window.activeTextEditor) {
          diagnosticManager.scanDocument(vscode.window.activeTextEditor.document);
        }
      }
    })
  );

  // Register UI providers
  const documentSelectors: vscode.DocumentFilter[] = [
    { scheme: 'file' },
    { scheme: 'untitled' },
  ];

  context.subscriptions.push(
    vscode.languages.registerHoverProvider(
      documentSelectors,
      new LeakShieldHoverProvider(diagnosticManager)
    ),
    vscode.languages.registerCodeActionsProvider(
      documentSelectors,
      new LeakShieldCodeActionProvider(diagnosticManager),
      {
        providedCodeActionKinds: LeakShieldCodeActionProvider.providedCodeActionKinds,
      }
    )
  );

  // Register Status Bar
  const statusBar = new LeakShieldStatusBar(diagnosticManager);
  context.subscriptions.push(statusBar);

  // Scan currently open editor on activation if present
  if (vscode.window.activeTextEditor) {
    const config = getConfiguration();
    if (config.enabled && config.scanOnOpen) {
      diagnosticManager.scanDocument(vscode.window.activeTextEditor.document);
    }
  }
}

export function deactivate(): void {
  // Disposables in context.subscriptions handle cleanup automatically
}
