import * as vscode from 'vscode';
import { registerClearDiagnosticsCommand } from './commands/clearDiagnostics';
import { registerExplainFindingCommand } from './commands/explainFinding';
import {
  checkAndPromptGitProtection,
  registerGitProtectionCommands,
} from './commands/gitProtectionCommands';
import { registerScanCurrentFileCommand } from './commands/scanCurrentFile';
import { registerScanWorkspaceCommand } from './commands/scanWorkspace';
import { getConfiguration } from './config/configuration';
import { DiagnosticManager } from './diagnostics/diagnosticManager';
import {
  remediateCurrentFile,
  remediateWorkspace,
} from './remediation/bulkRemediation';
import { executeRemediationFlow } from './remediation/remediationFlow';
import { SecretFinding } from './types';
import { LeakShieldCodeActionProvider } from './ui/codeActionProvider';
import { LeakShieldHoverProvider } from './ui/hoverProvider';
import { LeakShieldStatusBar } from './ui/statusBar';
import { showStatusBarMenu } from './ui/statusBarMenu';

export function activate(context: vscode.ExtensionContext): void {
  const diagnosticManager = new DiagnosticManager();
  context.subscriptions.push(diagnosticManager);

  // Register commands
  registerScanCurrentFileCommand(context, diagnosticManager);
  registerScanWorkspaceCommand(context, diagnosticManager);
  registerClearDiagnosticsCommand(context, diagnosticManager);
  registerExplainFindingCommand(context, diagnosticManager);
  registerGitProtectionCommands(context);

  // Register Status Bar
  const statusBar = new LeakShieldStatusBar(diagnosticManager);
  context.subscriptions.push(statusBar);

  // Register menu and remediation commands
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.showMenu', async () => {
      await showStatusBarMenu(diagnosticManager);
    }),

    vscode.commands.registerCommand(
      'leak-shield.remediateFinding',
      async (document: vscode.TextDocument, finding: SecretFinding) => {
        await executeRemediationFlow(document, finding);
        diagnosticManager.scanDocument(document, true);
        statusBar.update();
      }
    ),

    vscode.commands.registerCommand(
      'leak-shield.remediateCurrentFile',
      async (document?: vscode.TextDocument) => {
        const targetDoc = document || vscode.window.activeTextEditor?.document;
        if (!targetDoc) {
          vscode.window.showInformationMessage('Leak Shield: Open a file to remediate secrets.');
          return;
        }
        await remediateCurrentFile(targetDoc, diagnosticManager);
        statusBar.update();
      }
    ),

    vscode.commands.registerCommand(
      'leak-shield.remediateWorkspace',
      async () => {
        await remediateWorkspace(diagnosticManager);
        statusBar.update();
      }
    )
  );

  // Register document and editor event listeners for reliable automatic scanning
  context.subscriptions.push(
    // 1. Newly opened text document
    vscode.workspace.onDidOpenTextDocument((document) => {
      const config = getConfiguration();
      if (config.enabled && config.scanOnOpen) {
        diagnosticManager.scanDocument(document);
        statusBar.update();
      }
    }),

    // 2. Active editor changed (switching tabs or opening new editor)
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor) {
        const config = getConfiguration();
        if (config.enabled && config.scanOnOpen) {
          diagnosticManager.scanDocument(editor.document);
        }
      }
      statusBar.update();
    }),

    // 3. Document text edited (debounced)
    vscode.workspace.onDidChangeTextDocument((event) => {
      const config = getConfiguration();
      if (config.enabled && config.scanOnChange) {
        diagnosticManager.queueDocumentScan(event.document);
      }
    }),

    // 4. Document saved (immediate forced scan)
    vscode.workspace.onDidSaveTextDocument((document) => {
      const config = getConfiguration();
      if (config.enabled && config.scanOnSave) {
        diagnosticManager.scanDocument(document, true);
        statusBar.update();
      }
    }),

    // 5. Files created in workspace
    vscode.workspace.onDidCreateFiles(async (event) => {
      const config = getConfiguration();
      if (config.enabled && config.scanOnOpen) {
        for (const fileUri of event.files) {
          try {
            const doc = await vscode.workspace.openTextDocument(fileUri);
            diagnosticManager.scanDocument(doc);
          } catch {
            // Non-text/binary files ignored cleanly
          }
        }
        statusBar.update();
      }
    }),

    // 6. Document closed
    vscode.workspace.onDidCloseTextDocument((document) => {
      diagnosticManager.clearDocument(document.uri);
      statusBar.update();
    }),

    // 7. Configuration changed
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('leakShield')) {
        diagnosticManager.reloadConfiguration();
        for (const editor of vscode.window.visibleTextEditors) {
          diagnosticManager.scanDocument(editor.document, true);
        }
        statusBar.update();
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

  // Scan all visible text editors immediately on activation
  const config = getConfiguration();
  if (config.enabled && config.scanOnOpen) {
    for (const editor of vscode.window.visibleTextEditors) {
      diagnosticManager.scanDocument(editor.document);
    }
  }
  statusBar.update();

  // Check and prompt Git pre-commit protection if workspace contains a Git repository
  const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
  if (workspaceRoot) {
    checkAndPromptGitProtection(context, workspaceRoot).catch(() => {
      // Non-fatal error
    });
  }
}

export function deactivate(): void {
  // Disposables in context.subscriptions handle cleanup automatically
}
