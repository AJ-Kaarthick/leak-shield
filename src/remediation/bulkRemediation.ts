import * as path from 'path';
import * as vscode from 'vscode';
import { getConfiguration } from '../config/configuration';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';
import { maskSecret } from '../scanner/masking';
import {
  buildBulkRemediationPlan,
  DocumentScanTarget,
  rangesOverlap,
  validateBulkRemediationPlan,
} from './bulkPlan';
import { BulkRemediationPlan } from './types';

export {
  buildBulkRemediationPlan,
  DocumentScanTarget,
  rangesOverlap,
  validateBulkRemediationPlan,
};

/**
 * Displays the native VS Code QuickPick preview for bulk remediation.
 */
export function showBulkRemediationPreview(
  plan: BulkRemediationPlan,
  workspaceRoot: string
): Promise<boolean> {
  return new Promise((resolve) => {
    const totalRemediated = plan.filePlans.reduce(
      (sum, fp) => sum + fp.replacements.length,
      0
    );
    const quickPick = vscode.window.createQuickPick();
    quickPick.title = `🛡️ Leak Shield: Bulk Remediate Secrets (${totalRemediated} secrets across ${plan.filePlans.length} files)`;
    quickPick.placeholder =
      "Review proposed bulk changes. Select 'Apply All Changes' to proceed.";
    quickPick.ignoreFocusOut = true;

    const items: vscode.QuickPickItem[] = [
      {
        label: '$(check) Apply All Changes',
        detail: `Coordinated multi-file WorkspaceEdit with full pre-validation across ${plan.filePlans.length} file(s)`,
      },
      {
        label: `Proposed Workspace Changes (${totalRemediated} secrets in ${plan.filePlans.length} files)`,
        kind: vscode.QuickPickItemKind.Separator,
      },
    ];

    // List file replacements
    for (const filePlan of plan.filePlans) {
      const relPath = path.relative(workspaceRoot, filePlan.sourceUriFsPath);
      for (const rep of filePlan.replacements) {
        items.push({
          label: `$(file-code) ${relPath}`,
          description: `Line ${rep.targetRange.startLine + 1}: "${rep.originalTextMasked}" → ${rep.replacementExpr}`,
          detail: `Replace secret with environment variable ${rep.envVarName}`,
        });
      }
    }

    // List env updates
    const envVarsSummary = Array.from(plan.uniqueEnvVars.entries())
      .map(([name, raw]) => `${name}=${maskSecret(raw)}`)
      .join(', ');
    items.push({
      label: '$(key) .env',
      description: `+ ${envVarsSummary}`,
      detail: plan.envStatus.exists
        ? 'Update/append variables in .env'
        : '.env will be created in workspace root',
    });

    // List example updates
    const exampleVarsSummary = Array.from(plan.uniqueEnvVars.keys())
      .map((name) => `${name}=`)
      .join(', ');
    items.push({
      label: '$(file-text) .env.example',
      description: `+ ${exampleVarsSummary}`,
      detail: plan.exampleStatus.exists
        ? 'Update/append variable templates in .env.example'
        : '.env.example will be created in workspace root',
    });

    // List gitignore status
    items.push({
      label: '$(shield) .gitignore',
      description: plan.gitignoreStatus.isEnvIgnored
        ? '✓ .env is already ignored by Git'
        : '⚠ .env is not ignored (+ .env will be added to .gitignore)',
      detail: plan.gitignoreStatus.isEnvIgnored
        ? '.gitignore does not require modification'
        : 'Add minimal .env entry to ensure secrets are never committed',
    });

    // List skipped findings if any
    if (plan.skippedFindings.length > 0) {
      items.push({
        label: `Skipped - Requires Manual Remediation (${plan.skippedFindings.length} secrets)`,
        kind: vscode.QuickPickItemKind.Separator,
      });

      for (const skip of plan.skippedFindings) {
        const relPath = path.relative(workspaceRoot, skip.sourceUriFsPath);
        items.push({
          label: `$(warning) ${relPath} (Line ${skip.finding.range.startLine + 1})`,
          description: `${skip.finding.matchedValueMasked} - ${skip.reason}`,
          detail: 'Skipped for safety; will not be modified automatically',
        });
      }
    }

    items.push(
      {
        label: 'Actions',
        kind: vscode.QuickPickItemKind.Separator,
      },
      {
        label: '$(close) Cancel',
        detail: 'Abort remediation without modifying any files',
      }
    );

    quickPick.items = items;

    quickPick.onDidAccept(() => {
      const selected = quickPick.selectedItems[0];
      quickPick.hide();
      if (selected && selected.label.includes('Apply All Changes')) {
        resolve(true);
      } else {
        resolve(false);
      }
    });

    quickPick.onDidHide(() => {
      resolve(false);
      quickPick.dispose();
    });

    quickPick.show();
  });
}

/**
 * Applies the bulk remediation plan using a coordinated multi-file WorkspaceEdit.
 */
export async function applyBulkRemediationPlan(
  plan: BulkRemediationPlan
): Promise<boolean> {
  const workspaceEdit = new vscode.WorkspaceEdit();

  // 1. Source file edits
  for (const filePlan of plan.filePlans) {
    const fileUri = vscode.Uri.file(filePlan.sourceUriFsPath);
    for (const rep of filePlan.replacements) {
      const range = new vscode.Range(
        new vscode.Position(rep.targetRange.startLine, rep.targetRange.startCharacter),
        new vscode.Position(rep.targetRange.endLine, rep.targetRange.endCharacter)
      );
      workspaceEdit.replace(fileUri, range, rep.replacementExpr);
    }
  }

  // 2. .env file edit
  const envUri = vscode.Uri.file(plan.envStatus.filePath);
  if (!plan.envStatus.exists) {
    workspaceEdit.createFile(envUri, { ignoreIfExists: true });
    workspaceEdit.insert(envUri, new vscode.Position(0, 0), plan.envAdditionText);
  } else {
    const fullRange = new vscode.Range(new vscode.Position(0, 0), new vscode.Position(999999, 0));
    workspaceEdit.replace(envUri, fullRange, plan.envAdditionText);
  }

  // 3. .env.example file edit
  const exampleUri = vscode.Uri.file(plan.exampleStatus.filePath);
  if (!plan.exampleStatus.exists) {
    workspaceEdit.createFile(exampleUri, { ignoreIfExists: true });
    workspaceEdit.insert(exampleUri, new vscode.Position(0, 0), plan.exampleAdditionText);
  } else if (plan.exampleAdditionText) {
    const fullRange = new vscode.Range(new vscode.Position(0, 0), new vscode.Position(999999, 0));
    workspaceEdit.replace(exampleUri, fullRange, plan.exampleAdditionText);
  }

  // 4. .gitignore file edit
  if (plan.gitignoreAdditionText) {
    const gitignoreUri = vscode.Uri.file(plan.gitignoreStatus.filePath);
    if (!plan.gitignoreStatus.exists) {
      workspaceEdit.createFile(gitignoreUri, { ignoreIfExists: true });
      workspaceEdit.insert(gitignoreUri, new vscode.Position(0, 0), plan.gitignoreAdditionText);
    } else {
      const fullRange = new vscode.Range(new vscode.Position(0, 0), new vscode.Position(999999, 0));
      workspaceEdit.replace(gitignoreUri, fullRange, plan.gitignoreAdditionText);
    }
  }

  return await vscode.workspace.applyEdit(workspaceEdit);
}

/**
 * Orchestrates "Remediate All Secrets in This File".
 */
export async function remediateCurrentFile(
  document: vscode.TextDocument,
  diagnosticManager: DiagnosticManager
): Promise<void> {
  const workspaceFolder = vscode.workspace.getWorkspaceFolder(document.uri);
  if (!workspaceFolder) {
    vscode.window.showWarningMessage(
      'Leak Shield: Remediation requires an active workspace folder to manage .env and .gitignore files.'
    );
    return;
  }

  const workspaceRoot = workspaceFolder.uri.fsPath;
  let findings = diagnosticManager.getFindingsForUri(document.uri);
  if (findings.length === 0) {
    findings = diagnosticManager.scanDocument(document);
  }

  if (findings.length === 0) {
    vscode.window.showInformationMessage('Leak Shield: No detected secrets found in the current file.');
    return;
  }

  const plan = buildBulkRemediationPlan(
    [
      {
        uri: document.uri,
        getText: () => document.getText(),
        languageId: document.languageId,
        findings,
      },
    ],
    workspaceRoot
  );

  if (plan.filePlans.length === 0) {
    if (plan.skippedFindings.length > 0) {
      vscode.window.showWarningMessage(
        `Leak Shield: Found ${plan.skippedFindings.length} secret(s) in this file, but none could be safely auto-remediated (e.g. ambiguous identifiers, compound strings, or template literals). Manual remediation is required.`
      );
    } else {
      vscode.window.showInformationMessage('Leak Shield: No remediable secrets found in the current file.');
    }
    return;
  }

  const validation = validateBulkRemediationPlan(plan, workspaceRoot);
  if (!validation.valid) {
    vscode.window.showErrorMessage(
      `Leak Shield: Remediation validation failed: ${validation.reason || 'Unknown error'}`
    );
    return;
  }

  const confirmed = await showBulkRemediationPreview(plan, workspaceRoot);
  if (!confirmed) {
    return;
  }

  const success = await applyBulkRemediationPlan(plan);
  if (success) {
    diagnosticManager.scanDocument(document);
    const totalCount = plan.filePlans[0].replacements.length;
    let msg = `Leak Shield: Successfully remediated ${totalCount} secret(s) in this file.`;
    if (plan.skippedFindings.length > 0) {
      msg += ` (${plan.skippedFindings.length} secret(s) skipped for manual review).`;
    }
    vscode.window.showInformationMessage(msg);
  } else {
    vscode.window.showErrorMessage(
      'Leak Shield: Could not apply remediation edits. Workspace files were left unmodified.'
    );
  }
}

/**
 * Orchestrates "Remediate All Secrets in Workspace".
 */
export async function remediateWorkspace(
  diagnosticManager: DiagnosticManager
): Promise<void> {
  const workspaceFolders = vscode.workspace.workspaceFolders;
  if (!workspaceFolders || workspaceFolders.length === 0) {
    vscode.window.showWarningMessage('Leak Shield: No open workspace folder found.');
    return;
  }

  const workspaceRoot = workspaceFolders[0].uri.fsPath;
  const config = getConfiguration();
  const excludePattern = `{${config.ignoredPatterns.join(',')}}`;

  await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: 'Leak Shield: Scanning workspace for remediable secrets...',
      cancellable: true,
    },
    async (progress, token) => {
      const files = await vscode.workspace.findFiles('**/*', excludePattern, 5000, token);
      if (token.isCancellationRequested) {
        return;
      }

      const documentsWithFindings: DocumentScanTarget[] = [];
      const totalFiles = files.length;

      for (let i = 0; i < totalFiles; i++) {
        if (token.isCancellationRequested) {
          return;
        }

        const fileUri = files[i];
        progress.report({
          message: `Scanning file ${i + 1} of ${totalFiles}`,
          increment: (1 / totalFiles) * 100,
        });

        try {
          const document = await vscode.workspace.openTextDocument(fileUri);
          const findings = diagnosticManager.scanDocument(document);
          if (findings.length > 0) {
            documentsWithFindings.push({
              uri: fileUri,
              getText: () => document.getText(),
              languageId: document.languageId,
              findings,
            });
          }
        } catch {
          // Skip unreadable files
        }
      }

      if (documentsWithFindings.length === 0) {
        vscode.window.showInformationMessage('Leak Shield: No detected secrets found in workspace.');
        return;
      }

      const plan = buildBulkRemediationPlan(documentsWithFindings, workspaceRoot);
      if (plan.filePlans.length === 0) {
        if (plan.skippedFindings.length > 0) {
          vscode.window.showWarningMessage(
            `Leak Shield: Found ${plan.skippedFindings.length} secret(s) across workspace, but none could be safely auto-remediated. Manual review required.`
          );
        } else {
          vscode.window.showInformationMessage('Leak Shield: No remediable secrets found in workspace.');
        }
        return;
      }

      const validation = validateBulkRemediationPlan(plan, workspaceRoot);
      if (!validation.valid) {
        vscode.window.showErrorMessage(
          `Leak Shield: Remediation validation failed: ${validation.reason || 'Unknown error'}`
        );
        return;
      }

      const confirmed = await showBulkRemediationPreview(plan, workspaceRoot);
      if (!confirmed) {
        return;
      }

      const success = await applyBulkRemediationPlan(plan);
      if (success) {
        // Rescan affected documents
        for (const filePlan of plan.filePlans) {
          try {
            const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(filePlan.sourceUriFsPath));
            diagnosticManager.scanDocument(doc);
          } catch {
            // Ignore
          }
        }

        const totalRemediated = plan.filePlans.reduce(
          (sum, fp) => sum + fp.replacements.length,
          0
        );
        let msg = `Leak Shield: Successfully remediated ${totalRemediated} secret(s) across ${plan.filePlans.length} file(s).`;
        if (plan.skippedFindings.length > 0) {
          msg += ` (${plan.skippedFindings.length} skipped for manual review).`;
        }
        vscode.window.showInformationMessage(msg);
      } else {
        vscode.window.showErrorMessage(
          'Leak Shield: Could not apply bulk remediation edits. Workspace files were left unmodified.'
        );
      }
    }
  );
}
