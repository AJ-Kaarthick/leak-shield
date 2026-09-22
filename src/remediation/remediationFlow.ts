import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import { maskSecret } from '../scanner/masking';
import { SecretFinding } from '../types';
import {
  generateEnvAddition,
  generateExampleAddition,
  generateGitignoreAddition,
  inspectEnvFile,
  inspectExampleFile,
  inspectGitignore,
  validateRemediationPlan,
} from './envManager';
import {
  analyzeRemediationCandidate,
  isValidEnvVarIdentifier,
} from './patternAnalyzer';
import { RemediationPlan } from './types';

/**
 * Orchestrates the contextual "Move secret to environment variable" remediation flow.
 */
export async function executeRemediationFlow(
  document: vscode.TextDocument,
  finding: SecretFinding
): Promise<void> {
  const fileText = document.getText();
  const candidate = analyzeRemediationCandidate(
    fileText,
    finding,
    document.languageId,
    document.uri.fsPath
  );

  if (!candidate || !candidate.canRemediate) {
    const reason = candidate?.reason || 'Cannot automatically remediate this finding safely.';
    vscode.window.showWarningMessage(`Leak Shield: ${reason}`);
    return;
  }

  // Handle ambiguous variable naming: prompt user rather than guessing
  if (candidate.isAmbiguous) {
    const userInput = await vscode.window.showInputBox({
      title: 'Leak Shield: Environment Variable Name',
      prompt: `Choose an environment variable name for "${candidate.variableName}"`,
      value: candidate.envVarName || 'API_KEY',
      validateInput: (val) => {
        const trimmed = val.trim();
        if (!isValidEnvVarIdentifier(trimmed)) {
          return 'Must be an uppercase identifier (e.g. API_KEY, STRIPE_SECRET_KEY)';
        }
        return null;
      },
    });

    if (!userInput) {
      return; // User cancelled
    }

    candidate.envVarName = userInput.trim();
    candidate.replacementExpr =
      candidate.language === 'python'
        ? `os.environ["${candidate.envVarName}"]`
        : `process.env.${candidate.envVarName}`;
  }

  const workspaceFolder = vscode.workspace.getWorkspaceFolder(document.uri);
  if (!workspaceFolder) {
    vscode.window.showWarningMessage(
      'Leak Shield: Remediation requires an active workspace folder to manage .env and .gitignore files.'
    );
    return;
  }

  const workspaceRoot = workspaceFolder.uri.fsPath;
  const envPath = path.join(workspaceRoot, '.env');
  const examplePath = path.join(workspaceRoot, '.env.example');
  const gitignorePath = path.join(workspaceRoot, '.gitignore');

  // Inspect existing files
  const envStatus = inspectEnvFile(envPath, candidate.envVarName);
  const exampleStatus = inspectExampleFile(examplePath, candidate.envVarName);
  const gitignoreStatus = inspectGitignore(gitignorePath);

  // If key already exists in .env, require explicit confirmation
  if (envStatus.hasKey) {
    const choice = await vscode.window.showWarningMessage(
      `Variable "${candidate.envVarName}" already exists in .env (${envStatus.existingValueMasked}). Do you want to update its value?`,
      { modal: true },
      'Update Value',
      'Cancel'
    );
    if (choice !== 'Update Value') {
      return;
    }
  }

  // Prepare file addition texts
  const envExisting = envStatus.exists ? fs.readFileSync(envPath, 'utf8') : null;
  const envAdditionText = generateEnvAddition(envExisting, candidate.envVarName, candidate.rawValue);

  const exampleExisting = exampleStatus.exists ? fs.readFileSync(examplePath, 'utf8') : null;
  const exampleAdditionText = generateExampleAddition(exampleExisting, candidate.envVarName);

  let gitignoreAdditionText: string | undefined = undefined;
  if (!gitignoreStatus.isEnvIgnored) {
    const gitignoreExisting = gitignoreStatus.exists ? fs.readFileSync(gitignorePath, 'utf8') : null;
    gitignoreAdditionText = generateGitignoreAddition(gitignoreExisting);
  }

  const plan: RemediationPlan = {
    sourceUriFsPath: document.uri.fsPath,
    targetRange: candidate.targetRange,
    originalTextMasked: maskSecret(candidate.rawValue),
    replacementExpr: candidate.replacementExpr,
    envVarName: candidate.envVarName,
    rawValue: candidate.rawValue,
    envStatus,
    exampleStatus,
    gitignoreStatus,
    envAdditionText,
    exampleAdditionText,
    gitignoreAdditionText,
  };

  // Pre-validate the entire plan before showing preview or making any edit
  const validation = validateRemediationPlan(plan, workspaceRoot);
  if (!validation.valid) {
    vscode.window.showErrorMessage(
      `Leak Shield: Remediation validation failed: ${validation.reason || 'Unknown error'}`
    );
    return;
  }

  // Show native VS Code Reviewable Remediation Preview using QuickPick
  const confirmed = await showRemediationPreview(plan, document);
  if (!confirmed) {
    return; // User cancelled
  }

  // Apply changes via coordinated multi-file WorkspaceEdit with full pre-validation
  const success = await applyRemediationPlan(plan, document);
  if (success) {
    vscode.window.showInformationMessage(
      `Leak Shield: Successfully moved secret to ${candidate.envVarName}.`
    );
  } else {
    vscode.window.showErrorMessage(
      'Leak Shield: Could not apply remediation edits. Workspace files were left unmodified.'
    );
  }
}

/**
 * Displays a structured native VS Code preview dialog for the proposed changes.
 */
function showRemediationPreview(
  plan: RemediationPlan,
  document: vscode.TextDocument
): Promise<boolean> {
  return new Promise((resolve) => {
    const quickPick = vscode.window.createQuickPick();
    quickPick.title = `🛡️ Leak Shield: Move Secret to ${plan.envVarName}`;
    quickPick.placeholder = "Review proposed changes. Select 'Apply All Changes' to proceed.";
    quickPick.ignoreFocusOut = true;

    const sourceFileRel = path.relative(
      vscode.workspace.getWorkspaceFolder(document.uri)?.uri.fsPath || '',
      document.uri.fsPath
    );

    const items: vscode.QuickPickItem[] = [
      {
        label: '$(check) Apply All Changes',
        detail: 'Coordinated multi-file WorkspaceEdit with full pre-validation across workspace files',
      },
      {
        label: 'Proposed Workspace Changes',
        kind: vscode.QuickPickItemKind.Separator,
      },
      {
        label: `$(file-code) ${sourceFileRel}`,
        description: `Line ${plan.targetRange.startLine + 1}: "${plan.originalTextMasked}" → ${plan.replacementExpr}`,
        detail: 'Minimal-diff edit replacing string literal with environment variable reference',
      },
      {
        label: '$(key) .env',
        description: `+ ${plan.envVarName}=${plan.originalTextMasked}`,
        detail: plan.envStatus.exists
          ? plan.envStatus.hasKey
            ? 'Update existing variable in .env'
            : 'Append to existing .env'
          : '.env will be created in workspace root',
      },
      {
        label: '$(file-text) .env.example',
        description: `+ ${plan.envVarName}=`,
        detail: plan.exampleStatus.exists
          ? plan.exampleStatus.hasKey
            ? 'Variable already defined in .env.example'
            : 'Append to existing .env.example'
          : '.env.example will be created in workspace root',
      },
      {
        label: '$(shield) .gitignore',
        description: plan.gitignoreStatus.isEnvIgnored
          ? '✓ .env is already ignored by Git'
          : '⚠ .env is not ignored (+ .env will be added to .gitignore)',
        detail: plan.gitignoreStatus.isEnvIgnored
          ? '.gitignore does not require modification'
          : 'Add minimal .env entry to ensure secrets are never committed',
      },
      {
        label: 'Actions',
        kind: vscode.QuickPickItemKind.Separator,
      },
      {
        label: '$(close) Cancel',
        detail: 'Abort remediation without modifying any files',
      },
    ];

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
 * Applies the remediation plan using a coordinated multi-file WorkspaceEdit with full pre-validation.
 */
async function applyRemediationPlan(
  plan: RemediationPlan,
  document: vscode.TextDocument
): Promise<boolean> {
  const workspaceEdit = new vscode.WorkspaceEdit();

  // 1. Source file edit: replace exact targetRange with replacementExpr
  const sourceRange = new vscode.Range(
    new vscode.Position(plan.targetRange.startLine, plan.targetRange.startCharacter),
    new vscode.Position(plan.targetRange.endLine, plan.targetRange.endCharacter)
  );
  workspaceEdit.replace(document.uri, sourceRange, plan.replacementExpr);

  // 2. .env file edit
  const envUri = vscode.Uri.file(plan.envStatus.filePath);
  if (!plan.envStatus.exists) {
    workspaceEdit.createFile(envUri, { ignoreIfExists: true });
    workspaceEdit.insert(envUri, new vscode.Position(0, 0), plan.envAdditionText);
  } else {
    // Replace whole file content with formatted new content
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

  // 4. .gitignore file edit (if applicable)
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
