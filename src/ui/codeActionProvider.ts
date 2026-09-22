import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';
import { analyzeRemediationCandidate } from '../remediation/patternAnalyzer';
import { SecretFinding } from '../types';

export class LeakShieldCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  private diagnosticManager: DiagnosticManager;

  constructor(diagnosticManager: DiagnosticManager) {
    this.diagnosticManager = diagnosticManager;
  }

  public provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const leakShieldDiagnostics = context.diagnostics.filter((d) => d.source === 'Leak Shield');
    if (leakShieldDiagnostics.length === 0) {
      return [];
    }

    const finding = this.diagnosticManager.getFindingAtPosition(document.uri, range.start);
    const actions: vscode.CodeAction[] = [];

    // 1. Explain finding action
    const explainAction = new vscode.CodeAction(
      '🛡️ Leak Shield: Explain this secret finding...',
      vscode.CodeActionKind.QuickFix
    );
    explainAction.command = {
      command: 'leak-shield.explainFinding',
      title: 'Explain Finding',
      arguments: [finding],
    };
    explainAction.isPreferred = true;
    actions.push(explainAction);

    if (finding) {
      // 2. Contextual Safe Remediation Action (only when pattern is proven safe)
      const candidate = analyzeRemediationCandidate(
        document.getText(),
        finding,
        document.languageId,
        document.uri.fsPath
      );

      if (candidate && candidate.canRemediate) {
        const remediateAction = new vscode.CodeAction(
          `🛡️ Leak Shield: Move secret to environment variable (${candidate.envVarName})...`,
          vscode.CodeActionKind.QuickFix
        );
        remediateAction.command = {
          command: 'leak-shield.remediateFinding',
          title: 'Move Secret to Environment Variable',
          arguments: [document, finding],
        };
        actions.push(remediateAction);
      }

      // 3. Bulk file remediation action (if file has 2 or more remediable secrets)
      const allDocFindings = this.diagnosticManager.getFindingsForUri(document.uri);
      if (allDocFindings.length >= 2) {
        const docText = document.getText();
        let safeCount = 0;
        for (const f of allDocFindings) {
          const cand = analyzeRemediationCandidate(docText, f, document.languageId, document.uri.fsPath);
          if (cand && cand.canRemediate && !cand.isAmbiguous) {
            safeCount++;
          }
        }
        if (safeCount >= 2) {
          const bulkAction = new vscode.CodeAction(
            `🛡️ Leak Shield: Remediate all secrets in this file (${safeCount} secrets)...`,
            vscode.CodeActionKind.QuickFix
          );
          bulkAction.command = {
            command: 'leak-shield.remediateCurrentFile',
            title: 'Remediate All Secrets in This File',
            arguments: [document],
          };
          actions.push(bulkAction);
        }
      }

      // 4. Ignore line action
      const ignoreAction = this.createIgnoreLineAction(document, finding);
      if (ignoreAction) {
        actions.push(ignoreAction);
      }
    }

    return actions;
  }

  private createIgnoreLineAction(
    document: vscode.TextDocument,
    finding: SecretFinding
  ): vscode.CodeAction | null {
    const lineIndex = finding.range.startLine;
    const line = document.lineAt(lineIndex);

    // Skip if line is already ignored
    if (/leak[-_]?shield[-_]?ignore/i.test(line.text)) {
      return null;
    }

    const action = new vscode.CodeAction(
      '🛡️ Leak Shield: Ignore secret on this line',
      vscode.CodeActionKind.QuickFix
    );

    const commentSyntax = this.getCommentSyntax(document.languageId);
    const edit = new vscode.WorkspaceEdit();
    const insertPosition = new vscode.Position(lineIndex, line.text.length);
    edit.insert(document.uri, insertPosition, ` ${commentSyntax}`);

    action.edit = edit;
    return action;
  }

  private getCommentSyntax(languageId: string): string {
    switch (languageId) {
      case 'python':
      case 'shellscript':
      case 'bash':
      case 'sh':
      case 'zsh':
      case 'yaml':
      case 'dockerfile':
      case 'makefile':
      case 'ruby':
      case 'perl':
      case 'toml':
        return '# leak-shield-ignore';
      case 'html':
      case 'xml':
      case 'markdown':
        return '<!-- leak-shield-ignore -->';
      default:
        return '// leak-shield-ignore';
    }
  }
}
