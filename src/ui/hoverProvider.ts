import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';

export class LeakShieldHoverProvider implements vscode.HoverProvider {
  private diagnosticManager: DiagnosticManager;

  constructor(diagnosticManager: DiagnosticManager) {
    this.diagnosticManager = diagnosticManager;
  }

  public provideHover(
    document: vscode.TextDocument,
    position: vscode.Position
  ): vscode.ProviderResult<vscode.Hover> {
    const finding = this.diagnosticManager.getFindingAtPosition(document.uri, position);
    if (!finding) {
      return null;
    }

    const md = new vscode.MarkdownString();
    md.isTrusted = true;

    md.appendMarkdown(`### 🛡️ Leak Shield Finding\n\n`);
    md.appendMarkdown(`**Type:** ${finding.detectorName}\n\n`);
    md.appendMarkdown(`**Confidence:** \`${finding.confidence.toUpperCase()}\`\n\n`);
    md.appendMarkdown(`**Masked Preview:** \`${finding.matchedValueMasked}\`\n\n`);
    if (finding.entropy !== undefined) {
      md.appendMarkdown(`**Entropy:** ${finding.entropy} bits/char\n\n`);
    }
    md.appendMarkdown(`**Description:** ${finding.description}\n\n`);
    if (finding.remediationAdvice) {
      md.appendMarkdown(`> **💡 Recommended Action:**  \n> ${finding.remediationAdvice}\n\n`);
    }

    const range = new vscode.Range(
      new vscode.Position(finding.range.startLine, finding.range.startCharacter),
      new vscode.Position(finding.range.endLine, finding.range.endCharacter)
    );

    return new vscode.Hover(md, range);
  }
}
