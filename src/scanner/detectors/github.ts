import { Detector, SecretFinding } from '../../types';
import { maskSecret } from '../masking';
import { isLineIgnored, LineIndex } from './base';

export class GitHubDetector implements Detector {
  readonly id = 'github-token';
  readonly name = 'GitHub Token';
  readonly description = 'Detects GitHub personal access tokens, OAuth tokens, and app tokens.';
  readonly category = 'Version Control';

  // Comprehensive GitHub token regexes
  private readonly tokenPatterns: Array<{ name: string; regex: RegExp }> = [
    {
      name: 'GitHub Personal Access Token (classic)',
      regex: /\b(ghp_[0-9a-zA-Z]{36})\b/g,
    },
    {
      name: 'GitHub Fine-Grained Personal Access Token',
      regex: /\b(github_pat_[0-9a-zA-Z]{22}_[0-9a-zA-Z]{59,82})\b/g,
    },
    {
      name: 'GitHub OAuth Access Token',
      regex: /\b(gho_[0-9a-zA-Z]{36})\b/g,
    },
    {
      name: 'GitHub User-to-Server Token',
      regex: /\b(ghu_[0-9a-zA-Z]{36})\b/g,
    },
    {
      name: 'GitHub Server-to-Server Token',
      regex: /\b(ghs_[0-9a-zA-Z]{36})\b/g,
    },
    {
      name: 'GitHub Refresh Token',
      regex: /\b(ghr_[0-9a-zA-Z]{36})\b/g,
    },
  ];

  detect(text: string): SecretFinding[] {
    const findings: SecretFinding[] = [];
    const lineIndex = new LineIndex(text);

    for (const pattern of this.tokenPatterns) {
      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;

      while ((match = pattern.regex.exec(text)) !== null) {
        const token = match[1];
        const startIdx = match.index;
        const endIdx = startIdx + token.length;
        const range = lineIndex.getRange(startIdx, endIdx);

        const lineContent = lineIndex.getLineContent(range.startLine, text);
        if (isLineIgnored(lineContent)) {
          continue;
        }

        findings.push({
          detectorId: this.id,
          detectorName: pattern.name,
          description: `Possible ${pattern.name} detected.`,
          confidence: 'high',
          range,
          matchedValueMasked: maskSecret(token),
          detectorCategory: this.category,
          remediationAdvice: 'Revoke this token in GitHub Settings -> Developer settings -> Personal access tokens.',
        });
      }
    }

    return findings;
  }
}
