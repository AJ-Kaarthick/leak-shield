import { validateCustomRegexPattern } from '../../policy/regexValidator';
import { CustomPatternConfig, Detector, SecretFinding } from '../../types';
import { maskSecret } from '../masking';
import { isLineIgnored, LineIndex } from './base';

export class CustomPatternDetector implements Detector {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly category = 'Custom Pattern';
  private compiledRegex: RegExp | null = null;
  private readonly config: CustomPatternConfig;

  constructor(config: CustomPatternConfig) {
    this.config = config;
    this.id = `custom-${config.id}`;
    this.name = config.name;
    this.description = config.description || `Custom user pattern for ${config.name}`;

    const validation = validateCustomRegexPattern(config.regex);
    if (!validation.valid) {
      this.compiledRegex = null;
      return;
    }

    try {
      // Enforce global flag after static ReDoS validation
      this.compiledRegex = new RegExp(config.regex, 'g');
    } catch {
      this.compiledRegex = null;
    }
  }

  public isValid(): boolean {
    return this.compiledRegex !== null;
  }

  detect(text: string): SecretFinding[] {
    if (!this.compiledRegex) {
      return [];
    }

    const findings: SecretFinding[] = [];
    const lineIndex = new LineIndex(text);

    this.compiledRegex.lastIndex = 0;
    let match: RegExpExecArray | null;

    // Safety guard against infinite loops or catastrophic backtracking
    let executionCount = 0;
    const maxExecutions = 2000;

    while ((match = this.compiledRegex.exec(text)) !== null && executionCount++ < maxExecutions) {
      // If capturing group 1 exists, use it as the token value; otherwise use group 0
      const matchedVal = match[1] || match[0];
      if (!matchedVal || matchedVal.length === 0) {
        // Prevent 0-width match infinite loops
        this.compiledRegex.lastIndex++;
        continue;
      }

      const offsetWithinMatch = match[0].indexOf(matchedVal);
      const startIdx = match.index + (offsetWithinMatch >= 0 ? offsetWithinMatch : 0);
      const endIdx = startIdx + matchedVal.length;
      const range = lineIndex.getRange(startIdx, endIdx);

      const lineContent = lineIndex.getLineContent(range.startLine, text);
      if (isLineIgnored(lineContent)) {
        continue;
      }

      findings.push({
        detectorId: this.id,
        detectorName: this.name,
        description: this.description,
        confidence: this.config.confidence || 'high',
        range,
        matchedValueMasked: maskSecret(matchedVal),
        detectorCategory: this.category,
        remediationAdvice: 'Examine this match against your organization\'s custom secret policy.',
      });
    }

    return findings;
  }
}
