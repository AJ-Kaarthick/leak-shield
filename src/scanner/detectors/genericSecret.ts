import { Detector, FindingConfidence, SecretFinding } from '../../types';
import { calculateShannonEntropy } from '../entropy';
import { maskSecret } from '../masking';
import { isLineIgnored, LineIndex } from './base';

export class GenericSecretDetector implements Detector {
  readonly id = 'generic-secret';
  readonly name = 'Generic Sensitive Credential';
  readonly description = 'Detects generic high-entropy secret, password, and token assignments.';
  readonly category = 'Generic Credential';

  // Linear-time assignment pattern matching candidate identifier=/"..." assignments.
  // Sensitivity keyword check and entropy validation happen in JS after matching so long
  // single-line blobs cannot trigger quadratic regex backtracking across identifier prefixes.
  private readonly assignmentRegex = /(?<![a-zA-Z0-9_-])["']?([a-zA-Z0-9_-]{3,128})["']?\s*(?::=|[:=])\s*(["'`])([^"'`\r\n]{12,160})\2/g;
  private readonly sensitiveNameRegex = /(?:api[_-]?key|apikey|secret|token|password|passwd|auth[_-]?token|client[_-]?secret|access[_-]?token)/i;

  private readonly knownPlaceholders = new Set([
    'your-api-key',
    'your_api_key',
    'yourapikey',
    'your-secret',
    'your_secret',
    'your-token',
    'your_token',
    'your-password',
    'your_password',
    'example',
    'example_key',
    'example-token',
    'changeme',
    'change_me',
    'placeholder',
    'test',
    'testing',
    'test_secret',
    'test_token',
    'sample',
    'sample_key',
    'dummy',
    'mock',
    'mock_token',
    'undefined',
    'null',
    'true',
    'false',
    'admin',
    'root',
    'secret',
    'password',
    'demo',
    'todo',
    'fixme',
    'temp',
    'foo',
    'bar',
    'baz',
    'qwerty',
    '123456',
    '12345678',
    '123456789',
    '00000000',
    'xxxx',
    'xxxxx',
    'replace_me',
    'insert_here',
    'default',
    'none',
  ]);

  private minEntropy: number;

  constructor(minEntropy = 3.2) {
    this.minEntropy = minEntropy;
  }

  public setMinEntropy(entropy: number): void {
    this.minEntropy = entropy;
  }

  detect(text: string): SecretFinding[] {
    const findings: SecretFinding[] = [];
    const lineIndex = new LineIndex(text);

    this.assignmentRegex.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = this.assignmentRegex.exec(text)) !== null) {
      const varName = match[1];
      const rawValue = match[3];

      if (!this.sensitiveNameRegex.test(varName)) {
        continue;
      }

      // Exclude variable names that are clearly not storing secret values (e.g. token_type, token_expiry, password_length)
      const lowerVar = varName.toLowerCase();
      if (
        lowerVar.includes('type') ||
        lowerVar.includes('url') ||
        lowerVar.includes('path') ||
        lowerVar.includes('length') ||
        lowerVar.includes('count') ||
        lowerVar.includes('file') ||
        lowerVar.includes('name') ||
        lowerVar.includes('header') ||
        lowerVar.includes('format')
      ) {
        continue;
      }

      // Conservative length check: at least 16 characters for generic secrets
      if (rawValue.length < 16) {
        continue;
      }

      // Spaces indicate prose/sentences, descriptions, or messages rather than credentials
      if (rawValue.includes(' ')) {
        continue;
      }

      // Non-secret formats: URLs, file paths, interpolations
      if (
        rawValue.startsWith('http://') ||
        rawValue.startsWith('https://') ||
        rawValue.startsWith('/') ||
        rawValue.startsWith('./') ||
        rawValue.startsWith('../') ||
        rawValue.includes('${') ||
        rawValue.includes('process.env')
      ) {
        continue;
      }

      // Placeholder suppression
      const lowerVal = rawValue.toLowerCase();
      if (
        this.knownPlaceholders.has(lowerVal) ||
        lowerVal.startsWith('your') ||
        lowerVal.includes('placeholder') ||
        lowerVal.includes('example') ||
        lowerVal.includes('dummy') ||
        lowerVal.includes('changeme')
      ) {
        continue;
      }

      // Pure alphabetic lowercase without numbers or symbols has very high false-positive rate
      if (/^[a-z]+$/.test(rawValue) || /^[A-Z_]+$/.test(rawValue)) {
        continue;
      }

      // Shannon entropy check
      const entropy = calculateShannonEntropy(rawValue);
      if (entropy < this.minEntropy) {
        continue;
      }

      // Calculate location of the value within the file:
      // match[0] always ends with `${quote}${rawValue}${quote}`, so opening quote is exact.
      const valueStartIndex = match.index + match[0].length - rawValue.length - 1;
      const valueEndIndex = valueStartIndex + rawValue.length;
      const range = lineIndex.getRange(valueStartIndex, valueEndIndex);

      const lineContent = lineIndex.getLineContent(range.startLine, text);
      if (isLineIgnored(lineContent)) {
        continue;
      }

      const confidence: FindingConfidence = entropy >= 4.0 && rawValue.length >= 24 ? 'high' : 'medium';

      findings.push({
        detectorId: this.id,
        detectorName: 'Generic Secret Assignment',
        description: `Possible secret assigned to "${varName}" (entropy: ${entropy.toFixed(2)}).`,
        confidence,
        range,
        matchedValueMasked: maskSecret(rawValue),
        entropy: Number(entropy.toFixed(2)),
        detectorCategory: this.category,
        remediationAdvice: 'Move this sensitive credential into an environment variable or secrets manager. Avoid hardcoding credentials in source code.',
      });
    }

    return findings;
  }
}
