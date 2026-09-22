import { Detector, SecretFinding } from '../../types';
import { maskSecret } from '../masking';
import { isLineIgnored, LineIndex } from './base';

export class DatabaseUrlDetector implements Detector {
  readonly id = 'database-url-credentials';
  readonly name = 'Database Connection String with Credentials';
  readonly description = 'Detects database connection URLs with embedded usernames and passwords.';
  readonly category = 'Database';

  // Common database URL schemes with user:password@
  private readonly dbRegex = /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|cockroachdb):\/\/(?:[a-zA-Z0-9_.%-]+):([^@\s"';]{2,})@([a-zA-Z0-9_.-]+(?:(?::[0-9]+)?)[^/\s"';]*))/gi;

  private readonly placeholderPasswords = new Set([
    'password',
    'pass',
    'changeme',
    'placeholder',
    'your-password',
    'your_password',
    'yourpassword',
    'secret',
    'test',
    'example',
    'xxx',
    'xxxx',
    '***',
    '****',
    'redacted',
    '<redacted>',
    '[redacted]',
    '<password>',
    '[password]',
    '${password}',
    'process.env',
  ]);

  detect(text: string): SecretFinding[] {
    const findings: SecretFinding[] = [];
    const lineIndex = new LineIndex(text);

    this.dbRegex.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = this.dbRegex.exec(text)) !== null) {
      const fullUrl = match[1];
      const password = match[2];
      const startIdx = match.index;
      const endIdx = startIdx + fullUrl.length;
      const range = lineIndex.getRange(startIdx, endIdx);

      const lineContent = lineIndex.getLineContent(range.startLine, text);
      if (isLineIgnored(lineContent)) {
        continue;
      }

      // Check if the password is an obvious placeholder
      const cleanPassword = password.toLowerCase().trim();
      if (
        this.placeholderPasswords.has(cleanPassword) ||
        cleanPassword.includes('example') ||
        cleanPassword.includes('redacted') ||
        /^\*+$/.test(cleanPassword) ||
        cleanPassword.startsWith('$')
      ) {
        continue;
      }

      findings.push({
        detectorId: this.id,
        detectorName: this.name,
        description: 'Database connection string containing embedded credentials.',
        confidence: 'high',
        range,
        matchedValueMasked: maskSecret(fullUrl),
        detectorCategory: this.category,
        remediationAdvice: 'Avoid embedding database passwords in connection strings. Use environment variables (e.g. DATABASE_URL) or secret injection.',
      });
    }

    return findings;
  }
}
