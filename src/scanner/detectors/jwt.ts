import { Detector, SecretFinding } from '../../types';
import { maskSecret } from '../masking';
import { isLineIgnored, LineIndex } from './base';

export class JwtDetector implements Detector {
  readonly id = 'jwt-token';
  readonly name = 'JSON Web Token (JWT)';
  readonly description = 'Detects JSON Web Tokens containing authorization claims and signatures.';
  readonly category = 'Authentication';

  // Standard JWT format: three base64url segments starting with header (eyJ...)
  private readonly jwtRegex = /\b(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b/g;

  detect(text: string): SecretFinding[] {
    const findings: SecretFinding[] = [];
    const lineIndex = new LineIndex(text);

    this.jwtRegex.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = this.jwtRegex.exec(text)) !== null) {
      const token = match[1];
      const startIdx = match.index;
      const endIdx = startIdx + token.length;
      const range = lineIndex.getRange(startIdx, endIdx);

      const lineContent = lineIndex.getLineContent(range.startLine, text);
      if (isLineIgnored(lineContent)) {
        continue;
      }

      // Validate header segment to avoid false positives
      const parts = token.split('.');
      if (parts.length !== 3) {
        continue;
      }

      let isValidJwtHeader = false;
      try {
        const headerStr = Buffer.from(parts[0], 'base64url').toString('utf-8');
        if (headerStr.includes('"alg"') || headerStr.includes('"typ"')) {
          isValidJwtHeader = true;
        }
      } catch {
        // Fall back to structural prefix check
        isValidJwtHeader = parts[0].startsWith('eyJ');
      }

      if (!isValidJwtHeader) {
        continue;
      }

      findings.push({
        detectorId: this.id,
        detectorName: this.name,
        description: 'Possible JSON Web Token (JWT) detected.',
        confidence: 'high',
        range,
        matchedValueMasked: maskSecret(token),
        detectorCategory: this.category,
        remediationAdvice: 'Do not commit signed JWT tokens. Generate short-lived tokens at runtime via your authentication service.',
      });
    }

    return findings;
  }
}
