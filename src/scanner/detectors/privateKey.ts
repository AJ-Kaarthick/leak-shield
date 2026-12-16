import { Detector, SecretFinding } from '../../types';
import { maskSecret } from '../masking';
import { isLineIgnored, LineIndex } from './base';

export class PrivateKeyDetector implements Detector {
  readonly id = 'private-key';
  readonly name = 'Private Key Block';
  readonly description = 'Detects embedded private cryptographic keys (RSA, DSA, EC, OpenSSH, PGP).';
  readonly category = 'Cryptography';

  // Linear two-pass delimiters for multi-line and single-line escaped private key blocks (avoids O(n^2) [\s\S]+? backtracking)
  private readonly beginKeyRegex = /-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY(?: BLOCK)?-----/g;
  private readonly endKeyRegex = /-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY(?: BLOCK)?-----/g;

  detect(text: string): SecretFinding[] {
    const findings: SecretFinding[] = [];
    const lineIndex = new LineIndex(text);

    this.beginKeyRegex.lastIndex = 0;
    this.endKeyRegex.lastIndex = 0;
    let beginMatch: RegExpExecArray | null;

    while ((beginMatch = this.beginKeyRegex.exec(text)) !== null) {
      const startIdx = beginMatch.index;
      const bodyStartIdx = startIdx + beginMatch[0].length;

      if (this.endKeyRegex.lastIndex <= bodyStartIdx) {
        this.endKeyRegex.lastIndex = bodyStartIdx + 1;
      }
      const endMatch = this.endKeyRegex.exec(text);
      if (!endMatch) {
        break;
      }

      const endIdx = endMatch.index + endMatch[0].length;
      const fullMatch = text.slice(startIdx, endIdx);
      this.beginKeyRegex.lastIndex = endIdx;
      const range = lineIndex.getRange(startIdx, endIdx);

      const lineContent = lineIndex.getLineContent(range.startLine, text);
      if (isLineIgnored(lineContent)) {
        continue;
      }

      // Determine key type from header
      let keyType = 'Cryptographic Private Key';
      if (fullMatch.includes('RSA PRIVATE KEY')) {
        keyType = 'RSA Private Key';
      } else if (fullMatch.includes('OPENSSH PRIVATE KEY')) {
        keyType = 'OpenSSH Private Key';
      } else if (fullMatch.includes('EC PRIVATE KEY')) {
        keyType = 'Elliptic Curve (EC) Private Key';
      } else if (fullMatch.includes('PGP PRIVATE KEY')) {
        keyType = 'PGP Private Key';
      } else if (fullMatch.includes('DSA PRIVATE KEY')) {
        keyType = 'DSA Private Key';
      }

      findings.push({
        detectorId: this.id,
        detectorName: keyType,
        description: `Possible ${keyType} detected.`,
        confidence: 'high',
        range,
        matchedValueMasked: maskSecret(fullMatch),
        detectorCategory: this.category,
        remediationAdvice: 'Remove the private key immediately. Store it securely in a secret manager, SSH agent, or external credential store.',
      });
    }

    return findings;
  }
}
