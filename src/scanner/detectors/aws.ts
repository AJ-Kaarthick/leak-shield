import { Detector, SecretFinding } from '../../types';
import { maskSecret } from '../masking';
import { isLineIgnored, LineIndex } from './base';

export class AwsDetector implements Detector {
  readonly id = 'aws-credentials';
  readonly name = 'AWS Credentials';
  readonly description = 'Detects AWS Access Key IDs and paired Secret Access Keys.';
  readonly category = 'Cloud Provider';

  // AWS Access Key IDs: AKIA (standard), ASIA (temporary STS), ABIA, ACCA followed by 16 alphanumeric uppercase
  private readonly accessKeyRegex = /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g;

  // AWS Secret Access Key assignment pattern (40 base64 chars with AWS context)
  private readonly secretKeyRegex = /(?:aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret[_-]?key|aws[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi;

  detect(text: string): SecretFinding[] {
    const findings: SecretFinding[] = [];
    const lineIndex = new LineIndex(text);

    // 1. Detect AWS Access Key ID
    let match: RegExpExecArray | null;
    this.accessKeyRegex.lastIndex = 0;
    while ((match = this.accessKeyRegex.exec(text)) !== null) {
      const matchedKey = match[1];
      const startIdx = match.index;
      const endIdx = startIdx + matchedKey.length;
      const range = lineIndex.getRange(startIdx, endIdx);

      const lineContent = lineIndex.getLineContent(range.startLine, text);
      if (isLineIgnored(lineContent)) {
        continue;
      }

      findings.push({
        detectorId: this.id,
        detectorName: 'AWS Access Key ID',
        description: 'Possible AWS Access Key ID detected.',
        confidence: 'high',
        range,
        matchedValueMasked: maskSecret(matchedKey),
        detectorCategory: this.category,
        remediationAdvice: 'Revoke this access key in AWS IAM and use IAM Roles or environment variables (AWS_ACCESS_KEY_ID).',
      });
    }

    // 2. Detect AWS Secret Access Key in variable assignments
    this.secretKeyRegex.lastIndex = 0;
    while ((match = this.secretKeyRegex.exec(text)) !== null) {
      const secretVal = match[1];
      const startIdx = match.index + match[0].indexOf(secretVal);
      const endIdx = startIdx + secretVal.length;
      const range = lineIndex.getRange(startIdx, endIdx);

      const lineContent = lineIndex.getLineContent(range.startLine, text);
      if (isLineIgnored(lineContent)) {
        continue;
      }

      findings.push({
        detectorId: this.id,
        detectorName: 'AWS Secret Access Key',
        description: 'Possible AWS Secret Access Key detected.',
        confidence: 'high',
        range,
        matchedValueMasked: maskSecret(secretVal),
        detectorCategory: this.category,
        remediationAdvice: 'Revoke this secret in AWS IAM immediately. Use AWS Secrets Manager or IAM Instance Profiles.',
      });
    }

    return findings;
  }
}
