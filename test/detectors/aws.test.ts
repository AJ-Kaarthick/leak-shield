import * as assert from 'assert';
import { AwsDetector } from '../../src/scanner/detectors/aws';

describe('AWS Detector', () => {
  const detector = new AwsDetector();

  it('detects standard AWS Access Key IDs (AKIA)', () => {
    const code = 'const awsKey = "AKIAIOSFODNN7EXAMPLE";';
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'AWS Access Key ID');
    assert.strictEqual(findings[0].confidence, 'high');
    assert.ok(findings[0].matchedValueMasked.startsWith('AKIA'));
    assert.ok(findings[0].matchedValueMasked.includes('****'));
    assert.strictEqual(findings[0].range.startLine, 0);
    assert.strictEqual(findings[0].range.startCharacter, 16);
    assert.strictEqual(findings[0].range.endCharacter, 36);
  });

  it('detects temporary STS Access Key IDs (ASIA)', () => {
    const code = 'export AWS_ACCESS_KEY_ID="ASIAIOSFODNN7EXAMPLE"';
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'AWS Access Key ID');
    assert.ok(findings[0].matchedValueMasked.startsWith('ASIA'));
  });

  it('detects AWS Secret Access Keys in variable assignments', () => {
    // 40 char base64 string
    const code = 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"';
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'AWS Secret Access Key');
    assert.strictEqual(findings[0].confidence, 'high');
    assert.ok(findings[0].matchedValueMasked.includes('****'));
  });

  it('does not flag ordinary strings or words starting with AKIA without 16 chars', () => {
    const code = 'const name = "AKIAMODEL"; const id = "AKIA123";';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('respects inline ignore directives', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE"; // leak-shield-ignore';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });
});
