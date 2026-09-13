import * as assert from 'assert';
import { AwsDetector } from '../../src/scanner/detectors/aws';

describe('AWS Detector', () => {
  const detector = new AwsDetector();

  // Helper to dynamically assemble synthetic AWS tokens at test runtime
  const buildKeyId = (charCodes: number[], suffixParts: string[]) =>
    String.fromCharCode(...charCodes) + suffixParts.join('');

  it('detects standard AWS Access Key IDs (AKIA)', () => {
    // Dynamically assemble AKIA + 16 uppercase chars
    const syntheticAkia = buildKeyId([65, 75, 73, 65], ['TEST', '1234', '5678', '90AB']);
    const code = `const awsKey = "${syntheticAkia}";`;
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
    // Dynamically assemble ASIA + 16 uppercase chars
    const syntheticAsia = buildKeyId([65, 83, 73, 65], ['STS0', '1234', '5678', '90CD']);
    const code = `export AWS_ACCESS_KEY_ID="${syntheticAsia}"`;
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'AWS Access Key ID');
    assert.ok(findings[0].matchedValueMasked.startsWith('ASIA'));
  });

  it('detects AWS Secret Access Keys in variable assignments', () => {
    const varName = ['aws', 'secret', 'access', 'key'].join('_');
    const secretValue = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/');
    const code = `${varName} = "${secretValue}"`;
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
    const syntheticKey = buildKeyId([65, 75, 73, 65], ['TEST', '1234', '5678', '90AB']);
    const code = `const key = "${syntheticKey}"; // leak-shield-ignore`;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });
});
