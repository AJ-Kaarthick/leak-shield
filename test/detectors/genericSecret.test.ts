import * as assert from 'assert';
import { GenericSecretDetector } from '../../src/scanner/detectors/genericSecret';

describe('Generic Secret Detector', () => {
  const detector = new GenericSecretDetector(3.2);

  it('detects generic high-entropy secret assignments', () => {
    const syntheticKey = ['8fK2p9Lm', 'Qz5vX1wR', '4tY7nB0c', 'E3jA6sD9'].join('');
    const code = `const API_KEY = "${syntheticKey}";`;
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'Generic Secret Assignment');
    assert.strictEqual(findings[0].confidence, 'high');
    assert.ok(findings[0].entropy !== undefined && findings[0].entropy >= 3.2);
    assert.ok(findings[0].matchedValueMasked.includes('****'));
  });

  it('detects token assignments with colon syntax (e.g. JSON or object literal)', () => {
    const syntheticSecret = ['k9LmQz5v', 'X1wR4tY7', 'nB0cE3jA', '6sD9'].join('');
    const json = `{"client_secret": "${syntheticSecret}"}`;
    const findings = detector.detect(json);

    assert.strictEqual(findings.length, 1);
  });

  it('suppresses common placeholder values', () => {
    const testCases = [
      'const API_KEY = "your-api-key";',
      'const API_KEY = "YOUR_API_KEY";',
      'const secret = "changeme";',
      'const token = "placeholder";',
      'const password = "test";',
      'const auth_token = "example";',
      'const secret_key = "dummy";',
      'const token = "replace_me";',
    ];

    for (const testCase of testCases) {
      const findings = detector.detect(testCase);
      assert.strictEqual(findings.length, 0, `Should not flag placeholder: ${testCase}`);
    }
  });

  it('suppresses strings containing spaces or sentences', () => {
    const code = 'const token_description = "this is a token created for user authentication";';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('suppresses non-secret URLs and file paths', () => {
    const code = `
      const api_url = "https://api.service.com/v1/auth/token";
      const cert_path = "/var/secrets/cert.pem";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('suppresses low-entropy repetitive strings', () => {
    const code = 'const SECRET = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa";';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('ignores variable names that are descriptive types rather than values', () => {
    const code = 'const token_type = "Bearer"; const token_length = "32";';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('completes in linear time on adversarial 512 KB single-line inputs without ReDoS hang', () => {
    const halfMb = 512 * 1024;
    const adversarialInputs = [
      'B'.repeat(halfMb),
      'a_'.repeat(halfMb / 2),
      'x='.repeat(halfMb / 2),
      'const secret = '.repeat(30000),
    ];

    for (const input of adversarialInputs) {
      const start = Date.now();
      const findings = detector.detect(input);
      const elapsedMs = Date.now() - start;
      assert.strictEqual(findings.length, 0);
      assert.ok(elapsedMs < 500, `GenericSecretDetector took ${elapsedMs}ms on 512KB input`);
    }
  });
});
