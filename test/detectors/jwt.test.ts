import * as assert from 'assert';
import { JwtDetector } from '../../src/scanner/detectors/jwt';

describe('JWT Detector', () => {
  const detector = new JwtDetector();

  it('detects valid JSON Web Tokens with standard headers', () => {
    // Header: {"alg":"HS256","typ":"JWT"} -> eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
    // Payload: {"sub":"1234567890"} -> eyJzdWIiOiIxMjM0NTY3ODkwIn0
    // Signature: fakeSignaturePart1234567890
    const jwt = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
      'fakeSignaturePart1234567890abcdef12',
    ].join('.');
    const code = `const authHeader = "Bearer ${jwt}";`;

    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'JSON Web Token (JWT)');
    assert.strictEqual(findings[0].confidence, 'high');
    assert.ok(findings[0].matchedValueMasked.startsWith('eyJ'));
  });

  it('ignores arbitrary dot-separated identifiers that lack JWT header semantics', () => {
    const code = 'const version = "1.2.3"; const path = "com.example.application";';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('ignores random strings that resemble 3 parts but have non-JSON headers', () => {
    const fake = [
      'eyJ1234567890abcdef',
      'eyJ1234567890abcdef',
      'signaturePart1234567890',
    ].join('.');
    const findings = detector.detect(fake);
    assert.strictEqual(findings.length, 0);
  });
});
