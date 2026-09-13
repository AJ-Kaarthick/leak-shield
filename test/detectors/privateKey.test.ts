import * as assert from 'assert';
import { PrivateKeyDetector } from '../../src/scanner/detectors/privateKey';

describe('Private Key Detector', () => {
  const detector = new PrivateKeyDetector();

  const makePem = (type: string, bodyLines: string[]) => {
    const begin = ['-----BEGIN', type, 'PRIVATE KEY-----'].join(' ');
    const end = ['-----END', type, 'PRIVATE KEY-----'].join(' ');
    return [begin, ...bodyLines, end].join('\n');
  };

  it('detects standard multi-line RSA private key blocks', () => {
    const key = makePem('RSA', [
      'MIIEowIBAAKCAQEA0fakeKeyDataSyntheticOnlyDoNotUse1234567890abcdef',
      'MIIEowIBAAKCAQEA0fakeKeyDataSyntheticOnlyDoNotUse1234567890abcdef',
    ]);
    const findings = detector.detect(key);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'RSA Private Key');
    assert.strictEqual(findings[0].confidence, 'high');
    assert.ok(findings[0].matchedValueMasked.includes('-----BEGIN RSA PRIVATE KEY-----'));
    assert.ok(findings[0].matchedValueMasked.includes('[REDACTED]'));
  });

  it('detects OpenSSH private key blocks', () => {
    const key = makePem('OPENSSH', [
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn',
    ]);
    const findings = detector.detect(key);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'OpenSSH Private Key');
  });

  it('detects escaped private keys in JSON configuration files', () => {
    const pem = ['-----BEGIN', 'PRIVATE KEY-----', '\\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQD-----\\n', '-----END', 'PRIVATE KEY-----'].join(' ');
    const jsonConfig = `{"privateKey": "${pem}"}`;
    const findings = detector.detect(jsonConfig);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].confidence, 'high');
  });

  it('does not flag public keys or certificates', () => {
    const pubKey = `
-----BEGIN CERTIFICATE-----
MIIEkjCCA3qgAwIBAgIQCgFBQgAAAVOFc2oLheynCDANBgkqhkiG9w0BAQsFADA/
-----END CERTIFICATE-----
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0fakePublicKey
-----END PUBLIC KEY-----
    `;
    const findings = detector.detect(pubKey);
    assert.strictEqual(findings.length, 0);
  });
});
