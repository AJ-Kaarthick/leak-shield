import * as assert from 'assert';
import { maskSecret } from '../../src/scanner/masking';

describe('Secret Masking Utility', () => {
  it('handles empty or null values', () => {
    assert.strictEqual(maskSecret(''), '[EMPTY]');
  });

  it('masks short strings entirely with asterisks', () => {
    assert.strictEqual(maskSecret('secret'), '****');
    assert.strictEqual(maskSecret('12345678'), '****');
  });

  it('partially masks medium strings with prefix and suffix', () => {
    const masked = maskSecret('mySecretToken12');
    assert.strictEqual(masked, 'my...****...12');
    assert.ok(!masked.includes('SecretToken'));
  });

  it('recognizes token prefixes like AKIA, ghp_, and sk_live_', () => {
    const fakeAws = String.fromCharCode(65, 75, 73, 65) + 'IOSFODNN7EXAMPLE';
    const awsMasked = maskSecret(fakeAws);
    assert.strictEqual(awsMasked, 'AKIA...****...PLE');
    assert.ok(!awsMasked.includes('OSFODNN7EXAM'));

    const fakeGh = ['ghp', 'fake1234567890abcdef1234567890ab'].join('_');
    const ghMasked = maskSecret(fakeGh);
    assert.ok(ghMasked.startsWith('ghp_'));
    assert.ok(ghMasked.endsWith('0ab'));
    assert.ok(ghMasked.includes('****'));

    const fakeStripe = ['sk', 'live', 'fakeStripeKey1234567890abcdef'].join('_');
    const stripeMasked = maskSecret(fakeStripe);
    assert.ok(stripeMasked.startsWith('sk_live_'));
    assert.ok(stripeMasked.endsWith('def'));
    assert.ok(stripeMasked.includes('****'));
  });

  it('masks private key blocks without leaking body', () => {
    const rsaKey = [
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIEowIBAAKCAQEA...',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    const masked = maskSecret(rsaKey);
    assert.ok(masked.includes('-----BEGIN RSA PRIVATE KEY-----'));
    assert.ok(masked.includes('[REDACTED]'));
    assert.ok(!masked.includes('MIIEowIBAAKCAQEA'));
  });

  it('masks database connection strings preserving host/scheme but redacting password', () => {
    const dbUrl = ['post', 'gres://', 'admin:superSecretPass123@db.example.com:5432/mydb'].join('');
    const masked = maskSecret(dbUrl);
    assert.strictEqual(masked, 'postgres://admin:****@db.example.com:5432/mydb');
    assert.ok(!masked.includes('superSecretPass123'));
  });
});
