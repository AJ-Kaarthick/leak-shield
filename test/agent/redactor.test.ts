import * as assert from 'assert';
import { redactTextFindings } from '../../src/agent/redactor';
import { NormalizedFinding } from '../../src/policy/types';
import { SecretScanner } from '../../src/scanner/scanner';

function toNormalized(text: string, customPatterns?: Array<{ id: string; name: string; regex: string }>): NormalizedFinding[] {
  const scanner = new SecretScanner({ customPatterns });
  return scanner.scan(text).map((f) => ({
    detectorId: f.detectorId,
    detectorName: f.detectorName,
    confidence: f.confidence,
    matchedValueMasked: f.matchedValueMasked,
    description: f.description,
    range: { ...f.range },
  }));
}

describe('Agent Output Redactor', () => {
  const buildAwsKey = (tag = 'REDA') =>
    String.fromCharCode(65, 75, 73, 65) + [tag, 'CT01', '2345', '6789'].join('');

  const buildGhToken = () => ['ghp', '111122223333444455556666777788889999'].join('_');

  it('leaves clean text completely untouched', () => {
    const input = 'Build succeeded.\n0 errors, 0 warnings.\n';
    const res = redactTextFindings(input, []);
    assert.strictEqual(res.redacted, false);
    assert.strictEqual(res.redactedCount, 0);
    assert.strictEqual(res.text, input);
  });

  it('redacts multiple findings on different lines cleanly without exposing raw secrets', () => {
    const aws = buildAwsKey();
    const gh = buildGhToken();
    const input = `line 1 clean\nAWS_KEY=${aws}\nGH=${gh}\nline 4 clean\n`;

    const findings = toNormalized(input);
    assert.strictEqual(findings.length, 2);

    const res = redactTextFindings(input, findings);
    assert.strictEqual(res.redacted, true);
    assert.strictEqual(res.redactedCount, 2);
    assert.ok(!res.text.includes(aws));
    assert.ok(!res.text.includes(gh));
    assert.ok(res.text.includes('line 1 clean'));
    assert.ok(res.text.includes('line 4 clean'));
    assert.ok(res.text.includes('[REDACTED by Leak Shield: AWS Access Key ID'));
    assert.ok(res.text.includes('[REDACTED by Leak Shield: GitHub Personal Access Token (classic)'));
  });

  it('redacts multiline findings (e.g. PEM private key block) cleanly', () => {
    const pemHeader = ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    const pemFooter = ['-----END', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    const fakeBody = 'MIIEowIBAAKCAQEAtestBodyLine1234567890\nABCDEFsecretLine234567890';
    const input = `prefix line\n${pemHeader}\n${fakeBody}\n${pemFooter}\nsuffix line\n`;

    const findings = toNormalized(input);
    assert.strictEqual(findings.length, 1);

    const res = redactTextFindings(input, findings);
    assert.strictEqual(res.redacted, true);
    assert.strictEqual(res.redactedCount, 1);
    assert.ok(!res.text.includes('MIIEowIBAAKCAQEA'));
    assert.ok(!res.text.includes('ABCDEFsecretLine'));
    assert.ok(res.text.startsWith('prefix line\n[REDACTED by Leak Shield: RSA Private Key'));
    assert.ok(res.text.endsWith('\nsuffix line\n'));
  });

  it('preserves CRLF line endings outside redacted spans', () => {
    const aws = buildAwsKey('CRLF');
    const input = `first=ok\r\nkey=${aws}\r\nlast=ok\r\n`;

    const findings = toNormalized(input);
    const res = redactTextFindings(input, findings);
    assert.strictEqual(res.redacted, true);
    assert.ok(!res.text.includes(aws));
    assert.strictEqual(
      res.text,
      'first=ok\r\nkey=[REDACTED by Leak Shield: AWS Access Key ID (AKIA...****...789)]\r\nlast=ok\r\n'
    );
  });

  it('handles Unicode emoji (surrogate pairs) and CJK characters without offset drift', () => {
    const aws = buildAwsKey('UNI1');
    const gh = buildGhToken();
    const input = `🔐 日本語ログ: token="${aws}" & 🔑="${gh}" ✅`;

    const findings = toNormalized(input);
    assert.strictEqual(findings.length, 2);

    const res = redactTextFindings(input, findings);
    assert.strictEqual(res.redacted, true);
    assert.ok(!res.text.includes(aws));
    assert.ok(!res.text.includes(gh));
    assert.ok(res.text.startsWith('🔐 日本語ログ: token="[REDACTED by Leak Shield:'));
    assert.ok(res.text.endsWith('" ✅'));
  });

  it('merges overlapping findings cleanly so no tail substring of an overlap leaks', () => {
    const text = 'token=ABCDEFGHIJKLMNOPQRSTUVWXYZ012345';
    const findings: NormalizedFinding[] = [
      {
        detectorId: 'det-a',
        detectorName: 'Detector A',
        confidence: 'high',
        matchedValueMasked: 'ABCD...****...2345',
        description: 'A',
        range: { startLine: 0, startCharacter: 6, endLine: 0, endCharacter: 26 },
      },
      {
        detectorId: 'det-b',
        detectorName: 'Detector B',
        confidence: 'high',
        matchedValueMasked: 'MNOP...****...2345',
        description: 'B',
        range: { startLine: 0, startCharacter: 16, endLine: 0, endCharacter: 42 },
      },
    ];

    const res = redactTextFindings(text, findings);
    assert.strictEqual(res.redacted, true);
    assert.strictEqual(res.redactedCount, 1);
    assert.strictEqual(
      res.text,
      'token=[REDACTED by Leak Shield: Detector A / Detector B (ABCD...****...2345, MNOP...****...2345)]'
    );
  });

  it('withholds the ENTIRE output when result exceeds maxPayloadBytes (never forwards prefix)', () => {
    const prefixSecret = buildAwsKey('PREF');
    const boundarySecret = buildGhToken();
    const boundaryLimit = 512 * 1024;
    // Place prefix marker + secret well before 512 KB, and boundarySecret starting 8 bytes before 512 KB
    const header = `safe-prefix-marker\naws=${prefixSecret}\n`;
    const padLen = boundaryLimit - Buffer.byteLength(header, 'utf8') - 8;
    const full = header + 'A'.repeat(padLen) + boundarySecret + '\ntail-line';

    const bounded = Buffer.from(full, 'utf8').subarray(0, boundaryLimit).toString('utf8');
    const findings = toNormalized(bounded);

    const res = redactTextFindings(full, findings, {
      truncated: true,
      maxPayloadBytes: boundaryLimit,
    });

    assert.strictEqual(res.redacted, true);
    assert.ok(!res.text.includes('safe-prefix-marker'));
    assert.ok(!res.text.includes(prefixSecret));
    assert.ok(!res.text.includes(boundarySecret));
    assert.ok(!res.text.includes('tail-line'));
    assert.ok(res.text.includes(`maxPayloadBytes (${boundaryLimit} bytes)`));
    assert.ok(res.text.includes('entire result withheld'));
  });

  it('withholds the ENTIRE output when custom-regex worker times out', () => {
    const aws = buildAwsKey('TIME');
    const input = `harmless prefix\nkey=${aws}\nharmless suffix`;
    const findings = toNormalized(input);

    const res = redactTextFindings(input, findings, { timedOut: true });
    assert.strictEqual(res.redacted, true);
    assert.ok(!res.text.includes('harmless prefix'));
    assert.ok(!res.text.includes(aws));
    assert.ok(res.text.includes('custom-regex worker timed out'));
  });
});
