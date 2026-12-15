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

  it('redacts bounded prefix and withholds unscanned tail when truncated', () => {
    const aws = buildAwsKey('TRUN');
    const tailSecret = buildAwsKey('TAIL');
    const prefix = `aws=${aws}\n`;
    const tail = `extra=${'x'.repeat(200)}_${tailSecret}`;
    const full = prefix + tail;
    const maxBytes = Buffer.byteLength(prefix, 'utf8') + 20;

    const bounded = Buffer.from(full, 'utf8').subarray(0, maxBytes).toString('utf8');
    const findings = toNormalized(bounded);

    const res = redactTextFindings(full, findings, {
      truncated: true,
      maxPayloadBytes: maxBytes,
    });

    assert.strictEqual(res.redacted, true);
    assert.ok(!res.text.includes(aws));
    assert.ok(!res.text.includes(tailSecret));
    assert.ok(res.text.includes('unscanned tail withheld'));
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
