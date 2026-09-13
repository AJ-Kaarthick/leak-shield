import * as assert from 'assert';
import { CustomPatternDetector } from '../../src/scanner/detectors/customPattern';

describe('Custom Pattern Detector', () => {
  it('detects user-defined regex patterns', () => {
    const detector = new CustomPatternDetector({
      id: 'internal-corp-token',
      name: 'Internal Corp Token',
      regex: 'corp_sec_[0-9a-zA-Z]{20}',
      confidence: 'high',
      description: 'Internal corporate API token.',
    });

    const code = 'const token = "corp_sec_1234567890abcdefghij";';
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'Internal Corp Token');
    assert.strictEqual(findings[0].confidence, 'high');
    assert.ok(findings[0].matchedValueMasked.startsWith('corp'));
  });

  it('handles invalid regex without throwing', () => {
    const detector = new CustomPatternDetector({
      id: 'broken-pattern',
      name: 'Broken Pattern',
      regex: '[unclosed bracket(',
    });

    assert.strictEqual(detector.isValid(), false);
    const findings = detector.detect('some code');
    assert.strictEqual(findings.length, 0);
  });

  it('supports capturing groups', () => {
    const detector = new CustomPatternDetector({
      id: 'prefixed-key',
      name: 'Prefixed Key',
      regex: 'api_token=(sec_[0-9a-zA-Z]{16})',
    });

    const code = 'url?api_token=sec_abcdef1234567890&user=test';
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.ok(findings[0].matchedValueMasked.startsWith('sec_'));
  });
});
