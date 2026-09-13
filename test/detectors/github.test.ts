import * as assert from 'assert';
import { GitHubDetector } from '../../src/scanner/detectors/github';

describe('GitHub Token Detector', () => {
  const detector = new GitHubDetector();

  it('detects classic personal access tokens (ghp_)', () => {
    const code = 'const token = "ghp_111122223333444455556666777788889999";';
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'GitHub Personal Access Token (classic)');
    assert.strictEqual(findings[0].confidence, 'high');
    assert.ok(findings[0].matchedValueMasked.startsWith('ghp_'));
    assert.ok(findings[0].matchedValueMasked.includes('****'));
  });

  it('detects fine-grained personal access tokens (github_pat_)', () => {
    const fakeFineGrained = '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6';
    const code = `const token = "${fakeFineGrained}";`;
    const findings = detector.detect(code);

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'GitHub Fine-Grained Personal Access Token');
    assert.strictEqual(findings[0].confidence, 'high');
  });

  it('detects OAuth and server-to-server tokens', () => {
    const code = `
      const oauth = "gho_111122223333444455556666777788889999";
      const server = "ghs_111122223333444455556666777788889999";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
  });

  it('ignores invalid or truncated tokens', () => {
    const code = 'const notAToken = "ghp_short";';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('honors leak-shield-ignore comment', () => {
    const code = 'const token = "ghp_111122223333444455556666777788889999"; // leak-shield-ignore';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });
});
