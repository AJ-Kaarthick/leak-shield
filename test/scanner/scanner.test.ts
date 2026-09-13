import * as assert from 'assert';
import { SecretScanner } from '../../src/scanner/scanner';

describe('Secret Scanner Aggregator & Orchestrator', () => {
  const scanner = new SecretScanner();

  it('scans a multi-secret document and returns aggregated findings', () => {
    const document = `
      // Configuration file
      const awsKey = "AKIAIOSFODNN7EXAMPLE";
      const ghToken = "ghp_111122223333444455556666777788889999";
      const dbUrl = "postgres://admin:S3curePassw0rd123!@db.host:5432/app";
    `;

    const findings = scanner.scan(document);
    assert.strictEqual(findings.length, 3);
    assert.strictEqual(findings[0].detectorName, 'AWS Access Key ID');
    assert.strictEqual(findings[1].detectorName, 'GitHub Personal Access Token (classic)');
    assert.strictEqual(findings[2].detectorName, 'Database Connection String with Credentials');
  });

  it('deduplicates overlapping findings favoring specific detectors over generic secret', () => {
    // This string matches both GenericSecret (const API_KEY = "...") and AWS Access Key
    const document = 'const API_KEY = "AKIAIOSFODNN7EXAMPLE";';
    const findings = scanner.scan(document);

    // Should only have 1 finding, and it should be AWS Access Key ID, not generic secret
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'AWS Access Key ID');
  });

  it('suppresses all findings when file contains leak-shield-ignore-file directive', () => {
    const document = `
      // leak-shield-ignore-file
      const awsKey = "AKIAIOSFODNN7EXAMPLE";
      const ghToken = "ghp_111122223333444455556666777788889999";
    `;

    const findings = scanner.scan(document);
    assert.strictEqual(findings.length, 0);
  });

  it('handles empty and whitespace-only documents safely', () => {
    assert.deepStrictEqual(scanner.scan(''), []);
    assert.deepStrictEqual(scanner.scan('   \n\n\t  '), []);
  });

  it('sorts findings by line number and start character', () => {
    const document = `
      const ghToken = "ghp_111122223333444455556666777788889999";
      const awsKey = "AKIAIOSFODNN7EXAMPLE";
    `;

    const findings = scanner.scan(document);
    assert.strictEqual(findings.length, 2);
    assert.ok(findings[0].range.startLine < findings[1].range.startLine);
  });
});
