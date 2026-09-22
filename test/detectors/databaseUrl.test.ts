import * as assert from 'assert';
import { DatabaseUrlDetector } from '../../src/scanner/detectors/databaseUrl';

describe('Database URL Detector', () => {
  const detector = new DatabaseUrlDetector();

  // Helper to dynamically assemble synthetic DB connection URLs at test runtime
  const buildUri = (
    schemeParts: string[],
    user: string,
    passParts: string[],
    host: string,
    port?: number,
    db = 'main'
  ) => {
    const scheme = schemeParts.join('');
    const pass = passParts.join('');
    const endpoint = port ? `${host}:${port}` : host;
    return `${scheme}://${user}:${pass}@${endpoint}/${db}`;
  };

  it('detects Postgres and MySQL connection URLs with credentials', () => {
    const pgUrl = buildUri(['post', 'gres'], 'dbuser', ['s3cur3', 'DbP@ss', 'w0rd!'], 'db.host.internal', 5432, 'main');
    const myUrl = buildUri(['my', 'sql'], 'appuser', ['Compl3x', 'MySql', 'P@ss#'], 'mysql.prod.svc', 3306, 'db');
    const code = `
      const pgUrl = "${pgUrl}";
      const myUrl = "${myUrl}";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
    assert.ok(findings[0].matchedValueMasked.includes('****'));
    assert.ok(!findings[0].matchedValueMasked.includes('s3cur3'));
  });

  it('detects MongoDB and Redis connection URLs', () => {
    const mongo = buildUri(['mongo', 'db', '+srv'], 'adminUser', ['M0ng0', 'S3cr3t', '1234'], 'cluster0.fake.mongodb.net', undefined, 'app');
    const redis = buildUri(['re', 'dis'], 'cacheAdmin', ['R3d1s', 'S3cr3t', 'Pass'], 'redis.cache.windows.net', 6380, 'cache');
    const code = `
      const mongo = "${mongo}";
      const redis = "${redis}";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
  });

  it('ignores URLs with common placeholder passwords', () => {
    const localPg = buildUri(['post', 'gres'], 'user', ['password'], 'localhost', 5432, 'dev');
    const testDb = buildUri(['my', 'sql'], 'root', ['changeme'], '127.0.0.1', 3306, 'test');
    const example = buildUri(['post', 'gres'], 'user', ['your-password'], 'localhost', undefined, 'mydb');
    const code = `
      const localPg = "${localPg}";
      const testDb = "${testDb}";
      const example = "${example}";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('ignores URLs without embedded passwords', () => {
    const code = 'const url = "postgres://localhost:5432/public_db";';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('ignores URLs with masked and redacted placeholder passwords', () => {
    const masked = 'const url1 = "postgres://user:****@localhost:5432/dev";';
    const redacted = 'const url2 = "postgres://user:[REDACTED]@localhost:5432/dev";';
    const tagRedacted = 'const url3 = "postgres://user:<redacted>@localhost:5432/dev";';
    const plainRedacted = 'const url4 = "postgres://user:redacted@localhost:5432/dev";';
    const tripleAsterisk = 'const url5 = "postgres://user:***@localhost:5432/dev";';
    const code = `${masked}\n${redacted}\n${tagRedacted}\n${plainRedacted}\n${tripleAsterisk}`;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);

    // Verify normal non-placeholder passwords are STILL detected
    const activePg = buildUri(['post', 'gres'], 'produser', ['s3cr3t_p@ssw0rd!'], 'db.prod.internal', 5432, 'app');
    const realFindings = detector.detect(`const active = "${activePg}";`);
    assert.strictEqual(realFindings.length, 1);
    assert.strictEqual(realFindings[0].detectorId, 'database-url-credentials');
  });
});
