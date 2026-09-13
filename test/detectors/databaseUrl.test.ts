import * as assert from 'assert';
import { DatabaseUrlDetector } from '../../src/scanner/detectors/databaseUrl';

describe('Database URL Detector', () => {
  const detector = new DatabaseUrlDetector();

  it('detects Postgres and MySQL connection URLs with credentials', () => {
    const code = `
      const pgUrl = "postgres://dbuser:s3cur3DbP@ssw0rd!@db.host.internal:5432/main";
      const myUrl = "mysql://appuser:Compl3xMySqlP@ss#@mysql.prod.svc:3306/db";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
    assert.ok(findings[0].matchedValueMasked.includes('****'));
    assert.ok(!findings[0].matchedValueMasked.includes('s3cur3DbP@ssw0rd!'));
  });

  it('detects MongoDB and Redis connection URLs', () => {
    const code = `
      const mongo = "mongodb+srv://adminUser:M0ng0Secret1234@cluster0.fake.mongodb.net/app";
      const redis = "redis://cacheAdmin:R3d1sS3cr3tPass@redis.cache.windows.net:6380";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
  });

  it('ignores URLs with common placeholder passwords', () => {
    const code = `
      const localPg = "postgres://user:password@localhost:5432/dev";
      const testDb = "mysql://root:changeme@127.0.0.1:3306/test";
      const example = "postgres://user:your-password@localhost/mydb";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });

  it('ignores URLs without embedded passwords', () => {
    const code = 'const url = "postgres://localhost:5432/public_db";';
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 0);
  });
});
