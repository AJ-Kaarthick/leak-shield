import * as assert from 'assert';
import {
  analyzeRemediationCandidate,
  hasPythonOsImport,
  isAmbiguousIdentifier,
  toEnvVarName,
} from '../../src/remediation/patternAnalyzer';
import { SecretFinding } from '../../src/types';

describe('Remediation Pattern Analyzer', () => {
  // Helper to dynamically build synthetic test tokens at runtime
  const buildTestToken = () => ['test', 'token', 'abc', '1234567890'].join('_');

  const createDummyFinding = (
    line: number,
    startChar: number,
    endChar: number,
    token: string
  ): SecretFinding => ({
    detectorId: 'generic-secret',
    detectorName: 'Generic Secret Assignment',
    description: 'Test finding',
    confidence: 'high',
    range: {
      startLine: line,
      startCharacter: startChar,
      endLine: line,
      endCharacter: endChar,
    },
    matchedValueMasked: `${token.substring(0, 4)}...****`,
  });

  describe('Identifier Conversion & Ambiguity', () => {
    it('converts camelCase to SCREAMING_SNAKE_CASE', () => {
      assert.strictEqual(toEnvVarName('apiKey'), 'API_KEY');
      assert.strictEqual(toEnvVarName('openaiKey'), 'OPENAI_KEY');
      assert.strictEqual(toEnvVarName('stripeKey'), 'STRIPE_KEY');
      assert.strictEqual(toEnvVarName('databaseUrl'), 'DATABASE_URL');
      assert.strictEqual(toEnvVarName('awsAccessKeyId'), 'AWS_ACCESS_KEY_ID');
    });

    it('preserves existing uppercase names', () => {
      assert.strictEqual(toEnvVarName('STRIPE_SECRET_KEY'), 'STRIPE_SECRET_KEY');
      assert.strictEqual(toEnvVarName('API_KEY'), 'API_KEY');
    });

    it('identifies ambiguous identifiers', () => {
      assert.strictEqual(isAmbiguousIdentifier('x'), true);
      assert.strictEqual(isAmbiguousIdentifier('k'), true);
      assert.strictEqual(isAmbiguousIdentifier('id'), true);
      assert.strictEqual(isAmbiguousIdentifier('key'), true);
      assert.strictEqual(isAmbiguousIdentifier('secret'), true);
      assert.strictEqual(isAmbiguousIdentifier('temp'), true);

      assert.strictEqual(isAmbiguousIdentifier('apiKey'), false);
      assert.strictEqual(isAmbiguousIdentifier('stripeSecretKey'), false);
      assert.strictEqual(isAmbiguousIdentifier('DATABASE_URL'), false);
    });
  });

  describe('Python import os detection', () => {
    it('detects standard import os', () => {
      assert.strictEqual(hasPythonOsImport('import os\nAPI_KEY = "123"'), true);
      assert.strictEqual(hasPythonOsImport('import sys, os\nAPI_KEY = "123"'), true);
      assert.strictEqual(hasPythonOsImport('import os, sys\nAPI_KEY = "123"'), true);
    });

    it('rejects files with only from os import environ', () => {
      assert.strictEqual(hasPythonOsImport('from os import environ\nAPI_KEY = "123"'), false);
    });

    it('rejects files with no os import', () => {
      assert.strictEqual(hasPythonOsImport('import sys\nAPI_KEY = "123"'), false);
    });
  });

  describe('JavaScript / TypeScript Direct Assignments', () => {
    it('remediates const API_KEY = "secret"', () => {
      const token = buildTestToken();
      const code = `const API_KEY = "${token}";`;
      const quoteStart = code.indexOf(token) - 1;
      const quoteEnd = code.indexOf(token) + token.length;

      const finding = createDummyFinding(0, quoteStart + 1, quoteEnd, token);
      const result = analyzeRemediationCandidate(code, finding, 'typescript', '/src/app.ts');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, true);
      assert.strictEqual(result.envVarName, 'API_KEY');
      assert.strictEqual(result.replacementExpr, 'process.env.API_KEY');
      assert.strictEqual(result.targetRange.startCharacter, quoteStart);
      assert.strictEqual(result.targetRange.endCharacter, quoteEnd + 1);
    });

    it('remediates camelCase const apiKey = "secret"', () => {
      const token = buildTestToken();
      const code = `const apiKey = "${token}";`;
      const finding = createDummyFinding(0, code.indexOf(token), code.indexOf(token) + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'javascript', '/src/app.js');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, true);
      assert.strictEqual(result.envVarName, 'API_KEY');
      assert.strictEqual(result.replacementExpr, 'process.env.API_KEY');
    });

    it('remediates object property apiKey: "secret"', () => {
      const token = buildTestToken();
      const code = `const config = {\n  apiKey: "${token}",\n};`;
      const lines = code.split('\n');
      const line1 = lines[1];
      const startChar = line1.indexOf(token);
      const endChar = startChar + token.length;

      const finding = createDummyFinding(1, startChar, endChar, token);
      const result = analyzeRemediationCandidate(code, finding, 'typescript', '/src/config.ts');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, true);
      assert.strictEqual(result.variableName, 'apiKey');
      assert.strictEqual(result.envVarName, 'API_KEY');
      assert.strictEqual(result.replacementExpr, 'process.env.API_KEY');
    });
  });

  describe('Python Direct Assignments', () => {
    it('remediates Python assignment when import os exists', () => {
      const token = buildTestToken();
      const code = `import os\n\nAPI_KEY = "${token}"\n`;
      const lines = code.split('\n');
      const line2 = lines[2];
      const startChar = line2.indexOf(token);
      const endChar = startChar + token.length;

      const finding = createDummyFinding(2, startChar, endChar, token);
      const result = analyzeRemediationCandidate(code, finding, 'python', '/app.py');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, true);
      assert.strictEqual(result.envVarName, 'API_KEY');
      assert.strictEqual(result.replacementExpr, 'os.environ["API_KEY"]');
    });

    it('refuses Python remediation when import os is missing', () => {
      const token = buildTestToken();
      const code = `API_KEY = "${token}"\n`;
      const finding = createDummyFinding(0, code.indexOf(token), code.indexOf(token) + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'python', '/app.py');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, false);
      assert.ok(result.reason?.includes('import os'));
    });

    it('refuses Python remediation when only from os import environ exists', () => {
      const token = buildTestToken();
      const code = `from os import environ\n\nAPI_KEY = "${token}"\n`;
      const finding = createDummyFinding(2, code.indexOf(token), code.indexOf(token) + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'python', '/app.py');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, false);
      assert.ok(result.reason?.includes('import os'));
    });
  });

  describe('Patterns Intentionally NOT Remediated', () => {
    it('rejects secrets embedded inside composite strings or URLs', () => {
      const token = buildTestToken();
      const code = `const url = "https://user:${token}@database.example.com";`;
      const finding = createDummyFinding(0, code.indexOf(token), code.indexOf(token) + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'typescript', '/src/db.ts');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, false);
      assert.ok(result.reason?.includes('embedded'));
    });

    it('rejects concatenated expressions', () => {
      const token = buildTestToken();
      const code = `const key = "prefix-" + "${token}";`;
      const finding = createDummyFinding(0, code.indexOf(token), code.indexOf(token) + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'typescript', '/src/app.ts');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, false);
      assert.ok(result.reason?.includes('Concatenated'));
    });

    it('rejects template literals', () => {
      const token = buildTestToken();
      const code = `const key = \`${token}\`;`;
      const finding = createDummyFinding(0, code.indexOf(token), code.indexOf(token) + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'typescript', '/src/app.ts');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, false);
      assert.ok(result.reason?.includes('Template literals'));
    });

    it('rejects function arguments', () => {
      const token = buildTestToken();
      const code = `connect("${token}");`;
      const finding = createDummyFinding(0, code.indexOf(token), code.indexOf(token) + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'typescript', '/src/app.ts');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, false);
      assert.ok(result.reason?.includes('Function arguments'));
    });

    it('rejects arrays', () => {
      const token = buildTestToken();
      const code = `const keys = ["${token}"];`;
      const finding = createDummyFinding(0, code.indexOf(token), code.indexOf(token) + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'typescript', '/src/app.ts');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, false);
      assert.ok(result.reason?.toLowerCase().includes('array'));
    });

    it('rejects remediation on .env files themselves', () => {
      const token = buildTestToken();
      const code = `API_KEY=${token}`;
      const finding = createDummyFinding(0, 8, 8 + token.length, token);
      const result = analyzeRemediationCandidate(code, finding, 'dotenv', '/project/.env');

      assert.ok(result);
      assert.strictEqual(result.canRemediate, false);
      assert.ok(result.reason?.includes('.env'));
    });
  });
});
