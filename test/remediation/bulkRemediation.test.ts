import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  buildBulkRemediationPlan,
  DocumentScanTarget,
  rangesOverlap,
  validateBulkRemediationPlan,
} from '../../src/remediation/bulkPlan';
import { FindingRange, SecretFinding } from '../../src/types';

describe('Bulk Secret Remediation Engine', () => {
  let tmpDir: string;
  const secretA = ['mock', 'token', 'aaaa', '1111'].join('_');
  const secretB = ['mock', 'token', 'bbbb', '2222'].join('_');
  const secretC = ['mock', 'token', 'cccc', '3333'].join('_');

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-bulk-test-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('Range Overlap Calculation', () => {
    it('detects overlapping ranges on the same line', () => {
      const r1: FindingRange = { startLine: 2, startCharacter: 10, endLine: 2, endCharacter: 25 };
      const r2: FindingRange = { startLine: 2, startCharacter: 20, endLine: 2, endCharacter: 35 };
      assert.strictEqual(rangesOverlap(r1, r2), true);
      assert.strictEqual(rangesOverlap(r2, r1), true);
    });

    it('returns false for adjacent non-overlapping ranges on the same line', () => {
      const r1: FindingRange = { startLine: 2, startCharacter: 10, endLine: 2, endCharacter: 20 };
      const r2: FindingRange = { startLine: 2, startCharacter: 20, endLine: 2, endCharacter: 30 };
      assert.strictEqual(rangesOverlap(r1, r2), false);
      assert.strictEqual(rangesOverlap(r2, r1), false);
    });

    it('returns false for ranges on different lines', () => {
      const r1: FindingRange = { startLine: 1, startCharacter: 5, endLine: 1, endCharacter: 20 };
      const r2: FindingRange = { startLine: 3, startCharacter: 5, endLine: 3, endCharacter: 20 };
      assert.strictEqual(rangesOverlap(r1, r2), false);
    });
  });

  describe('Bulk Plan Builder', () => {
    it('builds plan for multiple safe secrets in a single file', () => {
      const filePath = path.join(tmpDir, 'service.ts');
      const content = [
        `const API_KEY = "${secretA}";`,
        `const clientSecret = "${secretB}";`,
      ].join('\n');
      fs.writeFileSync(filePath, content);

      const findings: SecretFinding[] = [
        {
          detectorId: 'generic',
          detectorName: 'Generic Secret',
          description: 'Secret token',
          confidence: 'high',
          range: { startLine: 0, startCharacter: 17, endLine: 0, endCharacter: 17 + secretA.length },
          matchedValueMasked: 'mock****1111',
        },
        {
          detectorId: 'generic',
          detectorName: 'Generic Secret',
          description: 'Secret token',
          confidence: 'high',
          range: { startLine: 1, startCharacter: 22, endLine: 1, endCharacter: 22 + secretB.length },
          matchedValueMasked: 'mock****2222',
        },
      ];

      const doc: DocumentScanTarget = {
        uri: { fsPath: filePath, toString: () => filePath },
        getText: () => content,
        languageId: 'typescript',
        findings,
      };

      const plan = buildBulkRemediationPlan([doc], tmpDir);

      assert.strictEqual(plan.filePlans.length, 1);
      assert.strictEqual(plan.filePlans[0].replacements.length, 2);
      assert.strictEqual(plan.skippedFindings.length, 0);

      // Check replacements
      const rep1 = plan.filePlans[0].replacements[0];
      assert.strictEqual(rep1.envVarName, 'API_KEY');
      assert.strictEqual(rep1.replacementExpr, 'process.env.API_KEY');
      assert.strictEqual(rep1.rawValue, secretA);

      const rep2 = plan.filePlans[0].replacements[1];
      assert.strictEqual(rep2.envVarName, 'CLIENT_SECRET');
      assert.strictEqual(rep2.replacementExpr, 'process.env.CLIENT_SECRET');
      assert.strictEqual(rep2.rawValue, secretB);

      // Check .env content contains both
      assert.ok(plan.envAdditionText.includes(`API_KEY=${secretA}`));
      assert.ok(plan.envAdditionText.includes(`CLIENT_SECRET=${secretB}`));

      // Check .env.example never contains secrets
      assert.ok(plan.exampleAdditionText.includes('API_KEY='));
      assert.ok(plan.exampleAdditionText.includes('CLIENT_SECRET='));
      assert.ok(!plan.exampleAdditionText.includes(secretA));
      assert.ok(!plan.exampleAdditionText.includes(secretB));

      // Check .gitignore status
      assert.strictEqual(plan.gitignoreStatus.isEnvIgnored, false);
      assert.ok(plan.gitignoreAdditionText?.includes('.env'));
    });

    it('builds multi-file workspace plan across TypeScript and Python files', () => {
      const tsPath = path.join(tmpDir, 'index.ts');
      const pyPath = path.join(tmpDir, 'worker.py');

      const tsContent = `const STRIPE_KEY = "${secretA}";\n`;
      const pyContent = `import os\nDATABASE_PASSWORD = "${secretB}"\n`;

      fs.writeFileSync(tsPath, tsContent);
      fs.writeFileSync(pyPath, pyContent);

      const tsFinding: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Stripe Key',
        description: 'Stripe token',
        confidence: 'high',
        range: { startLine: 0, startCharacter: 20, endLine: 0, endCharacter: 20 + secretA.length },
        matchedValueMasked: 'mock****1111',
      };

      const pyFinding: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'DB Password',
        description: 'Database Password',
        confidence: 'high',
        range: { startLine: 1, startCharacter: 21, endLine: 1, endCharacter: 21 + secretB.length },
        matchedValueMasked: 'mock****2222',
      };

      const documents: DocumentScanTarget[] = [
        {
          uri: { fsPath: tsPath, toString: () => tsPath },
          getText: () => tsContent,
          languageId: 'typescript',
          findings: [tsFinding],
        },
        {
          uri: { fsPath: pyPath, toString: () => pyPath },
          getText: () => pyContent,
          languageId: 'python',
          findings: [pyFinding],
        },
      ];

      const plan = buildBulkRemediationPlan(documents, tmpDir);

      assert.strictEqual(plan.filePlans.length, 2);
      assert.strictEqual(plan.skippedFindings.length, 0);

      const tsRep = plan.filePlans.find((fp) => fp.sourceUriFsPath === tsPath)?.replacements[0];
      const pyRep = plan.filePlans.find((fp) => fp.sourceUriFsPath === pyPath)?.replacements[0];

      assert.strictEqual(tsRep?.replacementExpr, 'process.env.STRIPE_KEY');
      assert.strictEqual(pyRep?.replacementExpr, 'os.environ["DATABASE_PASSWORD"]');

      assert.strictEqual(plan.uniqueEnvVars.size, 2);
    });

    it('deduplicates identical variables when matching secret value is shared across files', () => {
      const file1 = path.join(tmpDir, 'file1.ts');
      const file2 = path.join(tmpDir, 'file2.ts');

      const content1 = `const SHARED_TOKEN = "${secretA}";\n`;
      const content2 = `const SHARED_TOKEN = "${secretA}";\n`;

      fs.writeFileSync(file1, content1);
      fs.writeFileSync(file2, content2);

      const finding1: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Token',
        description: 'Token',
        confidence: 'high',
        range: { startLine: 0, startCharacter: 22, endLine: 0, endCharacter: 22 + secretA.length },
        matchedValueMasked: 'mock****1111',
      };
      const finding2: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Token',
        description: 'Token',
        confidence: 'high',
        range: { startLine: 0, startCharacter: 22, endLine: 0, endCharacter: 22 + secretA.length },
        matchedValueMasked: 'mock****1111',
      };

      const documents: DocumentScanTarget[] = [
        { uri: { fsPath: file1, toString: () => file1 }, getText: () => content1, languageId: 'typescript', findings: [finding1] },
        { uri: { fsPath: file2, toString: () => file2 }, getText: () => content2, languageId: 'typescript', findings: [finding2] },
      ];

      const plan = buildBulkRemediationPlan(documents, tmpDir);

      assert.strictEqual(plan.filePlans.length, 2);
      assert.strictEqual(plan.skippedFindings.length, 0);
      assert.strictEqual(plan.uniqueEnvVars.size, 1);
      assert.strictEqual(plan.uniqueEnvVars.get('SHARED_TOKEN'), secretA);
    });

    it('skips conflicting secret when same variable name has differing secret values', () => {
      const file1 = path.join(tmpDir, 'clientA.ts');
      const file2 = path.join(tmpDir, 'clientB.ts');

      const content1 = `const API_KEY = "${secretA}";\n`;
      const content2 = `const API_KEY = "${secretB}";\n`;

      fs.writeFileSync(file1, content1);
      fs.writeFileSync(file2, content2);

      const f1: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Token',
        description: 'Token',
        confidence: 'high',
        range: { startLine: 0, startCharacter: 17, endLine: 0, endCharacter: 17 + secretA.length },
        matchedValueMasked: 'mock****1111',
      };
      const f2: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Token',
        description: 'Token',
        confidence: 'high',
        range: { startLine: 0, startCharacter: 17, endLine: 0, endCharacter: 17 + secretB.length },
        matchedValueMasked: 'mock****2222',
      };

      const documents: DocumentScanTarget[] = [
        { uri: { fsPath: file1, toString: () => file1 }, getText: () => content1, languageId: 'typescript', findings: [f1] },
        { uri: { fsPath: file2, toString: () => file2 }, getText: () => content2, languageId: 'typescript', findings: [f2] },
      ];

      const plan = buildBulkRemediationPlan(documents, tmpDir);

      assert.strictEqual(plan.filePlans.length, 1);
      assert.strictEqual(plan.skippedFindings.length, 1);
      assert.ok(plan.skippedFindings[0].reason.includes('Variable name collision'));
    });

    it('safely separates safe findings from skipped ambiguous/unsafe patterns', () => {
      const filePath = path.join(tmpDir, 'mixed.ts');
      const content = [
        `const SAFE_KEY = "${secretA}";`,
        `const x = "${secretB}";`, // ambiguous identifier
        `connect("${secretC}");`, // function argument
      ].join('\n');
      fs.writeFileSync(filePath, content);

      const f1: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Token',
        description: 'Token',
        confidence: 'high',
        range: { startLine: 0, startCharacter: 18, endLine: 0, endCharacter: 18 + secretA.length },
        matchedValueMasked: 'mock****1111',
      };
      const f2: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Token',
        description: 'Token',
        confidence: 'high',
        range: { startLine: 1, startCharacter: 11, endLine: 1, endCharacter: 11 + secretB.length },
        matchedValueMasked: 'mock****2222',
      };
      const f3: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Token',
        description: 'Token',
        confidence: 'high',
        range: { startLine: 2, startCharacter: 9, endLine: 2, endCharacter: 9 + secretC.length },
        matchedValueMasked: 'mock****3333',
      };

      const documents: DocumentScanTarget[] = [
        {
          uri: { fsPath: filePath, toString: () => filePath },
          getText: () => content,
          languageId: 'typescript',
          findings: [f1, f2, f3],
        },
      ];

      const plan = buildBulkRemediationPlan(documents, tmpDir);

      assert.strictEqual(plan.filePlans.length, 1);
      assert.strictEqual(plan.filePlans[0].replacements.length, 1);
      assert.strictEqual(plan.filePlans[0].replacements[0].envVarName, 'SAFE_KEY');

      assert.strictEqual(plan.skippedFindings.length, 2);
      assert.ok(plan.skippedFindings.some((s) => s.reason.includes('Ambiguous identifier')));
      assert.ok(plan.skippedFindings.some((s) => s.reason.includes('Function arguments')));
    });

    it('skips Python file if import os is missing', () => {
      const pyPath = path.join(tmpDir, 'no_os.py');
      const content = `API_KEY = "${secretA}"\n`;
      fs.writeFileSync(pyPath, content);

      const f: SecretFinding = {
        detectorId: 'generic',
        detectorName: 'Token',
        description: 'Token',
        confidence: 'high',
        range: { startLine: 0, startCharacter: 11, endLine: 0, endCharacter: 11 + secretA.length },
        matchedValueMasked: 'mock****1111',
      };

      const plan = buildBulkRemediationPlan(
        [{ uri: { fsPath: pyPath, toString: () => pyPath }, getText: () => content, languageId: 'python', findings: [f] }],
        tmpDir
      );

      assert.strictEqual(plan.filePlans.length, 0);
      assert.strictEqual(plan.skippedFindings.length, 1);
      assert.ok(plan.skippedFindings[0].reason.includes('import os'));
    });
  });

  describe('Pre-Validation Security & Safety', () => {
    it('validates a correct bulk remediation plan', () => {
      const filePath = path.join(tmpDir, 'test.ts');
      fs.writeFileSync(filePath, `const API_KEY = "${secretA}";\n`);

      const plan = buildBulkRemediationPlan(
        [
          {
            uri: { fsPath: filePath, toString: () => filePath },
            getText: () => `const API_KEY = "${secretA}";\n`,
            languageId: 'typescript',
            findings: [
              {
                detectorId: 'generic',
                detectorName: 'Token',
                description: 'Token',
                confidence: 'high',
                range: { startLine: 0, startCharacter: 17, endLine: 0, endCharacter: 17 + secretA.length },
                matchedValueMasked: 'mock****1111',
              },
            ],
          },
        ],
        tmpDir
      );

      assert.strictEqual(plan.filePlans.length, 1);
      const res = validateBulkRemediationPlan(plan, tmpDir);
      assert.strictEqual(res.valid, true);
    });

    it('rejects plan if source file is outside workspace boundary', () => {
      const outsidePath = path.join(os.tmpdir(), 'outside-file.ts');
      fs.writeFileSync(outsidePath, `const API_KEY = "${secretA}";\n`);

      try {
        const plan = buildBulkRemediationPlan(
          [
            {
              uri: { fsPath: outsidePath, toString: () => outsidePath },
              getText: () => `const API_KEY = "${secretA}";\n`,
              languageId: 'typescript',
              findings: [
                {
                  detectorId: 'generic',
                  detectorName: 'Token',
                  description: 'Token',
                  confidence: 'high',
                  range: { startLine: 0, startCharacter: 17, endLine: 0, endCharacter: 17 + secretA.length },
                  matchedValueMasked: 'mock****1111',
                },
              ],
            },
          ],
          tmpDir
        );

        assert.strictEqual(plan.filePlans.length, 1);
        const res = validateBulkRemediationPlan(plan, tmpDir);
        assert.strictEqual(res.valid, false);
        assert.ok(res.reason?.includes('outside the workspace boundary'));
      } finally {
        fs.rmSync(outsidePath, { force: true });
      }
    });

    it('rejects plan if raw secret ever appears in .env.example addition text', () => {
      const filePath = path.join(tmpDir, 'test.ts');
      fs.writeFileSync(filePath, `const API_KEY = "${secretA}";\n`);

      const plan = buildBulkRemediationPlan(
        [
          {
            uri: { fsPath: filePath, toString: () => filePath },
            getText: () => `const API_KEY = "${secretA}";\n`,
            languageId: 'typescript',
            findings: [
              {
                detectorId: 'generic',
                detectorName: 'Token',
                description: 'Token',
                confidence: 'high',
                range: { startLine: 0, startCharacter: 17, endLine: 0, endCharacter: 17 + secretA.length },
                matchedValueMasked: 'mock****1111',
              },
            ],
          },
        ],
        tmpDir
      );

      assert.strictEqual(plan.filePlans.length, 1);
      // Artificially corrupt exampleAdditionText to verify safety guard
      plan.exampleAdditionText += `LEAKED=${secretA}\n`;

      const res = validateBulkRemediationPlan(plan, tmpDir);
      assert.strictEqual(res.valid, false);
      assert.ok(res.reason?.includes('real secret detected in proposed .env.example'));
    });
  });
});
