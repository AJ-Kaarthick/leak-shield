import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  generateEnvAddition,
  generateExampleAddition,
  generateGitignoreAddition,
  inspectEnvFile,
  inspectExampleFile,
  inspectGitignore,
  validateRemediationPlan,
} from '../../src/remediation/envManager';
import { RemediationPlan } from '../../src/remediation/types';

describe('Environment Manager & File Operations', () => {
  let tmpDir: string;
  const testSecret = ['sec', 'ret', 'token', '987654321'].join('_');

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-env-test-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('.env inspection & generation', () => {
    it('returns exists: false for non-existent .env', () => {
      const status = inspectEnvFile(path.join(tmpDir, '.env'), 'API_KEY');
      assert.strictEqual(status.exists, false);
      assert.strictEqual(status.hasKey, false);
    });

    it('detects existing key with masked value in .env', () => {
      const envPath = path.join(tmpDir, '.env');
      fs.writeFileSync(envPath, `# Config\nPORT=3000\nAPI_KEY=${testSecret}\n`);

      const status = inspectEnvFile(envPath, 'API_KEY');
      assert.strictEqual(status.exists, true);
      assert.strictEqual(status.hasKey, true);
      assert.ok(status.existingValueMasked);
      assert.ok(!status.existingValueMasked?.includes(testSecret));
      assert.ok(status.existingValueMasked?.includes('****'));
    });

    it('generates new .env content when file does not exist', () => {
      const output = generateEnvAddition(null, 'API_KEY', testSecret);
      assert.strictEqual(output, `API_KEY=${testSecret}\n`);
    });

    it('appends key cleanly to existing .env without destroying comments', () => {
      const initial = '# Project Settings\nPORT=8080\n';
      const output = generateEnvAddition(initial, 'API_KEY', testSecret);
      assert.ok(output.includes('# Project Settings\nPORT=8080\n'));
      assert.ok(output.includes(`API_KEY=${testSecret}`));
    });

    it('updates existing key in place without destroying other entries', () => {
      const initial = '# Project Settings\nAPI_KEY=old_secret\nDEBUG=true\n';
      const output = generateEnvAddition(initial, 'API_KEY', testSecret);
      assert.ok(output.includes('# Project Settings\n'));
      assert.ok(output.includes(`API_KEY=${testSecret}`));
      assert.ok(!output.includes('old_secret'));
      assert.ok(output.includes('DEBUG=true'));
    });
  });

  describe('.env.example generation', () => {
    it('inspects non-existent and existing .env.example files', () => {
      const examplePath = path.join(tmpDir, '.env.example');
      const missing = inspectExampleFile(examplePath, 'API_KEY');
      assert.strictEqual(missing.exists, false);

      fs.writeFileSync(examplePath, 'API_KEY=\n');
      const existing = inspectExampleFile(examplePath, 'API_KEY');
      assert.strictEqual(existing.exists, true);
      assert.strictEqual(existing.hasKey, true);
    });

    it('generates new .env.example with empty value (never raw secret)', () => {
      const output = generateExampleAddition(null, 'API_KEY');
      assert.strictEqual(output, 'API_KEY=\n');
      assert.ok(!output.includes(testSecret));
    });

    it('appends key to existing .env.example without duplicating', () => {
      const initial = 'PORT=\nAPI_KEY=\n';
      const output = generateExampleAddition(initial, 'API_KEY');
      assert.strictEqual(output, initial);
    });

    it('appends new key to existing .env.example', () => {
      const initial = 'PORT=\n';
      const output = generateExampleAddition(initial, 'API_KEY');
      assert.ok(output.includes('PORT=\n'));
      assert.ok(output.includes('API_KEY=\n'));
    });
  });

  describe('.gitignore inspection & generation', () => {
    it('detects when .env is already ignored', () => {
      const gitignorePath = path.join(tmpDir, '.gitignore');
      fs.writeFileSync(gitignorePath, 'node_modules/\n.env\ndist/\n');

      const status = inspectGitignore(gitignorePath);
      assert.strictEqual(status.exists, true);
      assert.strictEqual(status.isEnvIgnored, true);
    });

    it('does NOT treat .env.* or .env.local as ignoring the exact .env file', () => {
      const gitignorePath = path.join(tmpDir, '.gitignore');
      fs.writeFileSync(gitignorePath, 'node_modules/\n.env.*\n.env.local\n');

      const status = inspectGitignore(gitignorePath);
      assert.strictEqual(status.isEnvIgnored, false);
    });

    it('detects legitimate wildcards and path variations that ignore .env', () => {
      const gitignorePath = path.join(tmpDir, '.gitignore');
      fs.writeFileSync(gitignorePath, 'node_modules/\n*.env\n');
      assert.strictEqual(inspectGitignore(gitignorePath).isEnvIgnored, true);

      fs.writeFileSync(gitignorePath, 'node_modules/\n/.env\n');
      assert.strictEqual(inspectGitignore(gitignorePath).isEnvIgnored, true);

      fs.writeFileSync(gitignorePath, 'node_modules/\n**/.env\n');
      assert.strictEqual(inspectGitignore(gitignorePath).isEnvIgnored, true);

      fs.writeFileSync(gitignorePath, 'node_modules/\n.env*\n');
      assert.strictEqual(inspectGitignore(gitignorePath).isEnvIgnored, true);
    });

    it('detects when .env is not ignored', () => {
      const gitignorePath = path.join(tmpDir, '.gitignore');
      fs.writeFileSync(gitignorePath, 'node_modules/\ndist/\n');

      const status = inspectGitignore(gitignorePath);
      assert.strictEqual(status.exists, true);
      assert.strictEqual(status.isEnvIgnored, false);
    });

    it('appends minimal .env entry to .gitignore', () => {
      const initial = 'node_modules/\n';
      const output = generateGitignoreAddition(initial);
      assert.ok(output.includes('node_modules/\n'));
      assert.ok(output.endsWith('.env\n'));
    });

    it('does not duplicate .env if already in .gitignore', () => {
      const initial = 'node_modules/\n.env\n';
      const output = generateGitignoreAddition(initial);
      assert.strictEqual(output, initial);
    });
  });

  describe('Remediation Plan Pre-Validation', () => {
    const validPlan: RemediationPlan = {
      sourceUriFsPath: '',
      targetRange: { startLine: 0, startCharacter: 16, endLine: 0, endCharacter: 40 },
      originalTextMasked: 'secr...****',
      replacementExpr: 'process.env.API_KEY',
      envVarName: 'API_KEY',
      rawValue: testSecret,
      envStatus: { exists: false, filePath: '', hasKey: false },
      exampleStatus: { exists: false, filePath: '', hasKey: false },
      gitignoreStatus: { exists: false, filePath: '', isEnvIgnored: false },
      envAdditionText: `API_KEY=${testSecret}\n`,
      exampleAdditionText: 'API_KEY=\n',
      gitignoreAdditionText: '.env\n',
    };

    it('validates a correct plan inside the workspace', () => {
      const sourceFile = path.join(tmpDir, 'src', 'app.ts');
      fs.mkdirSync(path.dirname(sourceFile), { recursive: true });
      fs.writeFileSync(sourceFile, 'const API_KEY = "test";');

      const plan: RemediationPlan = {
        ...validPlan,
        sourceUriFsPath: sourceFile,
      };

      const result = validateRemediationPlan(plan, tmpDir);
      assert.strictEqual(result.valid, true);
    });

    it('rejects plan if source file is outside workspace boundary', () => {
      const outsideSource = path.join(os.tmpdir(), 'outside.ts');
      fs.writeFileSync(outsideSource, 'test');

      const plan: RemediationPlan = {
        ...validPlan,
        sourceUriFsPath: outsideSource,
      };

      const result = validateRemediationPlan(plan, tmpDir);
      assert.strictEqual(result.valid, false);
      assert.ok(result.reason?.includes('workspace boundary'));
      fs.rmSync(outsideSource, { force: true });
    });

    it('rejects plan with invalid environment variable identifier', () => {
      const sourceFile = path.join(tmpDir, 'app.ts');
      fs.writeFileSync(sourceFile, 'test');

      const plan: RemediationPlan = {
        ...validPlan,
        sourceUriFsPath: sourceFile,
        envVarName: '123_INVALID-NAME',
      };

      const result = validateRemediationPlan(plan, tmpDir);
      assert.strictEqual(result.valid, false);
      assert.ok(result.reason?.includes('Invalid environment variable'));
    });

    it('rejects plan if .env.example addition text contains the raw secret', () => {
      const sourceFile = path.join(tmpDir, 'app.ts');
      fs.writeFileSync(sourceFile, 'test');

      const plan: RemediationPlan = {
        ...validPlan,
        sourceUriFsPath: sourceFile,
        exampleAdditionText: `API_KEY=${testSecret}\n`, // Safety violation!
      };

      const result = validateRemediationPlan(plan, tmpDir);
      assert.strictEqual(result.valid, false);
      assert.ok(result.reason?.includes('Safety violation'));
    });
  });
});
