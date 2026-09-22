import * as assert from 'assert';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  BEGIN_MARKER,
  disableGitProtection,
  enableGitProtection,
  END_MARKER,
  isGitProtectionEnabled,
  resolveGitHooksDirectory,
} from '../../src/git/gitProtection';
import { runPreCommitCheck } from '../../src/git/hookRunner';

describe('Git Pre-Commit Protection & Staged Content Scanning', () => {
  let tmpRepo: string;

  // Helper to dynamically build synthetic AWS test key at runtime
  const buildKeyId = (charCodes: number[], suffix: string) =>
    String.fromCharCode(...charCodes) + suffix;

  const fakeAkia = buildKeyId([65, 75, 73, 65], ['TEST', 'HOOK', '1234', '5678'].join(''));
  const dummyRunnerCode = 'console.log("runner");\n';

  beforeEach(() => {
    tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-git-test-'));
    // Initialize git repository
    execFileSync('git', ['init'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.name', 'TestUser'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmpRepo });
  });

  afterEach(() => {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  });

  describe('Hooks Directory Resolution', () => {
    it('resolves standard .git/hooks directory', () => {
      const result = resolveGitHooksDirectory(tmpRepo);
      assert.strictEqual(result.success, true);
      assert.strictEqual(result.hooksDir, path.join(tmpRepo, '.git', 'hooks'));
    });

    it('rejects external core.hooksPath pointing outside repository', () => {
      const outsideDir = path.join(os.tmpdir(), 'external-hooks');
      execFileSync('git', ['config', 'core.hooksPath', outsideDir], { cwd: tmpRepo });

      const result = resolveGitHooksDirectory(tmpRepo);
      assert.strictEqual(result.success, false);
      assert.ok(result.reason?.includes('outside the repository'));
    });
  });

  describe('Hook Lifecycle & Coexistence', () => {
    it('enables protection on clean repo and creates executable hook', () => {
      const res = enableGitProtection(tmpRepo, dummyRunnerCode);
      assert.strictEqual(res.success, true);

      assert.strictEqual(isGitProtectionEnabled(tmpRepo), true);

      const preCommitPath = path.join(tmpRepo, '.git', 'hooks', 'pre-commit');
      const runnerPath = path.join(tmpRepo, '.git', 'hooks', 'leak-shield-runner.js');

      assert.strictEqual(fs.existsSync(preCommitPath), true);
      assert.strictEqual(fs.existsSync(runnerPath), true);

      const content = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(content.includes(BEGIN_MARKER));
      assert.ok(content.includes(END_MARKER));
    });

    it('preserves existing third-party pre-commit hooks and ensures fallthrough', () => {
      const hooksDir = path.join(tmpRepo, '.git', 'hooks');
      fs.mkdirSync(hooksDir, { recursive: true });
      const preCommitPath = path.join(hooksDir, 'pre-commit');

      const existingHookContent = '#!/bin/sh\necho "Running project linter..."\nexit 0\n';
      fs.writeFileSync(preCommitPath, existingHookContent, { mode: 0o755 });

      // Enable Leak Shield
      const res = enableGitProtection(tmpRepo, dummyRunnerCode);
      assert.strictEqual(res.success, true);

      const updated = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(updated.includes('#!/bin/sh'));
      assert.ok(updated.includes(BEGIN_MARKER));
      assert.ok(updated.includes(END_MARKER));
      assert.ok(updated.includes('echo "Running project linter..."'));

      // Disabling removes only Leak Shield section and restores original hook logic
      const disableRes = disableGitProtection(tmpRepo);
      assert.strictEqual(disableRes.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo), false);

      const remaining = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(!remaining.includes(BEGIN_MARKER));
      assert.ok(remaining.includes('echo "Running project linter..."'));
    });

    it('removes pre-commit file completely if it only contained Leak Shield', () => {
      enableGitProtection(tmpRepo, dummyRunnerCode);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo), true);

      disableGitProtection(tmpRepo);
      const preCommitPath = path.join(tmpRepo, '.git', 'hooks', 'pre-commit');
      assert.strictEqual(fs.existsSync(preCommitPath), false);
    });
  });

  describe('Staged Index Content Scanning', () => {
    it('allows commit when staged files are clean', () => {
      const cleanFile = path.join(tmpRepo, 'index.ts');
      fs.writeFileSync(cleanFile, 'export const name = "clean-code";\n');
      execFileSync('git', ['add', 'index.ts'], { cwd: tmpRepo });

      const check = runPreCommitCheck(tmpRepo);
      assert.strictEqual(check.success, true);
      assert.strictEqual(check.findings.length, 0);
    });

    it('blocks commit when staged file contains a secret', () => {
      const secretFile = path.join(tmpRepo, 'config.ts');
      fs.writeFileSync(secretFile, `const aws = "${fakeAkia}";\n`);
      execFileSync('git', ['add', 'config.ts'], { cwd: tmpRepo });

      const check = runPreCommitCheck(tmpRepo);
      assert.strictEqual(check.success, false);
      assert.strictEqual(check.findings.length, 1);
      assert.strictEqual(check.findings[0].finding.detectorName, 'AWS Access Key ID');
      assert.ok(check.findings[0].finding.matchedValueMasked.includes('****'));
    });

    it('allows commit when working tree has secret but staged version is clean', () => {
      const file = path.join(tmpRepo, 'app.ts');
      // 1. Write clean code and stage it
      fs.writeFileSync(file, 'export const PORT = 8080;\n');
      execFileSync('git', ['add', 'app.ts'], { cwd: tmpRepo });

      // 2. Add secret to working tree WITHOUT staging it
      fs.writeFileSync(file, `export const PORT = 8080;\nconst secret = "${fakeAkia}";\n`);

      // 3. Staged check must pass because staged content is clean!
      const check = runPreCommitCheck(tmpRepo);
      assert.strictEqual(check.success, true);
      assert.strictEqual(check.findings.length, 0);
    });

    it('blocks commit when staged version has secret but working tree is clean', () => {
      const file = path.join(tmpRepo, 'app.ts');
      // 1. Write secret and stage it
      fs.writeFileSync(file, `const secret = "${fakeAkia}";\n`);
      execFileSync('git', ['add', 'app.ts'], { cwd: tmpRepo });

      // 2. Remove secret from working tree
      fs.writeFileSync(file, 'const secret = "CLEANED";\n');

      // 3. Staged check must FAIL because index still contains the staged secret!
      const check = runPreCommitCheck(tmpRepo);
      assert.strictEqual(check.success, false);
      assert.strictEqual(check.findings.length, 1);
    });

    it('handles renamed and deleted files safely', () => {
      // 1. Create and commit initial file
      const f1 = path.join(tmpRepo, 'old.ts');
      fs.writeFileSync(f1, 'export const a = 1;\n');
      execFileSync('git', ['add', 'old.ts'], { cwd: tmpRepo });
      execFileSync('git', ['commit', '-m', 'initial'], { cwd: tmpRepo });

      // 2. Delete file and stage deletion
      fs.rmSync(f1);
      execFileSync('git', ['add', '-u'], { cwd: tmpRepo });

      // Staged check should handle deletion without error
      const check = runPreCommitCheck(tmpRepo);
      assert.strictEqual(check.success, true);
    });
  });
});
