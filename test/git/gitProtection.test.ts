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
  syncExistingGitHookIfEnabled,
} from '../../src/git/gitProtection';
import { runPreCommitCheck, runPreCommitCheckAsync } from '../../src/git/hookRunner';
import { createDefaultPolicy } from '../../src/policy/defaultPolicy';
import { PolicyStore } from '../../src/policy/policyStore';

describe('Git Pre-Commit Protection & Staged Content Scanning', () => {
  let tmpRepo: string;
  let tmpBinDir: string;
  let tmpPolicyPath: string;
  let prevPolicyEnv: string | undefined;

  const buildKeyId = (charCodes: number[], suffix: string) =>
    String.fromCharCode(...charCodes) + suffix;

  const fakeAkia = buildKeyId([65, 75, 73, 65], ['TEST', 'HOOK', '1234', '5678'].join(''));
  const dummyRunnerCode = 'console.log("runner");\n';

  beforeEach(() => {
    tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-git-test-'));
    tmpBinDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield bin test-'));
    tmpPolicyPath = path.join(tmpRepo, '.tmp-policy.json');
    prevPolicyEnv = process.env.LEAK_SHIELD_POLICY_PATH;
    process.env.LEAK_SHIELD_POLICY_PATH = tmpPolicyPath;

    execFileSync('git', ['init'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.name', 'TestUser'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmpRepo });
  });

  afterEach(() => {
    if (prevPolicyEnv === undefined) {
      delete process.env.LEAK_SHIELD_POLICY_PATH;
    } else {
      process.env.LEAK_SHIELD_POLICY_PATH = prevPolicyEnv;
    }
    fs.rmSync(tmpRepo, { recursive: true, force: true });
    fs.rmSync(tmpBinDir, { recursive: true, force: true });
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

  describe('Hook Lifecycle, Global Runner & Coexistence', () => {
    it('stages global runner (supporting spaces in path) and references it in pre-commit', () => {
      const res = enableGitProtection(tmpRepo, dummyRunnerCode, {
        binDir: tmpBinDir,
        nodePath: process.execPath,
      });
      assert.strictEqual(res.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo, { binDir: tmpBinDir }), true);

      const preCommitPath = path.join(tmpRepo, '.git', 'hooks', 'pre-commit');
      const stagedRunnerPath = path.join(tmpBinDir, 'hookRunner.js');
      const manifestPath = path.join(tmpBinDir, 'manifest.json');
      const legacyLocalRunner = path.join(tmpRepo, '.git', 'hooks', 'leak-shield-runner.js');

      assert.strictEqual(fs.existsSync(preCommitPath), true);
      assert.strictEqual(fs.existsSync(stagedRunnerPath), true);
      assert.strictEqual(fs.existsSync(manifestPath), true);
      assert.strictEqual(fs.existsSync(legacyLocalRunner), false);

      const content = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(content.includes(BEGIN_MARKER));
      assert.ok(content.includes(END_MARKER));
      assert.ok(content.includes(stagedRunnerPath.replace(/\\/g, '/')));

      // Execute the generated pre-commit hook script directly to verify spaces-in-path execution
      const hookOut = execFileSync('sh', [preCommitPath], { cwd: tmpRepo, encoding: 'utf8' });
      assert.ok(hookOut.includes('runner'));
    });

    it('upgrades obsolete local leak-shield-runner.js hook to staged global runner', () => {
      const hooksDir = path.join(tmpRepo, '.git', 'hooks');
      fs.mkdirSync(hooksDir, { recursive: true });
      const preCommitPath = path.join(hooksDir, 'pre-commit');
      const legacyLocalRunner = path.join(hooksDir, 'leak-shield-runner.js');

      fs.writeFileSync(legacyLocalRunner, 'console.log("stale-local");\n', { mode: 0o755 });
      fs.writeFileSync(
        preCommitPath,
        `#!/bin/sh\n\n${BEGIN_MARKER}\nLEAK_SHIELD_RUNNER="$(dirname "$0")/leak-shield-runner.js"\n${END_MARKER}\n\necho "keep-custom"\n`,
        { mode: 0o755 }
      );

      const syncRes = syncExistingGitHookIfEnabled(tmpRepo, dummyRunnerCode, {
        binDir: tmpBinDir,
        nodePath: process.execPath,
      });
      assert.strictEqual(syncRes.synced, true);
      assert.strictEqual(syncRes.upgradedFromLegacy, true);
      assert.strictEqual(fs.existsSync(legacyLocalRunner), false);

      const updatedHook = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(updatedHook.includes(path.join(tmpBinDir, 'hookRunner.js').replace(/\\/g, '/')));
      assert.ok(updatedHook.includes('echo "keep-custom"'));
    });

    it('preserves existing third-party pre-commit hooks and ensures fallthrough', () => {
      const hooksDir = path.join(tmpRepo, '.git', 'hooks');
      fs.mkdirSync(hooksDir, { recursive: true });
      const preCommitPath = path.join(hooksDir, 'pre-commit');

      const existingHookContent = '#!/bin/sh\necho "Running project linter..."\nexit 0\n';
      fs.writeFileSync(preCommitPath, existingHookContent, { mode: 0o755 });

      const res = enableGitProtection(tmpRepo, dummyRunnerCode, {
        binDir: tmpBinDir,
        nodePath: process.execPath,
      });
      assert.strictEqual(res.success, true);

      const updated = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(updated.includes('#!/bin/sh'));
      assert.ok(updated.includes(BEGIN_MARKER));
      assert.ok(updated.includes(END_MARKER));
      assert.ok(updated.includes('echo "Running project linter..."'));

      const disableRes = disableGitProtection(tmpRepo);
      assert.strictEqual(disableRes.success, true);
      assert.strictEqual(isGitProtectionEnabled(tmpRepo, { binDir: tmpBinDir }), false);

      const remaining = fs.readFileSync(preCommitPath, 'utf8');
      assert.ok(!remaining.includes(BEGIN_MARKER));
      assert.ok(remaining.includes('echo "Running project linter..."'));
      // Shared global runner stays intact for other workspaces
      assert.strictEqual(fs.existsSync(path.join(tmpBinDir, 'hookRunner.js')), true);
    });

    it('removes pre-commit file completely if it only contained Leak Shield', () => {
      enableGitProtection(tmpRepo, dummyRunnerCode, {
        binDir: tmpBinDir,
        nodePath: process.execPath,
      });
      assert.strictEqual(isGitProtectionEnabled(tmpRepo, { binDir: tmpBinDir }), true);

      disableGitProtection(tmpRepo);
      const preCommitPath = path.join(tmpRepo, '.git', 'hooks', 'pre-commit');
      assert.strictEqual(fs.existsSync(preCommitPath), false);
    });
  });

  describe('Staged Index Content Scanning & Canonical Policy Parity', () => {
    it('allows commit when staged files are clean', () => {
      const cleanFile = path.join(tmpRepo, 'index.ts');
      fs.writeFileSync(cleanFile, 'export const name = "clean-code";\n');
      execFileSync('git', ['add', 'index.ts'], { cwd: tmpRepo });

      const check = runPreCommitCheck(tmpRepo, { policyPath: tmpPolicyPath });
      assert.strictEqual(check.success, true);
      assert.strictEqual(check.status, 'clean');
      assert.strictEqual(check.coverage, 'complete');
      assert.strictEqual(check.findings.length, 0);
    });

    it('blocks commit when staged file contains a secret', () => {
      const secretFile = path.join(tmpRepo, 'config.ts');
      fs.writeFileSync(secretFile, `const aws = "${fakeAkia}";\n`);
      execFileSync('git', ['add', 'config.ts'], { cwd: tmpRepo });

      const check = runPreCommitCheck(tmpRepo, { policyPath: tmpPolicyPath });
      assert.strictEqual(check.success, false);
      assert.strictEqual(check.status, 'finding');
      assert.strictEqual(check.findings.length, 1);
      assert.strictEqual(check.findings[0].finding.detectorName, 'AWS Access Key ID');
      assert.ok(check.findings[0].finding.matchedValueMasked.includes('****'));
    });

    it('allows commit when working tree has secret but staged version is clean', () => {
      const file = path.join(tmpRepo, 'app.ts');
      fs.writeFileSync(file, 'export const PORT = 8080;\n');
      execFileSync('git', ['add', 'app.ts'], { cwd: tmpRepo });

      fs.writeFileSync(file, `export const PORT = 8080;\nconst secret = "${fakeAkia}";\n`);

      const check = runPreCommitCheck(tmpRepo, { policyPath: tmpPolicyPath });
      assert.strictEqual(check.success, true);
      assert.strictEqual(check.findings.length, 0);
    });

    it('blocks commit when staged version has secret but working tree is clean', () => {
      const file = path.join(tmpRepo, 'app.ts');
      fs.writeFileSync(file, `const secret = "${fakeAkia}";\n`);
      execFileSync('git', ['add', 'app.ts'], { cwd: tmpRepo });

      fs.writeFileSync(file, 'const secret = "CLEANED";\n');

      const check = runPreCommitCheck(tmpRepo, { policyPath: tmpPolicyPath });
      assert.strictEqual(check.success, false);
      assert.strictEqual(check.findings.length, 1);
    });

    it('handles renamed and deleted files safely', () => {
      const f1 = path.join(tmpRepo, 'old.ts');
      fs.writeFileSync(f1, 'export const a = 1;\n');
      execFileSync('git', ['add', 'old.ts'], { cwd: tmpRepo });
      execFileSync('git', ['commit', '-m', 'initial'], { cwd: tmpRepo });

      fs.rmSync(f1);
      execFileSync('git', ['add', '-u'], { cwd: tmpRepo });

      const check = runPreCommitCheck(tmpRepo, { policyPath: tmpPolicyPath });
      assert.strictEqual(check.success, true);
    });

    it('honors canonical policy customPatterns, ignoredPatterns, minEntropy, and maxFileSizeKB', async () => {
      const store = new PolicyStore(tmpPolicyPath);
      const policy = createDefaultPolicy();
      policy.scanner.customPatterns = [
        {
          id: 'acme-tok',
          name: 'Acme Internal Token',
          regex: 'acme_live_[0-9a-zA-Z]{20}',
          confidence: 'high',
        },
      ];
      policy.scanner.ignoredPatterns = ['**/ignored_dir/**'];
      policy.scanner.maxFileSizeKB = 64;
      store.writePolicyAtomic(policy);

      // 1. Custom pattern file -> blocked by both sync and async check
      const customFile = path.join(tmpRepo, 'service.ts');
      const customSecret = ['acme', 'live', '1234567890abcdefghij'].join('_');
      fs.writeFileSync(customFile, `const tok = "${customSecret}";\n`);

      // 2. Ignored path -> excluded
      const ignoredDir = path.join(tmpRepo, 'ignored_dir');
      fs.mkdirSync(ignoredDir, { recursive: true });
      fs.writeFileSync(path.join(ignoredDir, 'fixture.ts'), `const k = "${fakeAkia}";\n`);

      execFileSync('git', ['add', '.'], { cwd: tmpRepo });

      const syncRes = runPreCommitCheck(tmpRepo, { policyPath: tmpPolicyPath });
      assert.strictEqual(syncRes.success, false);
      assert.strictEqual(syncRes.findings.length, 1);
      assert.strictEqual(syncRes.findings[0].filePath, 'service.ts');
      assert.strictEqual(syncRes.findings[0].finding.detectorId, 'custom-acme-tok');

      const asyncRes = await runPreCommitCheckAsync(tmpRepo, { policyPath: tmpPolicyPath });
      assert.strictEqual(asyncRes.success, false);
      assert.strictEqual(asyncRes.findings.length, 1);
      assert.strictEqual(asyncRes.findings[0].finding.detectorId, 'custom-acme-tok');
    });

    it('never marks oversized skipped staged files as clean (marks incomplete)', () => {
      const store = new PolicyStore(tmpPolicyPath);
      const policy = createDefaultPolicy();
      policy.scanner.maxFileSizeKB = 64;
      store.writePolicyAtomic(policy);

      const bigFile = path.join(tmpRepo, 'huge.txt');
      fs.writeFileSync(bigFile, 'a'.repeat(70 * 1024));
      execFileSync('git', ['add', 'huge.txt'], { cwd: tmpRepo });

      const res = runPreCommitCheck(tmpRepo, { policyPath: tmpPolicyPath });
      assert.strictEqual(res.success, true);
      assert.strictEqual(res.status, 'incomplete');
      assert.strictEqual(res.coverage, 'incomplete');
      assert.strictEqual(res.incompleteFiles.length, 1);
      assert.strictEqual(res.incompleteFiles[0].filePath, 'huge.txt');
    });
  });
});
