import * as assert from 'assert';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runPreCommitCheck, runPreCommitCheckAsync } from '../../src/git/hookRunner';
import { createDefaultPolicy } from '../../src/policy/defaultPolicy';
import { PolicyEngine } from '../../src/policy/policyEngine';
import { PolicyStore } from '../../src/policy/policyStore';
import { parseNodeMajorVersion, resolveNodeRuntime } from '../../src/runtime/nodeResolver';
import {
  formatNativeCommand,
  readRunnerManifest,
  stageGlobalRunner,
} from '../../src/runtime/runnerInstaller';
import { SecretScanner } from '../../src/scanner/scanner';

describe('Cross-Surface Policy Parity & Node Runtime Installer', () => {
  let tmpDir: string;

  const buildAwsKey = () =>
    String.fromCharCode(65, 75, 73, 65) + ['PARI', 'TY01', '2345', '6789'].join('');

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-parity-test-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('produces identical findings across Editor SecretScanner, PolicyEngine, and Git hookRunner', async () => {
    const repoDir = path.join(tmpDir, 'repo');
    const policyPath = path.join(tmpDir, 'policy.json');
    fs.mkdirSync(repoDir, { recursive: true });
    execFileSync('git', ['init'], { cwd: repoDir });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repoDir });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repoDir });

    const policy = createDefaultPolicy();
    policy.scanner.minEntropy = 3.5;
    policy.scanner.disabledDetectors = ['jwt-token'];
    policy.scanner.customPatterns = [
      {
        id: 'acme-tok',
        name: 'Acme Token',
        regex: 'acme_sec_[0-9a-zA-Z]{20}',
        confidence: 'high',
      },
    ];

    const store = new PolicyStore(policyPath);
    store.writePolicyAtomic(policy);

    const customSecret = ['acme', 'sec', 'ABCDEFGHIJ1234567890'].join('_');
    const jwtHeader = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
    const jwtBody = Buffer.from('{"sub":"1234567890123"}').toString('base64url');
    const fakeJwt = `${jwtHeader}.${jwtBody}.sig1234567890abcd`;

    const sampleContent = [
      `const aws = "${buildAwsKey()}";`,
      `const custom = "${customSecret}";`,
      `const ignoredJwt = "${fakeJwt}";`,
    ].join('\n');

    const sampleFile = path.join(repoDir, 'app.ts');
    fs.writeFileSync(sampleFile, sampleContent, 'utf8');
    execFileSync('git', ['add', 'app.ts'], { cwd: repoDir });

    // 1. Editor SecretScanner configured from canonical policy
    const editorScanner = new SecretScanner({
      minEntropy: policy.scanner.minEntropy,
      customPatterns: policy.scanner.customPatterns,
      disabledDetectors: policy.scanner.disabledDetectors,
    });
    const editorFindings = editorScanner.scan(sampleContent, sampleFile);

    // 2. PolicyEngine
    const engine = new PolicyEngine(policy, { workspaceRoots: [repoDir] });
    const policyDecision = await engine.inspectFileRead({
      targetPath: sampleFile,
      workspaceRoots: [repoDir],
    });

    // 3. Git pre-commit sync + async runners
    const gitSync = runPreCommitCheck(repoDir, { policyPath });
    const gitAsync = await runPreCommitCheckAsync(repoDir, { policyPath });

    const editorIds = editorFindings.map((f) => `${f.detectorId}:${f.matchedValueMasked}`);
    const policyIds = policyDecision.findings.map((f) => `${f.detectorId}:${f.matchedValueMasked}`);
    const gitSyncIds = gitSync.findings.map(
      (f) => `${f.finding.detectorId}:${f.finding.matchedValueMasked}`
    );
    const gitAsyncIds = gitAsync.findings.map(
      (f) => `${f.finding.detectorId}:${f.finding.matchedValueMasked}`
    );

    assert.strictEqual(editorFindings.length, 2); // AWS + Custom (JWT disabled)
    assert.deepStrictEqual(policyIds, editorIds);
    assert.deepStrictEqual(gitSyncIds, editorIds);
    assert.deepStrictEqual(gitAsyncIds, editorIds);
  });

  describe('Node Runtime Resolution & Staging Installer', () => {
    it('parses Node semver major version accurately', () => {
      assert.deepStrictEqual(parseNodeMajorVersion('v20.11.1\n'), {
        valid: true,
        version: 'v20.11.1',
        major: 20,
      });
      assert.deepStrictEqual(parseNodeMajorVersion('v16.20.2'), {
        valid: true,
        version: 'v16.20.2',
        major: 16,
      });
      assert.strictEqual(parseNodeMajorVersion('not-a-version').valid, false);
    });

    it('resolves current Node runtime cleanly and enforces minimum version boundary', () => {
      const okRes = resolveNodeRuntime({ minMajor: 16 });
      assert.strictEqual(okRes.found, true);
      assert.ok(okRes.nodePath);
      assert.ok((okRes.major || 0) >= 16);

      // Requiring an impossibly high version fails clearly instead of lying
      const failRes = resolveNodeRuntime({ minMajor: 999, overridePath: process.execPath });
      assert.strictEqual(failRes.found, false);
      assert.ok(failRes.reason?.includes('>= 999.0.0'));
    });

    it('stages global runner atomically, updates manifest, and handles paths with spaces', () => {
      const binWithSpaces = path.join(tmpDir, 'Leak Shield Bin');
      const sourceV1 = 'console.log("v1");\n';
      const res1 = stageGlobalRunner('hookRunner.js', sourceV1, {
        binDir: binWithSpaces,
        version: '1.1.0',
        nodePath: process.execPath,
        nodeVersion: process.version,
      });
      assert.strictEqual(res1.success, true);
      assert.strictEqual(res1.updated, true);

      // Idempotent re-stage skips unnecessary rewrite
      const res2 = stageGlobalRunner('hookRunner.js', sourceV1, {
        binDir: binWithSpaces,
        version: '1.1.0',
      });
      assert.strictEqual(res2.success, true);
      assert.strictEqual(res2.updated, false);

      // Content update overwrites atomically
      const res3 = stageGlobalRunner('hookRunner.js', 'console.log("v2");\n', {
        binDir: binWithSpaces,
        version: '1.2.0',
      });
      assert.strictEqual(res3.success, true);
      assert.strictEqual(res3.updated, true);

      const manifest = readRunnerManifest(binWithSpaces);
      assert.strictEqual(manifest.runners['hookRunner.js']?.version, '1.2.0');

      // Verify companion static regexWorker.js is staged beside hookRunner.js when source file has sibling worker
      const fakeDistDir = path.join(tmpDir, 'fake-dist');
      const stageBinDir = path.join(tmpDir, 'stage-bin');
      fs.mkdirSync(fakeDistDir, { recursive: true });
      fs.writeFileSync(path.join(fakeDistDir, 'hookRunner.js'), 'console.log("runner");\n');
      fs.writeFileSync(path.join(fakeDistDir, 'regexWorker.js'), 'console.log("worker");\n');
      const stagedWithWorker = stageGlobalRunner(
        'hookRunner.js',
        path.join(fakeDistDir, 'hookRunner.js'),
        { binDir: stageBinDir, version: '1.2.0' }
      );
      assert.strictEqual(stagedWithWorker.success, true);
      assert.strictEqual(fs.existsSync(path.join(stageBinDir, 'hookRunner.js')), true);
      assert.strictEqual(fs.existsSync(path.join(stageBinDir, 'regexWorker.js')), true);
      const workerManifest = readRunnerManifest(stageBinDir);
      assert.ok(workerManifest.runners['regexWorker.js']);

      const winCmd = formatNativeCommand(
        'C:\\Program Files\\nodejs\\node.exe',
        'C:\\Users\\Jane Doe\\.leakshield\\bin\\agentBridge.js',
        ['--adapter', 'gemini-cli'],
        'win32'
      );
      assert.strictEqual(
        winCmd,
        '"C:\\Program Files\\nodejs\\node.exe" "C:\\Users\\Jane Doe\\.leakshield\\bin\\agentBridge.js" "--adapter" "gemini-cli"'
      );
    });
  });
});
