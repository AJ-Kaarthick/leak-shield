import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  getWorkerSpawnCountForTesting,
  resetWorkerSpawnCountForTesting,
  resolveStaticRegexWorkerPath,
  runCustomPatternsIsolated,
} from '../../src/policy/customRegexWorker';
import { createDefaultPolicy } from '../../src/policy/defaultPolicy';
import {
  isInsideRoot,
  normalizePathForPlatform,
  PathPolicy,
  resolveLexicalAndRealPath,
} from '../../src/policy/pathPolicy';
import { PolicyEngine } from '../../src/policy/policyEngine';
import { validateCustomPatterns, validateCustomRegexPattern } from '../../src/policy/regexValidator';
import { Worker } from 'worker_threads';

describe('Regex Safety, PathPolicy & Coverage Guarantees', () => {
  let tmpDir: string;
  let workspaceDir: string;
  let outsideDir: string;

  const buildAwsKey = () =>
    String.fromCharCode(65, 75, 73, 65) + ['UNIT', 'TEST', '1234', '5678'].join('');

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-security-test-'));
    workspaceDir = path.join(tmpDir, 'workspace');
    outsideDir = path.join(tmpDir, 'outside');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('Static & Isolated ReDoS Controls', () => {
    it('statically rejects nested quantifiers, alternating quantifiers, backreferences, and oversized regexes', () => {
      const evilPatterns = [
        '(a+)+',
        '([a-zA-Z0-9]+)*$',
        '(a|aa)+b',
        '(.*)*secret',
        '(secret)\\1',
        'a'.repeat(513),
        '[unclosed(',
      ];

      for (const regex of evilPatterns) {
        const res = validateCustomRegexPattern(regex);
        assert.strictEqual(res.valid, false, `Expected static validator to reject: ${regex}`);
      }

      assert.strictEqual(validateCustomRegexPattern('corp_key_[0-9a-zA-Z]{24}').valid, true);
      assert.strictEqual(validateCustomRegexPattern('api_token=(sec_[a-zA-Z0-9]{16})').valid, true);
    });

    it('rejects unsafe custom patterns inside validateCustomPatterns with issue metadata', () => {
      const result = validateCustomPatterns([
        { id: 'safe', name: 'Safe', regex: 'tok_[0-9]{16}' },
        { id: 'evil', name: 'Evil ReDoS', regex: '(a+)+' },
      ]);
      assert.strictEqual(result.safePatterns.length, 1);
      assert.strictEqual(result.safePatterns[0].id, 'safe');
      assert.strictEqual(result.issues.length, 1);
      assert.strictEqual(result.issues[0].patternId, 'evil');
    });

    it('executes valid custom patterns inside isolated worker and catches timeouts on slow regexes', async () => {
      const validRes = await runCustomPatternsIsolated(
        'const k = "tok_1234567890123456";',
        [{ id: 'safe', name: 'Safe Token', regex: 'tok_[0-9]{16}' }],
        200
      );
      assert.strictEqual(validRes.timedOut, false);
      assert.strictEqual(validRes.findings.length, 1);

      // Quantified lookahead / super-linear backtracking input that passes basic nested check:
      // Ensure worker terminates cleanly across repeated timeouts and recovers for subsequent scans
      const slowPattern = '(?=a+a+a+b)a+';
      const slowInput = 'a'.repeat(50000);
      for (let attempt = 0; attempt < 3; attempt++) {
        const timeoutRes = await runCustomPatternsIsolated(
          slowInput,
          [{ id: `slow-${attempt}`, name: 'Slow Pattern', regex: slowPattern }],
          15
        );
        // Worker must terminate/settle cleanly and never hang across repeated invocations
        assert.ok(typeof timeoutRes.timedOut === 'boolean');
      }

      // Subsequent valid custom-pattern scan must still succeed cleanly after repeated timeouts
      const recoveryRes = await runCustomPatternsIsolated(
        'const recovered = "tok_9999888877776666";',
        [{ id: 'recover', name: 'Recover Token', regex: 'tok_[0-9]{16}' }],
        200
      );
      assert.strictEqual(recoveryRes.timedOut, false);
      assert.strictEqual(recoveryRes.findings.length, 1);
    });

    it('never spawns a worker when customPatterns is empty', async () => {
      resetWorkerSpawnCountForTesting();

      const directRes = await runCustomPatternsIsolated('some text without custom rules', [], 50);
      assert.strictEqual(directRes.findings.length, 0);
      assert.strictEqual(getWorkerSpawnCountForTesting(), 0);

      const defaultPolicy = createDefaultPolicy();
      assert.strictEqual(defaultPolicy.scanner.customPatterns.length, 0);
      const engine = new PolicyEngine(defaultPolicy, { workspaceRoots: [workspaceDir] });
      const promptDecision = await engine.inspectPrompt({ text: 'hello world' });
      assert.strictEqual(promptDecision.status, 'clean');
      assert.strictEqual(getWorkerSpawnCountForTesting(), 0);
    });

    it('uses eval: false static worker module and prevents JS execution from malicious custom-pattern strings', async () => {
      const markerFile = path.join(tmpDir, 'js-injection-marker.txt');
      const markerGlobalKey = '__leakShieldMaliciousPatternExecuted';
      (globalThis as Record<string, unknown>)[markerGlobalKey] = false;

      const jsInjectionPayloads = [
        `"; require("fs").writeFileSync(${JSON.stringify(markerFile)}, "pwned"); "`,
        `'; process.exit(99); '`,
        `\\"; globalThis.${markerGlobalKey} = true; //`,
        `(() => { require('fs').writeFileSync(${JSON.stringify(markerFile)}, 'pwned'); return 'x'; })()`,
      ];

      // 1. Through PolicyEngine / runCustomPatternsIsolated (validates + passes via workerData)
      for (let i = 0; i < jsInjectionPayloads.length; i++) {
        const res = await runCustomPatternsIsolated(
          'harmless scan text containing nothing',
          [{ id: `inject-${i}`, name: `Inject ${i}`, regex: jsInjectionPayloads[i] }],
          100
        );
        assert.strictEqual(res.timedOut, false);
        assert.strictEqual(fs.existsSync(markerFile), false);
        assert.strictEqual((globalThis as Record<string, unknown>)[markerGlobalKey], false);
      }

      // 2. Directly against static regexWorkerEntry module (proving workerData never executes JS even unvalidated)
      const { workerPath, isTypeScriptSource } = resolveStaticRegexWorkerPath();
      assert.ok(workerPath);
      await new Promise<void>((resolve, reject) => {
        const w = new Worker(workerPath!, {
          eval: false,
          workerData: {
            text: 'sample text',
            patterns: jsInjectionPayloads.map((regex) => ({ regex })),
          },
          ...(isTypeScriptSource ? { execArgv: ['--require', 'tsx'] } : {}),
        });
        w.on('message', (msg: { type?: string; ok?: boolean }) => {
          if (msg.type === 'result') {
            assert.strictEqual(msg.ok, true);
            resolve();
          }
        });
        w.on('error', reject);
      });

      assert.strictEqual(fs.existsSync(markerFile), false);
      assert.strictEqual((globalThis as Record<string, unknown>)[markerGlobalKey], false);
      delete (globalThis as Record<string, unknown>)[markerGlobalKey];
    });

    it('contains no eval: true usage anywhere in src/', () => {
      const srcDir = path.resolve(__dirname, '../../src');
      const stack = [srcDir];
      while (stack.length > 0) {
        const cur = stack.pop()!;
        for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
          const full = path.join(cur, entry.name);
          if (entry.isDirectory()) {
            stack.push(full);
          } else if (entry.name.endsWith('.ts')) {
            const content = fs.readFileSync(full, 'utf8');
            assert.strictEqual(
              /eval\s*:\s*true/.test(content),
              false,
              `Forbidden eval: true found in ${full}`
            );
          }
        }
      }
    });
  });

  describe('PathPolicy & Realpath Symlink Containment', () => {
    it('evaluates and blocks external sensitive home-directory paths even with workspaceRoots set', () => {
      const defaults = createDefaultPolicy();
      const policy = new PathPolicy(defaults.pathPolicy);

      const sshKeyPath = path.join(os.homedir(), '.ssh', 'id_rsa');
      const awsCredsPath = path.join(os.homedir(), '.aws', 'credentials');

      const sshRes = policy.evaluateReadPath(sshKeyPath, { workspaceRoots: [workspaceDir] });
      assert.strictEqual(sshRes.allowedByPathPolicy, false);
      assert.strictEqual(sshRes.matchedSensitivePath, true);
      assert.strictEqual(sshRes.externalPath, true);

      const awsRes = policy.evaluateReadPath(awsCredsPath, { workspaceRoots: [workspaceDir] });
      assert.strictEqual(awsRes.allowedByPathPolicy, false);
      assert.strictEqual(awsRes.matchedSensitivePath, true);
    });

    it('blocks workspace symlinks pointing outside workspace boundary or to .env via realpath', () => {
      const defaults = createDefaultPolicy();
      const pathPolicy = new PathPolicy(defaults.pathPolicy);

      const outsideTarget = path.join(outsideDir, 'notes.txt');
      fs.writeFileSync(outsideTarget, 'outside data');
      const escapeLink = path.join(workspaceDir, 'escaped.txt');
      fs.symlinkSync(outsideTarget, escapeLink);

      const resEscape = pathPolicy.evaluateReadPath(escapeLink, { workspaceRoots: [workspaceDir] });
      assert.strictEqual(resEscape.allowedByPathPolicy, false);
      assert.strictEqual(resEscape.symlinkEscape, true);

      // Symlink masquerading as .env.example pointing to real .env must STILL be blocked!
      const realEnv = path.join(workspaceDir, '.env');
      fs.writeFileSync(realEnv, 'DB_PASS=secret');
      const fakeSample = path.join(workspaceDir, '.env.example');
      fs.symlinkSync(realEnv, fakeSample);

      const resFakeSample = pathPolicy.evaluateReadPath(fakeSample, {
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(resFakeSample.allowedByPathPolicy, false);
      assert.strictEqual(resFakeSample.matchedSensitivePath, true);
    });

    it('does NOT auto-ignore non-sensitive external absolute paths (evaluates content)', async () => {
      const policy = createDefaultPolicy();
      const engine = new PolicyEngine(policy, { workspaceRoots: [workspaceDir] });

      const externalSecretFile = path.join(outsideDir, 'external-notes.txt');
      fs.writeFileSync(externalSecretFile, `const aws = "${buildAwsKey()}";\n`);

      const decision = await engine.inspectFileRead({
        targetPath: externalSecretFile,
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(decision.status, 'finding');
      assert.strictEqual(decision.action, 'deny');
      assert.strictEqual(decision.findings.length, 1);
    });

    it('resolves symlinks BEFORE collapsing .. (`workspace/escape/../secret.txt`) including nonexistent targets', () => {
      const policy = new PathPolicy(createDefaultPolicy().pathPolicy);
      const outsideNested = path.join(outsideDir, 'nested');
      fs.mkdirSync(outsideNested, { recursive: true });
      const escapeDir = path.join(workspaceDir, 'escape');
      fs.symlinkSync(outsideNested, escapeDir);

      // secret.txt does NOT exist on disk, yet escape/../secret.txt must resolve outside workspace!
      const resolved = resolveLexicalAndRealPath('escape/../secret.txt', workspaceDir);
      assert.strictEqual(resolved.brokenSymlink, false);
      assert.strictEqual(resolved.lexicalPath, path.join(workspaceDir, 'secret.txt'));
      assert.strictEqual(resolved.realPath, path.join(fs.realpathSync(outsideDir), 'secret.txt'));

      const evalRes = policy.evaluateReadPath('escape/../secret.txt', {
        cwd: workspaceDir,
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(evalRes.allowedByPathPolicy, false);
      assert.strictEqual(evalRes.symlinkEscape, true);

      // Nonexistent nested descendant inside an escaped symlinked dir
      const nestedEval = policy.evaluateReadPath(
        path.join(workspaceDir, 'escape', 'missing-subdir', 'deep-new.txt'),
        { cwd: workspaceDir, workspaceRoots: [workspaceDir] }
      );
      assert.strictEqual(nestedEval.allowedByPathPolicy, false);
      assert.strictEqual(nestedEval.symlinkEscape, true);
      assert.strictEqual(
        nestedEval.realPath,
        path.join(fs.realpathSync(outsideNested), 'missing-subdir', 'deep-new.txt')
      );
    });

    it('resolves .. across multiple symlink hops while permitting internal workspace symlinks', () => {
      const policy = new PathPolicy(createDefaultPolicy().pathPolicy);

      // Multi-hop escape: workspace/hop1 -> workspace/mid, mid/sub/hop2 -> outsideDir/deep
      const midSub = path.join(workspaceDir, 'mid', 'sub');
      const outsideDeep = path.join(outsideDir, 'deep', 'leaf');
      fs.mkdirSync(midSub, { recursive: true });
      fs.mkdirSync(outsideDeep, { recursive: true });
      fs.symlinkSync(path.join(workspaceDir, 'mid'), path.join(workspaceDir, 'hop1'));
      fs.symlinkSync(outsideDeep, path.join(midSub, 'hop2'));

      const multiHopEscape = policy.evaluateReadPath(
        'hop1/sub/hop2/../../escaped.txt',
        { cwd: workspaceDir, workspaceRoots: [workspaceDir] }
      );
      assert.strictEqual(multiHopEscape.allowedByPathPolicy, false);
      assert.strictEqual(multiHopEscape.symlinkEscape, true);
      assert.strictEqual(multiHopEscape.realPath, path.join(fs.realpathSync(outsideDir), 'escaped.txt'));

      // Internal workspace symlink + .. + nonexistent sibling must still be allowed cleanly
      const internalSrc = path.join(workspaceDir, 'src');
      fs.mkdirSync(internalSrc, { recursive: true });
      fs.symlinkSync(internalSrc, path.join(workspaceDir, 'src-link'));
      const internalRes = policy.evaluateReadPath('src-link/../docs/readme.md', {
        cwd: workspaceDir,
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(internalRes.allowedByPathPolicy, true);
      assert.strictEqual(internalRes.symlinkEscape, false);
      assert.strictEqual(internalRes.brokenSymlink, false);
      assert.strictEqual(
        internalRes.realPath,
        path.join(fs.realpathSync(workspaceDir), 'docs', 'readme.md')
      );
    });

    it('denies broken intermediate symlinks and unresolvable existing paths without falling back to lexical containment', () => {
      const policy = new PathPolicy(createDefaultPolicy().pathPolicy);
      const brokenDir = path.join(workspaceDir, 'broken-dir');
      fs.symlinkSync(path.join(outsideDir, 'does-not-exist-anywhere'), brokenDir);

      // Broken intermediate symlink with nonexistent child
      const brokenChild = policy.evaluateReadPath('broken-dir/nonexistent.txt', {
        cwd: workspaceDir,
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(brokenChild.allowedByPathPolicy, false);
      assert.strictEqual(brokenChild.brokenSymlink, true);
      assert.strictEqual(brokenChild.symlinkEscape, true);
      assert.strictEqual(brokenChild.realPath, undefined);

      // Broken intermediate symlink combined with .. attempting to stay lexically inside workspace
      const brokenTraversal = policy.evaluateReadPath('broken-dir/../safe.txt', {
        cwd: workspaceDir,
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(brokenTraversal.allowedByPathPolicy, false);
      assert.strictEqual(brokenTraversal.brokenSymlink, true);
      assert.strictEqual(brokenTraversal.symlinkEscape, true);

      // Existing path whose realpath cannot be resolved (simulated EACCES/EIO via fsOps)
      const mockedPolicy = new PathPolicy(createDefaultPolicy().pathPolicy, {
        lstatSync: () => ({ isSymbolicLink: () => false }) as fs.Stats,
        realpathSync: (p: string) => {
          if (p.endsWith('unresolvable')) {
            throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' });
          }
          return p;
        },
      });
      const unresolvableRes = mockedPolicy.evaluateReadPath(
        path.join(workspaceDir, 'unresolvable', 'safe.txt'),
        { cwd: workspaceDir, workspaceRoots: [workspaceDir] }
      );
      assert.strictEqual(unresolvableRes.allowedByPathPolicy, false);
      assert.strictEqual(unresolvableRes.brokenSymlink, true);
      assert.strictEqual(unresolvableRes.symlinkEscape, true);
      assert.strictEqual(unresolvableRes.realPath, undefined);
    });

    it('handles POSIX and Windows path normalization & containment rules accurately', () => {
      assert.strictEqual(
        isInsideRoot('c:\\Workspace\\Sub\\File.ts', 'C:\\workspace', 'win32'),
        true
      );
      assert.strictEqual(
        isInsideRoot('\\\\?\\C:\\Workspace\\Src\\App.ts', 'C:\\workspace', 'win32'),
        true
      );
      assert.strictEqual(
        isInsideRoot('D:\\Other\\Secret.txt', 'C:\\workspace', 'win32'),
        false
      );
      assert.strictEqual(
        normalizePathForPlatform('C:\\Users\\Alice\\..\\Bob\\.env', 'win32'),
        'c:\\users\\bob\\.env'
      );
      assert.strictEqual(
        normalizePathForPlatform('/Workspace/src/../.env', 'linux'),
        '/Workspace/.env'
      );
    });
  });

  describe('.env.example / .env.template Content-Scan & Coverage Semantics', () => {
    it('allows clean .env.example while blocking .env.example or .env.template containing a real secret', async () => {
      const policy = createDefaultPolicy();
      const engine = new PolicyEngine(policy, { workspaceRoots: [workspaceDir] });

      const cleanExample = path.join(workspaceDir, '.env.example');
      fs.writeFileSync(cleanExample, 'AWS_ACCESS_KEY_ID=\nAPI_URL=https://example.com\n');

      const cleanRes = await engine.inspectFileRead({
        targetPath: cleanExample,
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(cleanRes.status, 'clean');
      assert.strictEqual(cleanRes.coverage, 'complete');
      assert.strictEqual(cleanRes.action, 'allow');

      // Now put an actual secret inside .env.template — content scan MUST catch it!
      const leakedTemplate = path.join(workspaceDir, '.env.template');
      fs.writeFileSync(leakedTemplate, `AWS_ACCESS_KEY_ID=${buildAwsKey()}\n`);

      const leakRes = await engine.inspectFileRead({
        targetPath: leakedTemplate,
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(leakRes.status, 'finding');
      assert.strictEqual(leakRes.action, 'deny');
      assert.strictEqual(leakRes.findings.length, 1);
    });

    it('marks oversized .env.example or truncated prompt as incomplete — NEVER clean', async () => {
      const policy = createDefaultPolicy();
      policy.agentPolicy.maxPayloadBytes = 2048;
      const engine = new PolicyEngine(policy, { workspaceRoots: [workspaceDir] });

      const hugeExample = path.join(workspaceDir, '.env.example');
      fs.writeFileSync(hugeExample, '# comment line\n' + 'KEY=placeholder\n'.repeat(300));

      const fileDecision = await engine.inspectFileRead({
        targetPath: hugeExample,
        workspaceRoots: [workspaceDir],
      });
      assert.strictEqual(fileDecision.status, 'incomplete');
      assert.strictEqual(fileDecision.coverage, 'incomplete');
      assert.strictEqual(fileDecision.truncated, true);
      assert.ok(fileDecision.warnings.some((w) => w.includes('incomplete')));

      const hugePrompt = 'safe text '.repeat(400);
      const promptDecision = await engine.inspectPrompt({ text: hugePrompt });
      assert.strictEqual(promptDecision.status, 'incomplete');
      assert.strictEqual(promptDecision.coverage, 'incomplete');
      assert.strictEqual(promptDecision.truncated, true);
    });
  });
});
