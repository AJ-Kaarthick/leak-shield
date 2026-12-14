import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createDefaultPolicy } from '../../src/policy/defaultPolicy';
import { PolicyStore, validatePolicyObject } from '../../src/policy/policyStore';

describe('Canonical Policy Store & Migration', () => {
  let tmpDir: string;
  let policyPath: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-policy-test-'));
    policyPath = path.join(tmpDir, '.leakshield', 'policy.json');
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('migrates legacy VS Code settings once when canonical policy.json does not exist', () => {
    const store = new PolicyStore(policyPath);
    assert.strictEqual(store.exists(), false);

    const migrated = store.ensureMigrated({
      enabled: true,
      minEntropy: 3.8,
      maxFileSizeKB: 1024,
      ignoredPatterns: ['**/custom_ignore/**'],
      customPatterns: [
        {
          id: 'corp-key',
          name: 'Corp Key',
          regex: 'corp_[0-9a-zA-Z]{24}',
          confidence: 'high',
        },
      ],
    });

    assert.strictEqual(migrated.source, 'migrated');
    assert.strictEqual(migrated.valid, true);
    assert.strictEqual(migrated.policy.scanner.minEntropy, 3.8);
    assert.strictEqual(migrated.policy.scanner.maxFileSizeKB, 1024);
    assert.deepStrictEqual(migrated.policy.scanner.ignoredPatterns, ['**/custom_ignore/**']);
    assert.strictEqual(migrated.policy.scanner.customPatterns.length, 1);
    assert.strictEqual(fs.existsSync(policyPath), true);

    // Subsequent migration call must NOT overwrite canonical policy.json
    const second = store.ensureMigrated({ minEntropy: 1.5 });
    assert.strictEqual(second.source, 'canonical-file');
    assert.strictEqual(second.policy.scanner.minEntropy, 3.8);
  });

  it('reloads external edits cleanly and preserves last known good policy on invalid syntax', () => {
    const store = new PolicyStore(policyPath);
    const initial = createDefaultPolicy();
    initial.scanner.minEntropy = 4.0;
    const writeRes = store.writePolicyAtomic(initial);
    assert.strictEqual(writeRes.success, true);

    const loaded = store.load();
    assert.strictEqual(loaded.valid, true);
    assert.strictEqual(loaded.policy.scanner.minEntropy, 4.0);

    // Simulate external invalid JSON edit
    fs.writeFileSync(policyPath, '{ broken json', 'utf8');
    const invalidLoad = store.load();
    assert.strictEqual(invalidLoad.valid, false);
    assert.strictEqual(invalidLoad.source, 'default-fallback');
    assert.ok(invalidLoad.errors.length > 0);
    // Retains lastKnownGoodPolicy (minEntropy = 4.0)
    assert.strictEqual(invalidLoad.policy.scanner.minEntropy, 4.0);
  });

  it('prevents silent overwrites via optimistic concurrency conflict detection', () => {
    const store = new PolicyStore(policyPath);
    const initial = createDefaultPolicy();
    store.writePolicyAtomic(initial);

    const firstLoad = store.load();
    assert.ok(firstLoad.fileHash);

    // Concurrent external modification occurs on disk
    const updatedExternal = createDefaultPolicy();
    updatedExternal.scanner.minEntropy = 4.5;
    store.writePolicyAtomic(updatedExternal);

    // Stale write using old fileHash must reject with conflict: true
    const staleAttempt = createDefaultPolicy();
    staleAttempt.scanner.minEntropy = 2.0;
    const staleWrite = store.writePolicyAtomic(staleAttempt, {
      expectedFileHash: firstLoad.fileHash,
    });

    assert.strictEqual(staleWrite.success, false);
    assert.strictEqual(staleWrite.conflict, true);
    // Disk copy stays intact
    assert.strictEqual(store.load().policy.scanner.minEntropy, 4.5);
  });

  it('rejects disallowed value allowlists and `!` glob negation syntax in pathPolicy', () => {
    const rawWithAllowlist = {
      schemaVersion: 1,
      allowedValues: ['should-not-persist-secrets'],
    };
    const res1 = validatePolicyObject(rawWithAllowlist);
    assert.strictEqual(res1.valid, false);
    assert.ok(res1.errors.some((e) => e.includes('Value allowlists are unsupported')));

    const rawWithNegation = {
      schemaVersion: 1,
      pathPolicy: {
        sensitivePaths: ['**/.env', '!**/.env.example'],
      },
    };
    const res2 = validatePolicyObject(rawWithNegation);
    assert.strictEqual(res2.valid, false);
    assert.ok(res2.errors.some((e) => e.includes('negation syntax')));
  });

  it('enforces strict VS Code independence across src/policy and src/runtime', () => {
    const dirsToCheck = [
      path.resolve(__dirname, '../../src/policy'),
      path.resolve(__dirname, '../../src/runtime'),
      path.resolve(__dirname, '../../src/scanner'),
    ];

    for (const dir of dirsToCheck) {
      const stack = [dir];
      while (stack.length > 0) {
        const cur = stack.pop()!;
        for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
          const full = path.join(cur, entry.name);
          if (entry.isDirectory()) {
            stack.push(full);
          } else if (entry.name.endsWith('.ts')) {
            const content = fs.readFileSync(full, 'utf8');
            assert.strictEqual(
              /from\s+['"]vscode['"]|require\(['"]vscode['"]\)/.test(content),
              false,
              `Forbidden vscode import found in ${full}`
            );
          }
        }
      }
    }
  });
});
