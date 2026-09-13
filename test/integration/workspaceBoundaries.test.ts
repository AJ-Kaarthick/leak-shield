import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { FileFilter } from '../../src/scanner/fileFilter';

describe('Workspace Boundary Enforcement', () => {
  let rootDir: string;
  let insideDir: string;
  let outsideDir: string;

  before(() => {
    rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-boundary-test-'));
    insideDir = path.join(rootDir, 'workspace');
    outsideDir = path.join(rootDir, 'external');
    fs.mkdirSync(insideDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
  });

  after(() => {
    fs.rmSync(rootDir, { recursive: true, force: true });
  });

  it('allows files located inside the workspace root', () => {
    const filter = new FileFilter({ workspaceRoot: insideDir });
    const testFile = path.join(insideDir, 'src', 'app.ts');
    fs.mkdirSync(path.dirname(testFile), { recursive: true });
    fs.writeFileSync(testFile, 'export const a = 1;');

    const result = filter.shouldScanFile(testFile);
    assert.strictEqual(result.scan, true);
  });

  it('rejects files located outside the workspace root', () => {
    const filter = new FileFilter({ workspaceRoot: insideDir });
    const externalFile = path.join(outsideDir, 'config.json');
    fs.writeFileSync(externalFile, '{"secret": "val"}');

    const result = filter.shouldScanFile(externalFile);
    assert.strictEqual(result.scan, false);
    assert.strictEqual(result.reason, 'File is outside workspace boundary');
  });

  it('rejects path traversal attempting to escape workspace with ..', () => {
    const filter = new FileFilter({ workspaceRoot: insideDir });
    const escapingPath = path.join(insideDir, '..', 'external', 'secret.txt');

    const result = filter.shouldScanFile(escapingPath);
    assert.strictEqual(result.scan, false);
  });

  it('detects and rejects symlinks pointing outside the workspace boundary', () => {
    const filter = new FileFilter({ workspaceRoot: insideDir });
    const externalFile = path.join(outsideDir, 'target.txt');
    fs.writeFileSync(externalFile, 'external secret');

    const symlinkPath = path.join(insideDir, 'external-link.txt');
    try {
      fs.symlinkSync(externalFile, symlinkPath);
      const result = filter.shouldScanFile(symlinkPath);
      assert.strictEqual(result.scan, false);
      assert.strictEqual(result.reason, 'File is outside workspace boundary');
    } catch (err: any) {
      // If symlinks not permitted by OS user permissions in test environment, skip gracefully
      if (err?.code !== 'EPERM') {
        throw err;
      }
    }
  });
});
