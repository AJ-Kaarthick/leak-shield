import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { FileFilter, globToRegExp } from '../../src/scanner/fileFilter';

describe('File Filter', () => {
  it('correctly converts glob patterns to regular expressions', () => {
    const regex1 = globToRegExp('**/node_modules/**');
    assert.ok(regex1.test('/project/node_modules/pkg/index.js'));
    assert.ok(regex1.test('node_modules/pkg/index.js'));
    assert.strictEqual(regex1.test('/project/src/index.js'), false);

    const regex2 = globToRegExp('**/*.min.*');
    assert.ok(regex2.test('bundle.min.js'));
    assert.ok(regex2.test('/app/dist/style.min.css'));
    assert.strictEqual(regex2.test('app.js'), false);
  });

  it('identifies binary file extensions', () => {
    const filter = new FileFilter();
    assert.ok(filter.isBinaryExtension('image.png'));
    assert.ok(filter.isBinaryExtension('/path/to/archive.zip'));
    assert.ok(filter.isBinaryExtension('binary.wasm'));
    assert.ok(filter.isBinaryExtension('document.pdf'));

    assert.strictEqual(filter.isBinaryExtension('app.ts'), false);
    assert.strictEqual(filter.isBinaryExtension('server.py'), false);
    assert.strictEqual(filter.isBinaryExtension('config.yaml'), false);
    assert.strictEqual(filter.isBinaryExtension('README.md'), false);
  });

  it('identifies ignored directory patterns', () => {
    const filter = new FileFilter({
      ignoredPatterns: ['**/node_modules/**', '**/.git/**', '**/dist/**'],
    });

    assert.ok(filter.isIgnoredPath('/home/user/app/node_modules/express/index.js'));
    assert.ok(filter.isIgnoredPath('/home/user/app/.git/config'));
    assert.ok(filter.isIgnoredPath('dist/bundle.js'));
    assert.strictEqual(filter.isIgnoredPath('/home/user/app/src/index.ts'), false);
  });

  it('detects binary buffers using null byte heuristic', () => {
    const filter = new FileFilter();

    const textBuffer = Buffer.from('Hello world! This is ordinary source code content.');
    assert.strictEqual(filter.isBinaryBuffer(textBuffer), false);

    const binaryBuffer = Buffer.alloc(50);
    binaryBuffer.write('Some text');
    binaryBuffer[20] = 0; // null byte
    assert.ok(filter.isBinaryBuffer(binaryBuffer));
  });

  it('enforces workspace boundary constraints', () => {
    const tempWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-filter-test-'));
    try {
      const filter = new FileFilter({ workspaceRoot: tempWorkspace });

      const insidePath = path.join(tempWorkspace, 'src', 'index.ts');
      const outsidePath = path.join(tempWorkspace, '..', 'other-dir', 'secret.txt');

      assert.ok(filter.isWithinWorkspace(insidePath));
      assert.strictEqual(filter.isWithinWorkspace(outsidePath), false);
    } finally {
      fs.rmSync(tempWorkspace, { recursive: true, force: true });
    }
  });

  it('rejects files exceeding the maximum file size limit', () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-size-test-'));
    const testFile = path.join(tempDir, 'large.txt');

    try {
      // 100 KB file
      fs.writeFileSync(testFile, 'A'.repeat(100 * 1024));

      // Limit set to 50 KB -> should reject
      const filter = new FileFilter({ maxFileSizeKB: 50 });
      const result = filter.shouldScanFile(testFile);
      assert.strictEqual(result.scan, false);
      assert.ok(result.reason?.includes('exceeds limit'));

      // Limit set to 200 KB -> should accept
      const filterLarge = new FileFilter({ maxFileSizeKB: 200 });
      assert.strictEqual(filterLarge.shouldScanFile(testFile).scan, true);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
