import * as assert from 'assert';
import { DocumentScanTracker } from '../../src/diagnostics/documentScanTracker';

describe('DocumentScanTracker', () => {
  let tracker: DocumentScanTracker;

  beforeEach(() => {
    tracker = new DocumentScanTracker();
  });

  it('indicates document should be scanned when never scanned before', () => {
    assert.strictEqual(tracker.shouldScan('file:///workspace/test.ts', 1), true);
  });

  it('records document version and prevents duplicate scanning for same version', () => {
    const uri = 'file:///workspace/test.ts';
    tracker.markScanned(uri, 1);

    assert.strictEqual(tracker.getScannedVersion(uri), 1);
    assert.strictEqual(tracker.shouldScan(uri, 1), false);
  });

  it('indicates document should be scanned when version has incremented', () => {
    const uri = 'file:///workspace/test.ts';
    tracker.markScanned(uri, 1);

    assert.strictEqual(tracker.shouldScan(uri, 2), true);
  });

  it('allows forced rescan even if version has not changed', () => {
    const uri = 'file:///workspace/test.ts';
    tracker.markScanned(uri, 1);

    assert.strictEqual(tracker.shouldScan(uri, 1, false), false);
    assert.strictEqual(tracker.shouldScan(uri, 1, true), true);
  });

  it('tracks multiple documents independently', () => {
    const doc1 = 'file:///workspace/doc1.ts';
    const doc2 = 'file:///workspace/doc2.ts';

    tracker.markScanned(doc1, 3);
    tracker.markScanned(doc2, 1);

    assert.strictEqual(tracker.shouldScan(doc1, 3), false);
    assert.strictEqual(tracker.shouldScan(doc2, 1), false);
    assert.strictEqual(tracker.shouldScan(doc1, 4), true);
    assert.strictEqual(tracker.shouldScan(doc2, 1), false);
  });

  it('clears specific document tracking', () => {
    const doc1 = 'file:///workspace/doc1.ts';
    const doc2 = 'file:///workspace/doc2.ts';

    tracker.markScanned(doc1, 1);
    tracker.markScanned(doc2, 1);

    tracker.clear(doc1);

    assert.strictEqual(tracker.getScannedVersion(doc1), undefined);
    assert.strictEqual(tracker.shouldScan(doc1, 1), true);
    assert.strictEqual(tracker.shouldScan(doc2, 1), false);
  });

  it('clears all tracked documents', () => {
    const doc1 = 'file:///workspace/doc1.ts';
    const doc2 = 'file:///workspace/doc2.ts';

    tracker.markScanned(doc1, 1);
    tracker.markScanned(doc2, 2);

    tracker.clear();

    assert.strictEqual(tracker.getScannedVersion(doc1), undefined);
    assert.strictEqual(tracker.getScannedVersion(doc2), undefined);
    assert.strictEqual(tracker.shouldScan(doc1, 1), true);
    assert.strictEqual(tracker.shouldScan(doc2, 2), true);
  });
});
