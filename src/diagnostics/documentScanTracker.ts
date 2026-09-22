/**
 * Tracks the last scanned version of documents to prevent redundant/excessive
 * scanning while ensuring all newly opened, created, and modified files are scanned.
 */
export class DocumentScanTracker {
  private scannedVersions: Map<string, number> = new Map();

  /**
   * Determines whether a document should be scanned based on its URI and version.
   * If force is true, always returns true.
   */
  public shouldScan(uriStr: string, version: number, force: boolean = false): boolean {
    if (force) {
      return true;
    }
    const lastVersion = this.scannedVersions.get(uriStr);
    return lastVersion === undefined || lastVersion !== version;
  }

  /**
   * Records that a document version has been scanned.
   */
  public markScanned(uriStr: string, version: number): void {
    this.scannedVersions.set(uriStr, version);
  }

  /**
   * Clears tracked versions for a specific document, or all documents.
   */
  public clear(uriStr?: string): void {
    if (uriStr) {
      this.scannedVersions.delete(uriStr);
    } else {
      this.scannedVersions.clear();
    }
  }

  /**
   * Returns the last recorded version for a URI, or undefined.
   */
  public getScannedVersion(uriStr: string): number | undefined {
    return this.scannedVersions.get(uriStr);
  }
}
