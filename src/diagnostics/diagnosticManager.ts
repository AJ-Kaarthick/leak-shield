import * as vscode from 'vscode';
import { getConfiguration, getDiagnosticSeverity } from '../config/configuration';
import { FileFilter } from '../scanner/fileFilter';
import { SecretScanner } from '../scanner/scanner';
import { SecretFinding } from '../types';
import { DocumentScanTracker } from './documentScanTracker';

export class DiagnosticManager implements vscode.Disposable {
  private diagnosticCollection: vscode.DiagnosticCollection;
  private scanner: SecretScanner;
  private fileFilter: FileFilter;
  private changeTimers: Map<string, NodeJS.Timeout> = new Map();
  private findingsCache: Map<string, SecretFinding[]> = new Map();
  private scanTracker: DocumentScanTracker = new DocumentScanTracker();

  constructor() {
    this.diagnosticCollection = vscode.languages.createDiagnosticCollection('leakShield');
    const config = getConfiguration();
    const workspaceRoots = vscode.workspace.workspaceFolders?.map((f) => f.uri.fsPath);
    this.scanner = new SecretScanner({
      minEntropy: config.minEntropy,
      customPatterns: config.customPatterns,
      disabledDetectors: config.disabledDetectors,
    });
    this.fileFilter = new FileFilter({
      maxFileSizeKB: config.maxFileSizeKB,
      ignoredPatterns: config.ignoredPatterns,
      workspaceRoot: workspaceRoots?.[0],
      workspaceRoots,
    });
  }

  public reloadConfiguration(): void {
    const config = getConfiguration();
    const workspaceRoots = vscode.workspace.workspaceFolders?.map((f) => f.uri.fsPath);
    this.scanner.updateConfiguration({
      minEntropy: config.minEntropy,
      customPatterns: config.customPatterns,
      disabledDetectors: config.disabledDetectors,
    });
    this.fileFilter.updateOptions({
      maxFileSizeKB: config.maxFileSizeKB,
      ignoredPatterns: config.ignoredPatterns,
      workspaceRoot: workspaceRoots?.[0],
      workspaceRoots,
    });
    this.scanTracker.clear();
  }

  public getFindingsForUri(uri: vscode.Uri): SecretFinding[] {
    return this.findingsCache.get(uri.toString()) || [];
  }

  public getFindingAtPosition(uri: vscode.Uri, position: vscode.Position): SecretFinding | undefined {
    const findings = this.getFindingsForUri(uri);
    return findings.find((f) => {
      if (position.line < f.range.startLine || position.line > f.range.endLine) {
        return false;
      }
      if (position.line === f.range.startLine && position.character < f.range.startCharacter) {
        return false;
      }
      if (position.line === f.range.endLine && position.character > f.range.endCharacter) {
        return false;
      }
      return true;
    });
  }

  public scanDocument(document: vscode.TextDocument, force: boolean = false): SecretFinding[] {
    const config = getConfiguration();
    if (!config.enabled) {
      this.clearDocument(document.uri);
      return [];
    }

    // Only scan file schemas or untitled documents
    if (document.uri.scheme !== 'file' && document.uri.scheme !== 'untitled') {
      return [];
    }

    // Check file filter
    if (document.uri.scheme === 'file') {
      const filterResult = this.fileFilter.shouldScanFile(document.uri.fsPath);
      if (!filterResult.scan) {
        this.clearDocument(document.uri);
        return [];
      }
    }

    const uriStr = document.uri.toString();
    // Avoid redundant duplicate scanning if document version has not changed
    if (!this.scanTracker.shouldScan(uriStr, document.version, force)) {
      return this.getFindingsForUri(document.uri);
    }

    const text = document.getText();
    const findings = this.scanner.scan(text, document.uri.fsPath);

    this.scanTracker.markScanned(uriStr, document.version);
    this.updateDiagnostics(document.uri, findings);
    return findings;
  }

  public queueDocumentScan(document: vscode.TextDocument): void {
    const config = getConfiguration();
    if (!config.enabled || !config.scanOnChange) {
      return;
    }

    const uriStr = document.uri.toString();
    const existing = this.changeTimers.get(uriStr);
    if (existing) {
      clearTimeout(existing);
    }

    const timer = setTimeout(() => {
      this.changeTimers.delete(uriStr);
      this.scanDocument(document);
    }, config.debounceDelayMs);

    this.changeTimers.set(uriStr, timer);
  }

  public updateDiagnostics(uri: vscode.Uri, findings: SecretFinding[]): void {
    const config = getConfiguration();
    const severity = getDiagnosticSeverity(config.severity);
    const uriStr = uri.toString();

    this.findingsCache.set(uriStr, findings);

    if (findings.length === 0) {
      this.diagnosticCollection.delete(uri);
      return;
    }

    const diagnostics: vscode.Diagnostic[] = findings.map((f) => {
      const range = new vscode.Range(
        new vscode.Position(f.range.startLine, f.range.startCharacter),
        new vscode.Position(f.range.endLine, f.range.endCharacter)
      );

      const message = `Possible ${f.detectorName} detected [${f.confidence} confidence] (${f.matchedValueMasked})`;
      const diagnostic = new vscode.Diagnostic(range, message, severity);
      diagnostic.source = 'Leak Shield';
      diagnostic.code = f.detectorId;

      return diagnostic;
    });

    this.diagnosticCollection.set(uri, diagnostics);
  }

  public clearDocument(uri: vscode.Uri): void {
    const uriStr = uri.toString();
    this.scanTracker.clear(uriStr);
    this.findingsCache.delete(uriStr);
    this.diagnosticCollection.delete(uri);
  }

  public clearAll(): void {
    for (const timer of this.changeTimers.values()) {
      clearTimeout(timer);
    }
    this.changeTimers.clear();
    this.scanTracker.clear();
    this.findingsCache.clear();
    this.diagnosticCollection.clear();
  }

  public dispose(): void {
    this.clearAll();
    this.diagnosticCollection.dispose();
  }
}
