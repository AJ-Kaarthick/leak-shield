import { Detector, SecretFinding } from '../types';
import { isFileIgnored } from './detectors/base';
import { createDefaultDetectors } from './detectors';
import { CustomPatternConfig } from '../types';

export interface ScannerOptions {
  minEntropy?: number;
  customPatterns?: CustomPatternConfig[];
  disabledDetectors?: string[];
  detectors?: Detector[];
}

export class SecretScanner {
  private detectors: Detector[];

  constructor(options?: ScannerOptions) {
    if (options?.detectors) {
      this.detectors = options.detectors;
    } else {
      this.detectors = createDefaultDetectors(
        options?.minEntropy ?? 3.2,
        options?.customPatterns ?? [],
        options?.disabledDetectors ?? []
      );
    }
  }

  public updateConfiguration(options: ScannerOptions): void {
    if (options.detectors) {
      this.detectors = options.detectors;
    } else {
      this.detectors = createDefaultDetectors(
        options.minEntropy ?? 3.2,
        options.customPatterns ?? [],
        options.disabledDetectors ?? []
      );
    }
  }

  public getDetectors(): readonly Detector[] {
    return this.detectors;
  }

  /**
   * Scans text content and returns all detected secret findings,
   * properly deduplicated and sorted by document position.
   */
  public scan(text: string, filePath?: string): SecretFinding[] {
    if (!text || text.length === 0) {
      return [];
    }

    // Check file-level ignore header (e.g. // leak-shield-ignore-file)
    if (isFileIgnored(text)) {
      return [];
    }

    const allFindings: SecretFinding[] = [];

    for (const detector of this.detectors) {
      try {
        const findings = detector.detect(text, filePath);
        allFindings.push(...findings);
      } catch (err) {
        // Deterministic scanner: individual detector errors should not crash the scanner
        // Never log secret content or stack containing secret data
      }
    }

    return SecretScanner.deduplicateFindings(allFindings);
  }

  /**
   * Deduplicates findings that overlap on the same character range.
   * Specific/well-known detectors take precedence over generic detectors.
   */
  public static deduplicateFindings(findings: SecretFinding[]): SecretFinding[] {
    if (findings.length <= 1) {
      return findings;
    }

    // Sort by line, start character, then confidence priority ('high' > 'medium' > 'low')
    const confidenceWeight = { high: 3, medium: 2, low: 1 };

    const sorted = [...findings].sort((a, b) => {
      if (a.range.startLine !== b.range.startLine) {
        return a.range.startLine - b.range.startLine;
      }
      if (a.range.startCharacter !== b.range.startCharacter) {
        return a.range.startCharacter - b.range.startCharacter;
      }
      const weightA = confidenceWeight[a.confidence] || 0;
      const weightB = confidenceWeight[b.confidence] || 0;
      return weightB - weightA;
    });

    const result: SecretFinding[] = [];

    for (const finding of sorted) {
      // Check if this finding overlaps with an already accepted finding on the same line
      const overlapping = result.find((existing) => {
        if (existing.range.startLine !== finding.range.startLine) {
          return false;
        }
        // Check range overlap
        return (
          finding.range.startCharacter < existing.range.endCharacter &&
          finding.range.endCharacter > existing.range.startCharacter
        );
      });

      if (!overlapping) {
        result.push(finding);
      } else {
        // If the new finding is a specific detector and the existing is generic, replace it
        if (overlapping.detectorId === 'generic-secret' && finding.detectorId !== 'generic-secret') {
          const index = result.indexOf(overlapping);
          result[index] = finding;
        }
      }
    }

    return result;
  }
}
