export type FindingConfidence = 'high' | 'medium' | 'low';

export interface FindingRange {
  startLine: number;
  startCharacter: number;
  endLine: number;
  endCharacter: number;
}

export interface SecretFinding {
  detectorId: string;
  detectorName: string;
  description: string;
  confidence: FindingConfidence;
  range: FindingRange;
  matchedValueMasked: string;
  entropy?: number;
  detectorCategory?: string;
  remediationAdvice?: string;
}

export interface Detector {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly category: string;
  detect(text: string, filePath?: string): SecretFinding[];
}

export interface CustomPatternConfig {
  id: string;
  name: string;
  regex: string;
  description?: string;
  confidence?: FindingConfidence;
}

export interface LeakShieldConfig {
  enabled: boolean;
  scanOnSave: boolean;
  scanOnChange: boolean;
  scanOnOpen: boolean;
  debounceDelayMs: number;
  severity: 'warning' | 'error' | 'information';
  maxFileSizeKB: number;
  ignoredPatterns: string[];
  minEntropy: number;
  disabledDetectors: string[];
  customPatterns: CustomPatternConfig[];
  gitProtectionEnabled?: boolean;
  gitProtectionGlobalAutoEnable?: boolean;
  gitProtectionPromptDismissed?: boolean;
}
