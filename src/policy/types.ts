import { CustomPatternConfig, SecretFinding } from '../types';

export type ScanCoverageStatus = 'complete' | 'incomplete' | 'unverified';
export type EvaluationOutcomeStatus = 'clean' | 'finding' | 'incomplete' | 'unverified';
export type PolicyAction = 'allow' | 'warn' | 'ask' | 'deny';
export type AgentEventAction = 'allow' | 'ask' | 'deny';

export interface PathPolicyConfig {
  /** Positive glob patterns matching sensitive files agents must not read directly. */
  sensitivePaths: string[];
  /**
   * Explicit exception globs (no `!` negation syntax).
   * NOTE: Matching an exception only exempts the filename block; it NEVER
   * bypasses content inspection within configured size limits.
   */
  sensitivePathExceptions: string[];
}

export interface AgentPolicyConfig {
  /** Maximum payload size (bytes) inspected per hook invocation. Exceeding marks scan incomplete. */
  maxPayloadBytes: number;
  /** Wall-clock timeout (ms) enforced on isolated custom-regex worker execution. */
  customRegexTimeoutMs: number;
  events: {
    prompt: AgentEventAction;
    modelRequest: AgentEventAction;
    fileRead: AgentEventAction;
    toolArgs: AgentEventAction;
    toolOutput: AgentEventAction;
  };
}

export interface ScannerPolicyConfig {
  enabled: boolean;
  minEntropy: number;
  maxFileSizeKB: number;
  ignoredPatterns: string[];
  disabledDetectors: string[];
  customPatterns: CustomPatternConfig[];
}

export interface LeakShieldPolicy {
  schemaVersion: 1;
  revision: number;
  scanner: ScannerPolicyConfig;
  pathPolicy: PathPolicyConfig;
  agentPolicy: AgentPolicyConfig;
}

export interface LegacySettingsSnapshot {
  enabled?: boolean;
  minEntropy?: number;
  maxFileSizeKB?: number;
  ignoredPatterns?: string[];
  customPatterns?: CustomPatternConfig[];
}

export interface RegexValidationIssue {
  patternId: string;
  patternName: string;
  regex: string;
  reason: string;
}

export interface PolicyValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  regexIssues: RegexValidationIssue[];
  policy?: LeakShieldPolicy;
}

export interface PolicyLoadResult {
  policy: LeakShieldPolicy;
  source: 'canonical-file' | 'migrated' | 'default-fallback';
  valid: boolean;
  errors: string[];
  warnings: string[];
  regexIssues: RegexValidationIssue[];
  fileHash?: string;
  mtimeMs?: number;
}

export interface PolicyWriteResult {
  success: boolean;
  conflict?: boolean;
  error?: string;
  fileHash?: string;
  mtimeMs?: number;
}

export interface NormalizedFinding {
  detectorId: string;
  detectorName: string;
  confidence: 'high' | 'medium' | 'low';
  matchedValueMasked: string;
  description: string;
  range: {
    startLine: number;
    startCharacter: number;
    endLine: number;
    endCharacter: number;
  };
}

export interface PolicyDecision {
  status: EvaluationOutcomeStatus;
  coverage: ScanCoverageStatus;
  action: PolicyAction;
  findings: NormalizedFinding[];
  reasons: string[];
  warnings: string[];
  truncated: boolean;
  timedOut: boolean;
  blockedReason?: string;
}

export interface CustomRegexRunResult {
  findings: SecretFinding[];
  timedOut: boolean;
  truncated: boolean;
  error?: string;
}
