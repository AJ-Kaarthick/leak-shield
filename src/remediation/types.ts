import { FindingRange, SecretFinding } from '../types';

export interface RemediationCandidate {
  canRemediate: boolean;
  reason?: string;
  language: 'javascript' | 'typescript' | 'python';
  variableName: string; // original source identifier, e.g. "apiKey", "API_KEY"
  envVarName: string; // proposed uppercase env var name, e.g. "API_KEY"
  isAmbiguous: boolean; // if true, cannot auto-pick without user prompt
  replacementExpr: string; // e.g. "process.env.API_KEY" or "os.environ[\"API_KEY\"]"
  targetRange: FindingRange; // exact range in the file to replace (the quoted string literal)
  rawValue: string; // the raw secret value (in memory only, used for writing to .env)
  quoteChar: string; // '"' or "'"
}

export interface EnvFileStatus {
  exists: boolean;
  filePath: string;
  hasKey: boolean;
  existingValueMasked?: string;
}

export interface ExampleFileStatus {
  exists: boolean;
  filePath: string;
  hasKey: boolean;
}

export interface GitignoreStatus {
  exists: boolean;
  filePath: string;
  isEnvIgnored: boolean;
}

export interface RemediationPlan {
  sourceUriFsPath: string;
  targetRange: FindingRange;
  originalTextMasked: string;
  replacementExpr: string;
  envVarName: string;
  rawValue: string;
  envStatus: EnvFileStatus;
  exampleStatus: ExampleFileStatus;
  gitignoreStatus: GitignoreStatus;
  envAdditionText: string;
  exampleAdditionText: string;
  gitignoreAdditionText?: string;
}

export interface SkippedFinding {
  sourceUriFsPath: string;
  finding: SecretFinding;
  reason: string;
}

export interface FileReplacement {
  targetRange: FindingRange;
  originalTextMasked: string;
  replacementExpr: string;
  envVarName: string;
  rawValue: string;
}

export interface FileRemediationPlan {
  sourceUriFsPath: string;
  replacements: FileReplacement[];
}

export interface BulkRemediationPlan {
  filePlans: FileRemediationPlan[];
  skippedFindings: SkippedFinding[];
  envStatus: EnvFileStatus;
  exampleStatus: ExampleFileStatus;
  gitignoreStatus: GitignoreStatus;
  envAdditionText: string;
  exampleAdditionText: string;
  gitignoreAdditionText?: string;
  uniqueEnvVars: Map<string, string>; // envVarName -> rawValue
}
