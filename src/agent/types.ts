export type AntigravityHookEventName = 'PreInvocation' | 'PreToolUse' | 'PostToolUse';

export interface AntigravityCommonHookInput {
  conversationId?: string;
  workspacePaths?: string[];
  transcriptPath?: string;
  artifactDirectoryPath?: string;
  modelName?: string;
  lastUserInput?: string;
  hookEventName?: string;
  cwd?: string;
}

export interface AntigravityPreInvocationInput extends AntigravityCommonHookInput {
  invocationNum?: number;
  initialNumSteps?: number;
}

export interface AntigravityToolCall {
  id?: string;
  name: string;
  args?: Record<string, unknown>;
}

export interface AntigravityPreToolUseInput extends AntigravityCommonHookInput {
  toolCall?: AntigravityToolCall;
  stepIdx?: number;
}

export interface AntigravityPostToolUseInput extends AntigravityCommonHookInput {
  toolCall?: AntigravityToolCall;
  stepIdx?: number;
  result?: string;
  error?: string;
}

export interface AntigravityInjectedStep {
  errorMessage?: {
    userMessage: string;
  };
  systemMessage?: {
    systemMessage: string;
  };
}

export interface AntigravityPreInvocationOutput {
  injectSteps?: AntigravityInjectedStep[];
  terminationBehavior?: 'terminate' | '';
}

export type AntigravityPreToolDecision = 'allow' | 'deny' | 'ask' | 'force_ask';

export interface AntigravityPreToolUseOutput {
  decision: AntigravityPreToolDecision;
  reason?: string;
}

export interface AntigravityPostToolUseOutput {
  overwriteResult?: string;
}

export type AntigravityHookOutput =
  | AntigravityPreInvocationOutput
  | AntigravityPreToolUseOutput
  | AntigravityPostToolUseOutput
  | Record<string, never>;

export type AntigravityCliHealthState =
  | 'not_configured'
  | 'configured_verification_pending'
  | 'cli_hooks_loaded_verified'
  | 'output_redaction_ordering_unverified'
  | 'hook_missing_or_unhealthy';

export type AntigravityHookHealthState = AntigravityCliHealthState;

export type AntigravityDesktopHealthState =
  | 'not_configured'
  | 'configured_independently_unverified'
  | 'hook_missing_or_unhealthy';

export interface AntigravityCommandHookHandler {
  type: 'command';
  command: string;
  timeout?: number;
  disabled?: boolean;
  enabled?: boolean;
  [extraKey: string]: unknown;
}

export interface AntigravityMatcherGroup {
  matcher: string;
  hooks: AntigravityCommandHookHandler[];
  disabled?: boolean;
  enabled?: boolean;
  [extraKey: string]: unknown;
}

export interface AntigravityHookGroupEntry {
  enabled?: boolean;
  disabled?: boolean;
  PreInvocation?: AntigravityCommandHookHandler[];
  PreToolUse?: AntigravityMatcherGroup[];
  PostToolUse?: AntigravityMatcherGroup[];
  [extraKey: string]: unknown;
}

export type AntigravityHooksConfigMap = Record<string, AntigravityHookGroupEntry>;

export interface AgyDiscoveryResult {
  found: boolean;
  cliPath?: string;
  version?: string;
  checkedCandidates: string[];
  error?: string;
}

export interface SiblingPostToolUseHook {
  name: string;
  source?: string;
  enabled: boolean;
  position: 'before' | 'after' | 'unknown';
}

export interface ParsedAgyHooksVerification {
  verified: boolean;
  checkedAt?: string;
  cliPath?: string;
  cliVersion?: string;
  leakShieldPresent: boolean;
  leakShieldEnabled: boolean;
  eventsLoaded: AntigravityHookEventName[];
  loadedCommands: Partial<Record<AntigravityHookEventName, string>>;
  staleCommandMismatch: boolean;
  siblingPostToolUseHooks: SiblingPostToolUseHook[];
  error?: string;
  timedOut?: boolean;
  rawParseFailed?: boolean;
}

export interface EventEffectiveBehavior {
  event: 'PreInvocation' | 'PreToolUse (fileRead)' | 'PreToolUse (toolArgs)' | 'PostToolUse';
  configuredAction: 'allow' | 'ask' | 'deny';
  effectiveSummary: string;
  interactivePrompt: boolean;
}

export interface AntigravityProtectionHealth {
  cliState: AntigravityCliHealthState;
  desktopState: AntigravityDesktopHealthState;
  cliStatusLabel: string;
  desktopStatusLabel: string;
  outputRedactionOrderingUnverified: boolean;
  orderingWarning?: string;
  repairNeeded: boolean;
  configuredInHooksJson: boolean;
  hooksJsonValid: boolean;
  hooksJsonPath: string;
  runnerHealthy: boolean;
  nodeCompatible: boolean;
  policyValid: boolean;
  verificationCached: boolean;
  verificationPending: boolean;
  perEventBehavior: EventEffectiveBehavior[];
  siblingPostToolUseHooks: SiblingPostToolUseHook[];
  reasons: string[];
  warnings: string[];
}

export interface AgentBridgeHealthReport {
  ok: boolean;
  nodeVersion: string;
  nodeMajor: number;
  nodeCompatible: boolean;
  workerFound: boolean;
  workerPath?: string;
  policyValid: boolean;
  policySource: string;
  scannerEnabled: boolean;
  warnings: string[];
}
