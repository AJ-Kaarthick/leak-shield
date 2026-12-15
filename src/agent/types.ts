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

export type AntigravityHookHealthState =
  | 'protection_enforced'
  | 'detection_ask_only'
  | 'configured_unverified'
  | 'hook_missing_or_unhealthy'
  | 'not_configured';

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
