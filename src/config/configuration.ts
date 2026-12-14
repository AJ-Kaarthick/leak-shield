import * as vscode from 'vscode';
import { PolicyStore } from '../policy/policyStore';
import { LegacySettingsSnapshot, PolicyLoadResult } from '../policy/types';
import { CustomPatternConfig, LeakShieldConfig } from '../types';

const sharedPolicyStore = new PolicyStore();
let cachedPolicyResult: PolicyLoadResult | undefined;

export function getSharedPolicyStore(): PolicyStore {
  return sharedPolicyStore;
}

/**
 * Reads user-global (never workspace/untrusted) legacy `leakShield.*` settings
 * strictly for one-time initial migration or explicit Reset/Import command.
 */
export function readLegacyGlobalSettingsSnapshot(): LegacySettingsSnapshot {
  const config = vscode.workspace.getConfiguration('leakShield');

  const pickGlobal = <T>(key: string, fallback: T): T => {
    const inspected = config.inspect<T>(key);
    if (inspected && inspected.globalValue !== undefined) {
      return inspected.globalValue;
    }
    if (inspected && inspected.defaultValue !== undefined) {
      return inspected.defaultValue;
    }
    return fallback;
  };

  return {
    enabled: pickGlobal<boolean>('enabled', true),
    minEntropy: pickGlobal<number>('minEntropy', 3.2),
    maxFileSizeKB: pickGlobal<number>('maxFileSizeKB', 2048),
    ignoredPatterns: pickGlobal<string[]>('ignoredPatterns', [
      '**/node_modules/**',
      '**/.git/**',
      '**/dist/**',
      '**/build/**',
      '**/out/**',
      '**/coverage/**',
      '**/.next/**',
      '**/.nuxt/**',
      '**/.cache/**',
      '**/vendor/**',
      '**/.turbo/**',
      '**/*.min.*',
      '**/*.bundle.*',
      'package-lock.json',
      'yarn.lock',
      'pnpm-lock.yaml',
    ]),
    customPatterns: pickGlobal<CustomPatternConfig[]>('customPatterns', []),
  };
}

/**
 * Ensures `~/.leakshield/policy.json` is migrated once on startup and reloads cache.
 */
export function initializeCanonicalPolicy(): PolicyLoadResult {
  const legacy = sharedPolicyStore.exists() ? undefined : readLegacyGlobalSettingsSnapshot();
  cachedPolicyResult = sharedPolicyStore.ensureMigrated(legacy);
  return cachedPolicyResult;
}

/**
 * Reloads canonical policy from `~/.leakshield/policy.json` into memory.
 */
export function reloadCanonicalPolicy(): PolicyLoadResult {
  cachedPolicyResult = sharedPolicyStore.load();
  return cachedPolicyResult;
}

export function getLastPolicyLoadResult(): PolicyLoadResult {
  if (!cachedPolicyResult) {
    return initializeCanonicalPolicy();
  }
  return cachedPolicyResult;
}

export function getConfiguration(): LeakShieldConfig {
  const config = vscode.workspace.getConfiguration('leakShield');
  const policyResult = getLastPolicyLoadResult();
  const scannerPolicy = policyResult.policy.scanner;

  return {
    enabled: scannerPolicy.enabled,
    scanOnSave: config.get<boolean>('scanOnSave', true),
    scanOnChange: config.get<boolean>('scanOnChange', true),
    scanOnOpen: config.get<boolean>('scanOnOpen', true),
    debounceDelayMs: config.get<number>('debounceDelayMs', 350),
    severity: config.get<'warning' | 'error' | 'information'>('severity', 'warning'),
    maxFileSizeKB: scannerPolicy.maxFileSizeKB,
    ignoredPatterns: scannerPolicy.ignoredPatterns,
    minEntropy: scannerPolicy.minEntropy,
    disabledDetectors: scannerPolicy.disabledDetectors,
    customPatterns: scannerPolicy.customPatterns,
    gitProtectionEnabled: config.get<boolean>('gitProtection.enabled', false),
    gitProtectionGlobalAutoEnable: config.get<boolean>('gitProtection.globalAutoEnable', false),
    gitProtectionPromptDismissed: config.get<boolean>('gitProtection.promptDismissed', false),
  };
}

export function getDiagnosticSeverity(severityConfig: 'warning' | 'error' | 'information'): vscode.DiagnosticSeverity {
  switch (severityConfig) {
    case 'error':
      return vscode.DiagnosticSeverity.Error;
    case 'information':
      return vscode.DiagnosticSeverity.Information;
    case 'warning':
    default:
      return vscode.DiagnosticSeverity.Warning;
  }
}
