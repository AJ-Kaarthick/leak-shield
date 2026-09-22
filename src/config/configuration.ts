import * as vscode from 'vscode';
import { CustomPatternConfig, LeakShieldConfig } from '../types';

export function getConfiguration(): LeakShieldConfig {
  const config = vscode.workspace.getConfiguration('leakShield');

  return {
    enabled: config.get<boolean>('enabled', true),
    scanOnSave: config.get<boolean>('scanOnSave', true),
    scanOnChange: config.get<boolean>('scanOnChange', true),
    scanOnOpen: config.get<boolean>('scanOnOpen', true),
    debounceDelayMs: config.get<number>('debounceDelayMs', 350),
    severity: config.get<'warning' | 'error' | 'information'>('severity', 'warning'),
    maxFileSizeKB: config.get<number>('maxFileSizeKB', 2048),
    ignoredPatterns: config.get<string[]>('ignoredPatterns', [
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
    minEntropy: config.get<number>('minEntropy', 3.2),
    customPatterns: config.get<CustomPatternConfig[]>('customPatterns', []),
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
