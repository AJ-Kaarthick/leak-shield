import { LeakShieldPolicy, LegacySettingsSnapshot } from './types';

export const IMMUTABLE_SECURITY_INVARIANTS = {
  /** Never persist literal raw secret strings or unsalted secret hashes to disk. */
  allowRawSecretPersistence: false,
  /** Always resolve realpaths before evaluating file-read boundaries. */
  enforceSymlinkRealpathChecks: true,
  /** Hard ceiling for agent payload bounds regardless of user override. */
  hardMaxPayloadBytes: 5 * 1024 * 1024,
  /** Hard ceiling for custom regex worker timeout (ms). */
  hardMaxCustomRegexTimeoutMs: 2000,
  /** Hard maximum length for any custom regex pattern source string. */
  maxCustomRegexLength: 512,
  /** Maximum custom pattern count loaded into policy. */
  maxCustomPatternsCount: 100,
} as const;

export const DEFAULT_IGNORED_PATTERNS: readonly string[] = [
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
];

export const DEFAULT_SENSITIVE_PATHS: readonly string[] = [
  '**/.env',
  '**/.env.*',
  '**/*.pem',
  '**/*.key',
  '**/*.p12',
  '**/*.pfx',
  '**/*id_rsa*',
  '**/*id_ed25519*',
  '**/.ssh/**',
  '**/.aws/credentials',
  '**/.npmrc',
  '**/.pypirc',
];

/**
 * Sample environment files exempt from the filename-level read block ONLY.
 * Content scanning STILL executes on these files up to configured file/payload size bounds.
 */
export const DEFAULT_SENSITIVE_PATH_EXCEPTIONS: readonly string[] = [
  '**/.env.example',
  '**/.env.template',
];

export function createDefaultPolicy(): LeakShieldPolicy {
  return {
    schemaVersion: 1,
    revision: 1,
    scanner: {
      enabled: true,
      minEntropy: 3.2,
      maxFileSizeKB: 2048,
      ignoredPatterns: [...DEFAULT_IGNORED_PATTERNS],
      disabledDetectors: [],
      customPatterns: [],
    },
    pathPolicy: {
      sensitivePaths: [...DEFAULT_SENSITIVE_PATHS],
      sensitivePathExceptions: [...DEFAULT_SENSITIVE_PATH_EXCEPTIONS],
    },
    agentPolicy: {
      maxPayloadBytes: 524288,
      customRegexTimeoutMs: 50,
      events: {
        prompt: 'deny',
        modelRequest: 'deny',
        fileRead: 'deny',
        toolArgs: 'deny',
        toolOutput: 'deny',
      },
    },
  };
}

export function createMigratedPolicy(legacy?: LegacySettingsSnapshot): LeakShieldPolicy {
  const base = createDefaultPolicy();
  if (!legacy) {
    return base;
  }

  if (typeof legacy.enabled === 'boolean') {
    base.scanner.enabled = legacy.enabled;
  }
  if (typeof legacy.minEntropy === 'number' && Number.isFinite(legacy.minEntropy)) {
    base.scanner.minEntropy = Math.min(8.0, Math.max(1.0, legacy.minEntropy));
  }
  if (typeof legacy.maxFileSizeKB === 'number' && Number.isFinite(legacy.maxFileSizeKB)) {
    base.scanner.maxFileSizeKB = Math.min(51200, Math.max(64, legacy.maxFileSizeKB));
  }
  if (Array.isArray(legacy.ignoredPatterns)) {
    base.scanner.ignoredPatterns = legacy.ignoredPatterns.filter(
      (p): p is string => typeof p === 'string' && p.trim().length > 0
    );
  }
  if (Array.isArray(legacy.customPatterns)) {
    base.scanner.customPatterns = legacy.customPatterns.map((c) => ({ ...c }));
  }

  return base;
}
