import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CustomPatternConfig } from '../types';
import {
  createDefaultPolicy,
  createMigratedPolicy,
  DEFAULT_IGNORED_PATTERNS,
  DEFAULT_SENSITIVE_PATHS,
  DEFAULT_SENSITIVE_PATH_EXCEPTIONS,
  IMMUTABLE_SECURITY_INVARIANTS,
} from './defaultPolicy';
import { validateCustomPatterns } from './regexValidator';
import {
  AgentEventAction,
  LeakShieldPolicy,
  LegacySettingsSnapshot,
  PolicyLoadResult,
  PolicyValidationResult,
  PolicyWriteResult,
} from './types';

export function getCanonicalPolicyPath(customPath?: string): string {
  if (customPath) {
    return path.resolve(customPath);
  }
  const envOverride = process.env.LEAK_SHIELD_POLICY_PATH;
  if (envOverride && envOverride.trim().length > 0) {
    return path.resolve(envOverride.trim());
  }
  return path.join(os.homedir(), '.leakshield', 'policy.json');
}

function sha256(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function isValidAction(val: unknown): val is AgentEventAction {
  return val === 'allow' || val === 'ask' || val === 'deny';
}

function sanitizeStringArray(val: unknown): string[] | null {
  if (!Array.isArray(val)) {
    return null;
  }
  return val.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
}

/**
 * Validates and normalizes an untrusted JSON object into a LeakShieldPolicy.
 * Enforces immutable security invariants and runs static ReDoS validation on customPatterns.
 */
export function validatePolicyObject(raw: unknown): PolicyValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!isPlainObject(raw)) {
    return {
      valid: false,
      errors: ['Policy root must be a JSON object.'],
      warnings: [],
      regexIssues: [],
    };
  }

  if (raw.schemaVersion !== 1) {
    errors.push(`Unsupported schemaVersion "${String(raw.schemaVersion)}". Expected 1.`);
  }

  const defaults = createDefaultPolicy();
  const scannerRaw = isPlainObject(raw.scanner) ? raw.scanner : {};
  const pathRaw = isPlainObject(raw.pathPolicy) ? raw.pathPolicy : {};
  const agentRaw = isPlainObject(raw.agentPolicy) ? raw.agentPolicy : {};

  // Reject any attempt to store value allowlists (must not persist raw secrets or unsalted hashes)
  if ('allowedValues' in raw || 'allowlist' in raw || 'allowedValues' in scannerRaw) {
    errors.push(
      'Value allowlists are unsupported in schemaVersion 1 to prevent raw secret/hash persistence.'
    );
  }

  // Validate scanner section
  const enabled =
    typeof scannerRaw.enabled === 'boolean' ? scannerRaw.enabled : defaults.scanner.enabled;

  let minEntropy = defaults.scanner.minEntropy;
  if (scannerRaw.minEntropy !== undefined) {
    if (
      typeof scannerRaw.minEntropy !== 'number' ||
      !Number.isFinite(scannerRaw.minEntropy) ||
      scannerRaw.minEntropy < 1.0 ||
      scannerRaw.minEntropy > 8.0
    ) {
      errors.push('scanner.minEntropy must be a number between 1.0 and 8.0.');
    } else {
      minEntropy = scannerRaw.minEntropy;
    }
  }

  let maxFileSizeKB = defaults.scanner.maxFileSizeKB;
  if (scannerRaw.maxFileSizeKB !== undefined) {
    if (
      typeof scannerRaw.maxFileSizeKB !== 'number' ||
      !Number.isFinite(scannerRaw.maxFileSizeKB) ||
      scannerRaw.maxFileSizeKB < 64 ||
      scannerRaw.maxFileSizeKB > 51200
    ) {
      errors.push('scanner.maxFileSizeKB must be a number between 64 and 51200.');
    } else {
      maxFileSizeKB = scannerRaw.maxFileSizeKB;
    }
  }

  let ignoredPatterns = [...DEFAULT_IGNORED_PATTERNS];
  if (scannerRaw.ignoredPatterns !== undefined) {
    const parsed = sanitizeStringArray(scannerRaw.ignoredPatterns);
    if (!parsed) {
      errors.push('scanner.ignoredPatterns must be an array of strings.');
    } else {
      ignoredPatterns = parsed;
    }
  }

  let disabledDetectors: string[] = [];
  if (scannerRaw.disabledDetectors !== undefined) {
    const parsed = sanitizeStringArray(scannerRaw.disabledDetectors);
    if (!parsed) {
      errors.push('scanner.disabledDetectors must be an array of strings.');
    } else {
      disabledDetectors = parsed;
    }
  }

  let customPatterns: CustomPatternConfig[] = [];
  let regexIssues: PolicyValidationResult['regexIssues'] = [];
  if (scannerRaw.customPatterns !== undefined) {
    if (!Array.isArray(scannerRaw.customPatterns)) {
      errors.push('scanner.customPatterns must be an array.');
    } else {
      const sliced = scannerRaw.customPatterns.slice(
        0,
        IMMUTABLE_SECURITY_INVARIANTS.maxCustomPatternsCount
      );
      if (scannerRaw.customPatterns.length > IMMUTABLE_SECURITY_INVARIANTS.maxCustomPatternsCount) {
        warnings.push(
          `scanner.customPatterns truncated to ${IMMUTABLE_SECURITY_INVARIANTS.maxCustomPatternsCount} entries.`
        );
      }

      const validated = validateCustomPatterns(sliced as CustomPatternConfig[]);
      customPatterns = validated.safePatterns;
      regexIssues = validated.issues;
      for (const issue of regexIssues) {
        warnings.push(`Rejected unsafe custom pattern "${issue.patternId}": ${issue.reason}`);
      }
    }
  }

  // Validate pathPolicy section
  let sensitivePaths = [...DEFAULT_SENSITIVE_PATHS];
  if (pathRaw.sensitivePaths !== undefined) {
    const parsed = sanitizeStringArray(pathRaw.sensitivePaths);
    if (!parsed) {
      errors.push('pathPolicy.sensitivePaths must be an array of strings.');
    } else {
      const negated = parsed.filter((p) => p.trim().startsWith('!'));
      if (negated.length > 0) {
        errors.push(
          'pathPolicy.sensitivePaths does not support "!" negation syntax; use pathPolicy.sensitivePathExceptions instead.'
        );
      }
      sensitivePaths = parsed.filter((p) => !p.trim().startsWith('!'));
    }
  }

  let sensitivePathExceptions = [...DEFAULT_SENSITIVE_PATH_EXCEPTIONS];
  if (pathRaw.sensitivePathExceptions !== undefined) {
    const parsed = sanitizeStringArray(pathRaw.sensitivePathExceptions);
    if (!parsed) {
      errors.push('pathPolicy.sensitivePathExceptions must be an array of strings.');
    } else {
      const negated = parsed.filter((p) => p.trim().startsWith('!'));
      if (negated.length > 0) {
        errors.push(
          'pathPolicy.sensitivePathExceptions must list plain globs without "!" negation prefixes.'
        );
      }
      sensitivePathExceptions = parsed.filter((p) => !p.trim().startsWith('!'));
    }
  }

  // Validate agentPolicy section with immutable upper bounds
  let maxPayloadBytes = defaults.agentPolicy.maxPayloadBytes;
  if (agentRaw.maxPayloadBytes !== undefined) {
    if (
      typeof agentRaw.maxPayloadBytes !== 'number' ||
      !Number.isFinite(agentRaw.maxPayloadBytes) ||
      agentRaw.maxPayloadBytes < 1024
    ) {
      errors.push('agentPolicy.maxPayloadBytes must be a number >= 1024.');
    } else if (agentRaw.maxPayloadBytes > IMMUTABLE_SECURITY_INVARIANTS.hardMaxPayloadBytes) {
      warnings.push(
        `agentPolicy.maxPayloadBytes clamped to immutable ceiling ${IMMUTABLE_SECURITY_INVARIANTS.hardMaxPayloadBytes} bytes.`
      );
      maxPayloadBytes = IMMUTABLE_SECURITY_INVARIANTS.hardMaxPayloadBytes;
    } else {
      maxPayloadBytes = agentRaw.maxPayloadBytes;
    }
  }

  let customRegexTimeoutMs = defaults.agentPolicy.customRegexTimeoutMs;
  if (agentRaw.customRegexTimeoutMs !== undefined) {
    if (
      typeof agentRaw.customRegexTimeoutMs !== 'number' ||
      !Number.isFinite(agentRaw.customRegexTimeoutMs) ||
      agentRaw.customRegexTimeoutMs < 5
    ) {
      errors.push('agentPolicy.customRegexTimeoutMs must be a number >= 5.');
    } else if (
      agentRaw.customRegexTimeoutMs > IMMUTABLE_SECURITY_INVARIANTS.hardMaxCustomRegexTimeoutMs
    ) {
      warnings.push(
        `agentPolicy.customRegexTimeoutMs clamped to immutable ceiling ${IMMUTABLE_SECURITY_INVARIANTS.hardMaxCustomRegexTimeoutMs} ms.`
      );
      customRegexTimeoutMs = IMMUTABLE_SECURITY_INVARIANTS.hardMaxCustomRegexTimeoutMs;
    } else {
      customRegexTimeoutMs = agentRaw.customRegexTimeoutMs;
    }
  }

  const eventsRaw = isPlainObject(agentRaw.events) ? agentRaw.events : {};
  const events = {
    prompt: isValidAction(eventsRaw.prompt) ? eventsRaw.prompt : defaults.agentPolicy.events.prompt,
    modelRequest: isValidAction(eventsRaw.modelRequest)
      ? eventsRaw.modelRequest
      : defaults.agentPolicy.events.modelRequest,
    fileRead: isValidAction(eventsRaw.fileRead)
      ? eventsRaw.fileRead
      : defaults.agentPolicy.events.fileRead,
    toolArgs: isValidAction(eventsRaw.toolArgs)
      ? eventsRaw.toolArgs
      : defaults.agentPolicy.events.toolArgs,
    toolOutput: isValidAction(eventsRaw.toolOutput)
      ? eventsRaw.toolOutput
      : defaults.agentPolicy.events.toolOutput,
  };

  const revision =
    typeof raw.revision === 'number' && Number.isInteger(raw.revision) && raw.revision >= 1
      ? raw.revision
      : 1;

  const policy: LeakShieldPolicy = {
    schemaVersion: 1,
    revision,
    scanner: {
      enabled,
      minEntropy,
      maxFileSizeKB,
      ignoredPatterns,
      disabledDetectors,
      customPatterns,
    },
    pathPolicy: {
      sensitivePaths,
      sensitivePathExceptions,
    },
    agentPolicy: {
      maxPayloadBytes,
      customRegexTimeoutMs,
      events,
    },
  };

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    regexIssues,
    policy,
  };
}

/**
 * Manages persistence, one-time legacy settings migration, optimistic concurrency control,
 * and validation of the canonical user-global policy (`~/.leakshield/policy.json`).
 */
export class PolicyStore {
  public readonly policyPath: string;
  private lastKnownGoodPolicy?: LeakShieldPolicy;

  constructor(policyPath?: string) {
    this.policyPath = getCanonicalPolicyPath(policyPath);
  }

  public exists(): boolean {
    return fs.existsSync(this.policyPath);
  }

  /**
   * Loads and validates the canonical policy file.
   * If invalid syntax or schema is encountered on disk, retains lastKnownGoodPolicy (or defaults)
   * and marks `valid: false` so callers know coverage may be degraded/unverified.
   */
  public load(): PolicyLoadResult {
    if (!fs.existsSync(this.policyPath)) {
      const fallback = this.lastKnownGoodPolicy || createDefaultPolicy();
      return {
        policy: fallback,
        source: 'default-fallback',
        valid: true,
        errors: [],
        warnings: ['Canonical policy file does not exist yet; using defaults.'],
        regexIssues: [],
      };
    }

    let rawText = '';
    let stat: fs.Stats;
    try {
      stat = fs.statSync(this.policyPath);
      rawText = fs.readFileSync(this.policyPath, 'utf8');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      const fallback = this.lastKnownGoodPolicy || createDefaultPolicy();
      return {
        policy: fallback,
        source: 'default-fallback',
        valid: false,
        errors: [`Failed to read canonical policy file: ${msg}`],
        warnings: [],
        regexIssues: [],
      };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      const fallback = this.lastKnownGoodPolicy || createDefaultPolicy();
      return {
        policy: fallback,
        source: 'default-fallback',
        valid: false,
        errors: [`Invalid JSON in canonical policy file: ${msg}`],
        warnings: [],
        regexIssues: [],
      };
    }

    const validation = validatePolicyObject(parsed);
    if (!validation.valid || !validation.policy) {
      const fallback = this.lastKnownGoodPolicy || createDefaultPolicy();
      return {
        policy: fallback,
        source: 'default-fallback',
        valid: false,
        errors: validation.errors,
        warnings: validation.warnings,
        regexIssues: validation.regexIssues,
      };
    }

    this.lastKnownGoodPolicy = validation.policy;
    return {
      policy: validation.policy,
      source: 'canonical-file',
      valid: true,
      errors: [],
      warnings: validation.warnings,
      regexIssues: validation.regexIssues,
      fileHash: sha256(rawText),
      mtimeMs: stat.mtimeMs,
    };
  }

  /**
   * One-time migration: creates `~/.leakshield/policy.json` from legacy VS Code settings
   * ONLY if the canonical file does not already exist on disk.
   */
  public ensureMigrated(legacy?: LegacySettingsSnapshot): PolicyLoadResult {
    if (fs.existsSync(this.policyPath)) {
      return this.load();
    }

    const migrated = createMigratedPolicy(legacy);
    const writeRes = this.writePolicyAtomic(migrated, {
      expectedExisted: false,
      createBackup: false,
    });

    if (!writeRes.success) {
      // Another parallel process may have raced to create policy.json first; load disk copy!
      if (fs.existsSync(this.policyPath)) {
        return this.load();
      }
      return {
        policy: migrated,
        source: 'default-fallback',
        valid: false,
        errors: [writeRes.error || 'Could not write initial migrated policy.json.'],
        warnings: [],
        regexIssues: [],
      };
    }

    this.lastKnownGoodPolicy = migrated;
    return {
      policy: migrated,
      source: 'migrated',
      valid: true,
      errors: [],
      warnings: [],
      regexIssues: [],
      fileHash: writeRes.fileHash,
      mtimeMs: writeRes.mtimeMs,
    };
  }

  /**
   * Saves a validated policy using atomic temp-file + rename and optimistic concurrency checks
   * so concurrent edits cannot silently overwrite newer changes on disk.
   */
  public writePolicyAtomic(
    policy: LeakShieldPolicy,
    options?: {
      expectedFileHash?: string;
      expectedExisted?: boolean;
      createBackup?: boolean;
    }
  ): PolicyWriteResult {
    const validation = validatePolicyObject(policy);
    if (!validation.valid || !validation.policy) {
      return {
        success: false,
        error: `Policy validation failed: ${validation.errors.join('; ')}`,
      };
    }

    const dir = path.dirname(this.policyPath);
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, error: `Failed to create policy directory: ${msg}` };
    }

    const currentlyExists = fs.existsSync(this.policyPath);

    if (options?.expectedExisted === false && currentlyExists) {
      return {
        success: false,
        conflict: true,
        error: 'Canonical policy file already exists on disk (concurrent creation detected).',
      };
    }

    if (currentlyExists && options?.expectedFileHash) {
      try {
        const currentRaw = fs.readFileSync(this.policyPath, 'utf8');
        const currentHash = sha256(currentRaw);
        if (currentHash !== options.expectedFileHash) {
          return {
            success: false,
            conflict: true,
            error:
              'Canonical policy file changed on disk since it was loaded. Reload before saving to avoid overwriting newer edits.',
          };
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        return { success: false, error: `Failed to verify policy file state: ${msg}` };
      }
    }

    if (currentlyExists && options?.createBackup) {
      try {
        fs.copyFileSync(this.policyPath, `${this.policyPath}.bak`);
      } catch {
        // Backup best-effort; do not proceed blindly if backup explicitly requested? Better warn/ignore only if permission allows
      }
    }

    const nextPolicy: LeakShieldPolicy = {
      ...validation.policy,
      revision: (validation.policy.revision || 1) + (currentlyExists ? 1 : 0),
    };
    const serialized = `${JSON.stringify(nextPolicy, null, 2)}\n`;
    const nextHash = sha256(serialized);
    const tmpPath = `${this.policyPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;

    try {
      fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmpPath, this.policyPath);
      const newStat = fs.statSync(this.policyPath);
      this.lastKnownGoodPolicy = nextPolicy;
      return {
        success: true,
        fileHash: nextHash,
        mtimeMs: newStat.mtimeMs,
      };
    } catch (err: unknown) {
      try {
        if (fs.existsSync(tmpPath)) {
          fs.unlinkSync(tmpPath);
        }
      } catch {
        // Ignore cleanup failure
      }
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, error: `Failed to write canonical policy file: ${msg}` };
    }
  }
}
