import { execFile, execFileSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PolicyStore } from '../../policy/policyStore';
import { LeakShieldPolicy, PolicyLoadResult } from '../../policy/types';
import {
  NodeResolutionResult,
  parseNodeMajorVersion,
  resolveNodeRuntime,
} from '../../runtime/nodeResolver';
import { getGlobalBinDir, readRunnerManifest, stageGlobalRunner } from '../../runtime/runnerInstaller';
import {
  AgyDiscoveryResult,
  AntigravityCliHealthState,
  AntigravityDesktopHealthState,
  AntigravityHookEventName,
  AntigravityHookGroupEntry,
  AntigravityHooksConfigMap,
  AntigravityProtectionHealth,
  EventEffectiveBehavior,
  InstalledAgyPluginRecord,
  ParsedAgyHooksVerification,
  SiblingHookScope,
  SiblingPostToolUseHook,
} from '../types';
import {
  getGlobalPluginsDir,
  getWorkspacePluginsDir,
  inspectInstalledPlugins,
} from './antigravityPluginInspector';

export const LEAK_SHIELD_HOOK_KEY = 'leak-shield';
export const DEFAULT_HOOK_TIMEOUT_SECONDS = 10;
export const DEFAULT_AGY_VERIFY_TIMEOUT_MS = 35000;

export interface HooksConfigReadResult {
  exists: boolean;
  valid: boolean;
  config: AntigravityHooksConfigMap;
  rawText: string;
  fileHash: string | null;
  error?: string;
}

export interface AntigravityInstallPreview {
  valid: boolean;
  hooksPath: string;
  backupPath: string;
  willCreateBackup: boolean;
  binDir: string;
  stagedBridgePath: string;
  stagedWorkerPath: string;
  nodePath?: string;
  nodeVersion?: string;
  nodeError?: string;
  expectedHash: string | null;
  action: 'install' | 'repair' | 'unchanged' | 'blocked';
  proposedEntry?: AntigravityHookGroupEntry;
  preservedSiblingKeys: string[];
  diffSummary: string;
  warnings: string[];
  error?: string;
}

export interface AntigravityInstallResult {
  success: boolean;
  conflict?: boolean;
  hooksPath: string;
  backupPath?: string;
  backupCreated: boolean;
  stagedBridgePath?: string;
  nodePath?: string;
  nodeVersion?: string;
  updated: boolean;
  preservedSiblingKeys: string[];
  error?: string;
}

export interface AntigravityUninstallResult {
  success: boolean;
  conflict?: boolean;
  hooksPath: string;
  removed: boolean;
  preservedSiblingKeys: string[];
  error?: string;
}

export interface InstallerPathOptions {
  hooksPath?: string;
  binDir?: string;
  policyPath?: string;
  workspaceRoot?: string;
  bundledBridgePath?: string;
  bundledWorkerPath?: string;
  nodeOverridePath?: string;
  strictNodeOverride?: boolean;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  version?: string;
}

function resolveBridgeNodeRuntime(options?: {
  nodeOverridePath?: string;
  strictNodeOverride?: boolean;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
}): NodeResolutionResult {
  const platform = options?.platform ?? process.platform;
  if (options?.strictNodeOverride && options.nodeOverridePath) {
    const resolved = path.resolve(options.nodeOverridePath);
    if (!fs.existsSync(resolved)) {
      return {
        found: false,
        reason: `Configured Node.js binary not found: ${resolved}`,
        checkedCandidates: [resolved],
      };
    }
    try {
      const verOut = execFileSync(resolved, ['-v'], {
        encoding: 'utf8',
        timeout: 3000,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const parsed = parseNodeMajorVersion(verOut);
      if (parsed.valid && parsed.major !== undefined && parsed.major >= 20) {
        return {
          found: true,
          nodePath: resolved,
          version: parsed.version,
          major: parsed.major,
          checkedCandidates: [resolved],
        };
      }
      return {
        found: false,
        nodePath: resolved,
        version: parsed.version,
        major: parsed.major,
        reason: `Found Node.js ${parsed.version || verOut.trim()} at ${resolved}, but Node.js >= 20.0.0 is required.`,
        checkedCandidates: [resolved],
      };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        found: false,
        reason: `Failed executing Node.js binary "${resolved}": ${msg}`,
        checkedCandidates: [resolved],
      };
    }
  }

  return resolveNodeRuntime({
    minMajor: 20,
    overridePath: options?.nodeOverridePath,
    platform,
    env: options?.env,
  });
}

export function getGlobalHooksPath(customPath?: string): string {
  if (customPath && customPath.trim().length > 0) {
    return path.resolve(customPath.trim());
  }
  const envOverride = process.env.LEAK_SHIELD_AGY_HOOKS_PATH;
  if (envOverride && envOverride.trim().length > 0) {
    return path.resolve(envOverride.trim());
  }
  return path.join(os.homedir(), '.gemini', 'config', 'hooks.json');
}

export function getWorkspaceHooksPath(workspaceRoot: string): string {
  return path.join(workspaceRoot, '.agents', 'hooks.json');
}

export function getHooksBackupPath(hooksPath: string): string {
  return `${hooksPath}.leakshield.bak`;
}

function sha256(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function safeParseJsonObject(raw: string): { ok: boolean; value?: Record<string, unknown>; error?: string } {
  if (raw.trim().length === 0) {
    return { ok: false, error: 'hooks.json is empty (expected a JSON object).' };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw, (key, val) => {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        return undefined;
      }
      return val;
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, error: `Malformed JSON in hooks.json: ${msg}` };
  }
  if (!isPlainRecord(parsed)) {
    return { ok: false, error: 'Unsupported hooks.json structure: root value must be a JSON object.' };
  }
  return { ok: true, value: parsed };
}

function writeAtomicFile(targetPath: string, content: string, mode: number): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode });
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Ignore cleanup failure
    }
    throw err;
  }
}

/**
 * Safely quotes an executable or script path for shell-hosted hook invocation on
 * Linux/macOS (`sh`) or Windows (`cmd.exe`) without allowing metacharacter expansion.
 */
export function quoteCommandPath(filePath: string, platform: NodeJS.Platform = process.platform): string {
  if (/[\r\n\0]/.test(filePath)) {
    throw new Error('Unsafe control characters detected in path.');
  }

  if (platform === 'win32') {
    if (filePath.includes('"')) {
      throw new Error('Unsafe double-quote character in Windows executable path.');
    }
    if (/[%!]/.test(filePath)) {
      throw new Error(
        'Unsafe environment or delayed variable expansion character (% or !) in Windows executable path.'
      );
    }
    if (/[\s&|<>^()]/.test(filePath)) {
      return `"${filePath}"`;
    }
    return filePath;
  }

  // POSIX single quotes neutralize spaces, $, backticks, &, ;, |, (), and backslashes.
  if (filePath.includes("'") || /[\s$`\\"&;|<>()!*?[\]{}~#]/.test(filePath)) {
    return `'${filePath.replace(/'/g, "'\\''")}'`;
  }
  return `'${filePath}'`;
}

export function buildAntigravityHookCommand(
  nodePath: string,
  bridgePath: string,
  event: AntigravityHookEventName,
  platform: NodeJS.Platform = process.platform,
  policyPath?: string
): string {
  const parts = [
    quoteCommandPath(nodePath, platform),
    quoteCommandPath(bridgePath, platform),
    '--adapter',
    'antigravity',
    '--event',
    event,
  ];
  if (policyPath && policyPath.trim().length > 0) {
    parts.push('--policy', quoteCommandPath(policyPath.trim(), platform));
  }
  return parts.join(' ');
}

export function buildLeakShieldHookConfig(
  nodePath: string,
  bridgePath: string,
  platform: NodeJS.Platform = process.platform,
  policyPath?: string
): AntigravityHookGroupEntry {
  return {
    enabled: true,
    PreInvocation: [
      {
        type: 'command',
        command: buildAntigravityHookCommand(nodePath, bridgePath, 'PreInvocation', platform, policyPath),
        timeout: DEFAULT_HOOK_TIMEOUT_SECONDS,
      },
    ],
    PreToolUse: [
      {
        matcher: '*',
        hooks: [
          {
            type: 'command',
            command: buildAntigravityHookCommand(nodePath, bridgePath, 'PreToolUse', platform, policyPath),
            timeout: DEFAULT_HOOK_TIMEOUT_SECONDS,
          },
        ],
      },
    ],
    PostToolUse: [
      {
        matcher: '*',
        hooks: [
          {
            type: 'command',
            command: buildAntigravityHookCommand(nodePath, bridgePath, 'PostToolUse', platform, policyPath),
            timeout: DEFAULT_HOOK_TIMEOUT_SECONDS,
          },
        ],
      },
    ],
  };
}

export function readHooksConfigFile(hooksPath: string): HooksConfigReadResult {
  if (!fs.existsSync(hooksPath)) {
    return {
      exists: false,
      valid: true,
      config: {},
      rawText: '',
      fileHash: null,
    };
  }

  let rawText: string;
  try {
    rawText = fs.readFileSync(hooksPath, 'utf8');
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      exists: true,
      valid: false,
      config: {},
      rawText: '',
      fileHash: null,
      error: `Failed to read hooks.json: ${msg}`,
    };
  }

  const fileHash = sha256(rawText);
  const parsed = safeParseJsonObject(rawText);
  if (!parsed.ok || !parsed.value) {
    return {
      exists: true,
      valid: false,
      config: {},
      rawText,
      fileHash,
      error: parsed.error,
    };
  }

  return {
    exists: true,
    valid: true,
    config: parsed.value as AntigravityHooksConfigMap,
    rawText,
    fileHash,
  };
}

function getLeakShieldCommands(entry: AntigravityHookGroupEntry | undefined): Partial<Record<AntigravityHookEventName, string>> {
  const cmds: Partial<Record<AntigravityHookEventName, string>> = {};
  if (!entry || !isPlainRecord(entry)) {
    return cmds;
  }

  if (Array.isArray(entry.PreInvocation) && entry.PreInvocation.length > 0) {
    const first = entry.PreInvocation[0];
    if (isPlainRecord(first) && typeof first.command === 'string') {
      cmds.PreInvocation = first.command;
    }
  }

  const extractToolCmd = (groups: unknown): string | undefined => {
    if (!Array.isArray(groups)) {
      return undefined;
    }
    for (const grp of groups) {
      if (isPlainRecord(grp) && Array.isArray(grp.hooks)) {
        for (const h of grp.hooks) {
          if (isPlainRecord(h) && typeof h.command === 'string') {
            return h.command;
          }
        }
      }
    }
    return undefined;
  };

  const preCmd = extractToolCmd(entry.PreToolUse);
  if (preCmd) {
    cmds.PreToolUse = preCmd;
  }
  const postCmd = extractToolCmd(entry.PostToolUse);
  if (postCmd) {
    cmds.PostToolUse = postCmd;
  }

  return cmds;
}

function hasEnabledPostToolUseHandlers(group: AntigravityHookGroupEntry): boolean {
  if (group.enabled === false || group.disabled === true) {
    return false;
  }
  if (!Array.isArray(group.PostToolUse) || group.PostToolUse.length === 0) {
    return false;
  }
  for (const matcherGroup of group.PostToolUse) {
    if (!isPlainRecord(matcherGroup)) {
      continue;
    }
    if (matcherGroup.enabled === false || matcherGroup.disabled === true) {
      continue;
    }
    const handlers = matcherGroup.hooks;
    if (Array.isArray(handlers)) {
      for (const h of handlers) {
        if (isPlainRecord(h) && h.enabled !== false && h.disabled !== true) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Inspects global hooks.json and (read-only) optional workspace `.agents/hooks.json`
 * for any enabled sibling `PostToolUse` hooks that could conflict with `overwriteResult`.
 */
export function collectDiskSiblingPostToolUseHooks(
  globalConfig: AntigravityHooksConfigMap,
  hooksPath: string,
  workspaceRoot?: string
): SiblingPostToolUseHook[] {
  const siblings: SiblingPostToolUseHook[] = [];
  const keys = Object.keys(globalConfig);
  const lsIndex = keys.indexOf(LEAK_SHIELD_HOOK_KEY);

  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    if (key === LEAK_SHIELD_HOOK_KEY) {
      continue;
    }
    const entry = globalConfig[key];
    if (isPlainRecord(entry) && hasEnabledPostToolUseHandlers(entry as AntigravityHookGroupEntry)) {
      let position: 'before' | 'after' | 'unknown' = 'unknown';
      if (lsIndex !== -1) {
        position = key.localeCompare(LEAK_SHIELD_HOOK_KEY) < 0 ? 'before' : 'after';
      }
      siblings.push({
        name: key,
        source: hooksPath,
        enabled: true,
        position,
        scope: 'global',
      });
    }
  }

  if (workspaceRoot) {
    const wsHooksPath = getWorkspaceHooksPath(workspaceRoot);
    const wsRead = readHooksConfigFile(wsHooksPath);
    if (wsRead.exists && wsRead.valid) {
      for (const wsKey of Object.keys(wsRead.config)) {
        if (wsKey === LEAK_SHIELD_HOOK_KEY) {
          continue;
        }
        const entry = wsRead.config[wsKey];
        if (isPlainRecord(entry) && hasEnabledPostToolUseHandlers(entry as AntigravityHookGroupEntry)) {
          siblings.push({
            name: wsKey,
            source: wsHooksPath,
            enabled: true,
            position: 'unknown',
            scope: 'workspace',
          });
        }
      }
    }
  }

  return siblings;
}

export function previewAntigravityInstall(options?: InstallerPathOptions): AntigravityInstallPreview {
  const platform = options?.platform ?? process.platform;
  const hooksPath = getGlobalHooksPath(options?.hooksPath);
  const backupPath = getHooksBackupPath(hooksPath);
  const binDir = getGlobalBinDir(options?.binDir);
  const stagedBridgePath = path.join(binDir, 'agentBridge.js');
  const stagedWorkerPath = path.join(binDir, 'regexWorker.js');

  const nodeRes = resolveBridgeNodeRuntime(options);

  const existingRead = readHooksConfigFile(hooksPath);
  const warnings: string[] = [];

  if (!existingRead.valid) {
    return {
      valid: false,
      hooksPath,
      backupPath,
      willCreateBackup: false,
      binDir,
      stagedBridgePath,
      stagedWorkerPath,
      nodePath: nodeRes.nodePath,
      nodeVersion: nodeRes.version,
      expectedHash: existingRead.fileHash,
      action: 'blocked',
      preservedSiblingKeys: [],
      diffSummary: `Refusing to modify malformed hooks file: ${hooksPath}\nError: ${existingRead.error}`,
      warnings,
      error: existingRead.error,
    };
  }

  if (!nodeRes.found || !nodeRes.nodePath) {
    return {
      valid: false,
      hooksPath,
      backupPath,
      willCreateBackup: false,
      binDir,
      stagedBridgePath,
      stagedWorkerPath,
      nodeError: nodeRes.reason || 'External Node.js >= 20.0.0 runtime not found.',
      expectedHash: existingRead.fileHash,
      action: 'blocked',
      preservedSiblingKeys: Object.keys(existingRead.config).filter((k) => k !== LEAK_SHIELD_HOOK_KEY),
      diffSummary: `Missing required Node.js >= 20.0.0 runtime.\n${nodeRes.reason || ''}`,
      warnings,
      error: nodeRes.reason || 'Node.js >= 20.0.0 is required for Antigravity Agent Bridge.',
    };
  }

  let proposedEntry: AntigravityHookGroupEntry;
  try {
    proposedEntry = buildLeakShieldHookConfig(
      nodeRes.nodePath,
      stagedBridgePath,
      platform,
      options?.policyPath
    );
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      hooksPath,
      backupPath,
      willCreateBackup: false,
      binDir,
      stagedBridgePath,
      stagedWorkerPath,
      expectedHash: existingRead.fileHash,
      action: 'blocked',
      preservedSiblingKeys: Object.keys(existingRead.config).filter((k) => k !== LEAK_SHIELD_HOOK_KEY),
      diffSummary: `Refused unsafe hook command path.\n${msg}`,
      warnings,
      error: `Refused unsafe hook command path: ${msg}`,
    };
  }
  const existingEntry = existingRead.config[LEAK_SHIELD_HOOK_KEY];
  const preservedSiblingKeys = Object.keys(existingRead.config).filter(
    (k) => k !== LEAK_SHIELD_HOOK_KEY
  );
  const willCreateBackup = existingRead.exists && !fs.existsSync(backupPath);

  let action: AntigravityInstallPreview['action'] = existingEntry ? 'repair' : 'install';
  if (
    existingEntry &&
    JSON.stringify(existingEntry) === JSON.stringify(proposedEntry) &&
    fs.existsSync(stagedBridgePath) &&
    fs.existsSync(stagedWorkerPath)
  ) {
    action = 'unchanged';
  }

  const siblings = collectDiskSiblingPostToolUseHooks(
    existingRead.config,
    hooksPath,
    options?.workspaceRoot
  );
  if (siblings.length > 0) {
    warnings.push(
      `Detected sibling PostToolUse hook(s): ${siblings.map((s) => s.name).join(', ')}. Antigravity executes the last PostToolUse overwriteResult; output redaction ordering cannot be guaranteed statically.`
    );
  }

  const diffLines = [
    `Target hooks file: ${hooksPath}`,
    `Backup file: ${backupPath} (${willCreateBackup ? 'will be created' : existingRead.exists ? 'existing backup preserved' : 'not needed for new file'})`,
    `Staged bridge: ${stagedBridgePath} (+ ${path.basename(stagedWorkerPath)})`,
    `Node runtime: ${nodeRes.nodePath} (${nodeRes.version || 'unknown'})`,
    `Preserved top-level hooks: ${preservedSiblingKeys.length > 0 ? preservedSiblingKeys.join(', ') : '(none)'}`,
    '',
    existingEntry ? '~ Updating top-level entry "leak-shield":' : '+ Adding top-level entry "leak-shield":',
    JSON.stringify({ [LEAK_SHIELD_HOOK_KEY]: proposedEntry }, null, 2),
  ];

  return {
    valid: true,
    hooksPath,
    backupPath,
    willCreateBackup,
    binDir,
    stagedBridgePath,
    stagedWorkerPath,
    nodePath: nodeRes.nodePath,
    nodeVersion: nodeRes.version,
    expectedHash: existingRead.fileHash,
    action,
    proposedEntry,
    preservedSiblingKeys,
    diffSummary: diffLines.join('\n'),
    warnings,
  };
}

/**
 * Stages `agentBridge.js` (+ companion static `regexWorker.js`) into `~/.leakshield/bin/`,
 * verifies `--health`, and safely writes ONLY the `"leak-shield"` key in `~/.gemini/config/hooks.json`.
 */
export function installOrRepairAntigravityHooks(
  options?: InstallerPathOptions & { expectedHash?: string | null }
): AntigravityInstallResult {
  const platform = options?.platform ?? process.platform;
  const hooksPath = getGlobalHooksPath(options?.hooksPath);
  const backupPath = getHooksBackupPath(hooksPath);
  const binDir = getGlobalBinDir(options?.binDir);

  const nodeRes = resolveBridgeNodeRuntime(options);
  if (!nodeRes.found || !nodeRes.nodePath) {
    return {
      success: false,
      hooksPath,
      backupCreated: false,
      updated: false,
      preservedSiblingKeys: [],
      error: nodeRes.reason || 'External Node.js >= 20.0.0 runtime not found.',
    };
  }

  const bundledBridgePath =
    options?.bundledBridgePath || path.resolve(__dirname, '..', '..', 'dist', 'agentBridge.js');
  const bundledWorkerPath =
    options?.bundledWorkerPath || path.join(path.dirname(bundledBridgePath), 'regexWorker.js');

  if (!fs.existsSync(bundledBridgePath)) {
    return {
      success: false,
      hooksPath,
      backupCreated: false,
      updated: false,
      preservedSiblingKeys: [],
      error: `Compiled agentBridge.js not found at "${bundledBridgePath}".`,
    };
  }

  // Re-read hooks.json right before staging/writing to detect malformed JSON & concurrent edits.
  const currentRead = readHooksConfigFile(hooksPath);
  if (!currentRead.valid) {
    return {
      success: false,
      hooksPath,
      backupCreated: false,
      updated: false,
      preservedSiblingKeys: [],
      error: currentRead.error || 'Malformed hooks.json; refusing modification.',
    };
  }

  if (options?.expectedHash !== undefined && currentRead.fileHash !== options.expectedHash) {
    return {
      success: false,
      conflict: true,
      hooksPath,
      backupCreated: false,
      updated: false,
      preservedSiblingKeys: Object.keys(currentRead.config).filter((k) => k !== LEAK_SHIELD_HOOK_KEY),
      error:
        'hooks.json was modified externally since preview was generated. Re-run preview before applying.',
    };
  }

  // Stage agentBridge.js and companion static regexWorker.js cleanly
  const stageRes = stageGlobalRunner('agentBridge.js', bundledBridgePath, {
    binDir,
    version: options?.version || '1.1.0',
    nodePath: nodeRes.nodePath,
    nodeVersion: nodeRes.version,
    workerSourcePath: bundledWorkerPath,
  });
  if (!stageRes.success) {
    return {
      success: false,
      hooksPath,
      backupCreated: false,
      updated: false,
      preservedSiblingKeys: [],
      error: stageRes.error || 'Failed to stage agentBridge.js.',
    };
  }

  // Verify staged runner health via external Node >= 20 before registering in hooks.json
  try {
    const healthArgs = [stageRes.runnerPath, '--health'];
    if (options?.policyPath) {
      healthArgs.push('--policy', options.policyPath);
    }
    const probeOut = execFileSync(nodeRes.nodePath, healthArgs, {
      encoding: 'utf8',
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const probeJson = JSON.parse(probeOut) as { ok?: boolean; warnings?: string[] };
    if (!probeJson.ok) {
      return {
        success: false,
        hooksPath,
        backupCreated: false,
        updated: false,
        preservedSiblingKeys: [],
        error: `Staged agentBridge health probe failed: ${(probeJson.warnings || []).join('; ')}`,
      };
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      success: false,
      hooksPath,
      backupCreated: false,
      updated: false,
      preservedSiblingKeys: [],
      error: `Failed running agentBridge --health check: ${msg}`,
    };
  }

  // Build proposed leak-shield group while preserving every unrelated key & value untouched
  let hookEntry: AntigravityHookGroupEntry;
  try {
    hookEntry = buildLeakShieldHookConfig(
      nodeRes.nodePath,
      stageRes.runnerPath,
      platform,
      options?.policyPath
    );
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      success: false,
      hooksPath,
      backupCreated: false,
      updated: false,
      preservedSiblingKeys: [],
      error: `Refused unsafe hook command path: ${msg}`,
    };
  }

  const preservedSiblingKeys = Object.keys(currentRead.config).filter(
    (k) => k !== LEAK_SHIELD_HOOK_KEY
  );

  // Create .leakshield.bak ONLY before first modification; preserve original backup on repairs.
  let backupCreated = false;
  if (currentRead.exists && !fs.existsSync(backupPath)) {
    writeAtomicFile(backupPath, currentRead.rawText, 0o600);
    backupCreated = true;
  }

  const nextConfig: AntigravityHooksConfigMap = { ...currentRead.config };
  const prevSerialized = currentRead.exists
    ? JSON.stringify(currentRead.config[LEAK_SHIELD_HOOK_KEY])
    : undefined;
  nextConfig[LEAK_SHIELD_HOOK_KEY] = hookEntry;
  const nextText = `${JSON.stringify(nextConfig, null, 2)}\n`;
  const configChanged = prevSerialized !== JSON.stringify(hookEntry) || !currentRead.exists;

  if (configChanged) {
    // Final re-read guard immediately before atomic rename
    const latest = readHooksConfigFile(hooksPath);
    if (latest.fileHash !== currentRead.fileHash) {
      return {
        success: false,
        conflict: true,
        hooksPath,
        backupPath: fs.existsSync(backupPath) ? backupPath : undefined,
        backupCreated,
        updated: false,
        preservedSiblingKeys,
        error: 'Concurrent modification detected while updating hooks.json.',
      };
    }
    writeAtomicFile(hooksPath, nextText, 0o600);
  }

  return {
    success: true,
    hooksPath,
    backupPath: fs.existsSync(backupPath) ? backupPath : undefined,
    backupCreated,
    stagedBridgePath: stageRes.runnerPath,
    nodePath: nodeRes.nodePath,
    nodeVersion: nodeRes.version,
    updated: configChanged || stageRes.updated,
    preservedSiblingKeys,
  };
}

/**
 * Removes ONLY the `"leak-shield"` top-level entry from `hooks.json`, preserving every
 * unrelated hook entry and backup file untouched. Refuses malformed `hooks.json`.
 */
export function uninstallAntigravityHooks(options?: {
  hooksPath?: string;
  expectedHash?: string | null;
}): AntigravityUninstallResult {
  const hooksPath = getGlobalHooksPath(options?.hooksPath);
  const currentRead = readHooksConfigFile(hooksPath);

  if (!currentRead.valid) {
    return {
      success: false,
      hooksPath,
      removed: false,
      preservedSiblingKeys: [],
      error: currentRead.error || 'Malformed hooks.json; refusing modification.',
    };
  }

  if (!currentRead.exists) {
    return {
      success: true,
      hooksPath,
      removed: false,
      preservedSiblingKeys: [],
    };
  }

  if (options?.expectedHash !== undefined && currentRead.fileHash !== options.expectedHash) {
    return {
      success: false,
      conflict: true,
      hooksPath,
      removed: false,
      preservedSiblingKeys: Object.keys(currentRead.config).filter((k) => k !== LEAK_SHIELD_HOOK_KEY),
      error: 'Concurrent modification detected while uninstalling from hooks.json.',
    };
  }

  const preservedSiblingKeys = Object.keys(currentRead.config).filter(
    (k) => k !== LEAK_SHIELD_HOOK_KEY
  );

  if (!Object.prototype.hasOwnProperty.call(currentRead.config, LEAK_SHIELD_HOOK_KEY)) {
    return {
      success: true,
      hooksPath,
      removed: false,
      preservedSiblingKeys,
    };
  }

  const nextConfig: AntigravityHooksConfigMap = { ...currentRead.config };
  delete nextConfig[LEAK_SHIELD_HOOK_KEY];
  const nextText = `${JSON.stringify(nextConfig, null, 2)}\n`;
  writeAtomicFile(hooksPath, nextText, 0o600);

  return {
    success: true,
    hooksPath,
    removed: true,
    preservedSiblingKeys,
  };
}

function probePathCliCandidates(platform: NodeJS.Platform, env: NodeJS.ProcessEnv): string[] {
  const cmd = platform === 'win32' ? 'where.exe' : 'which';
  const target = platform === 'win32' ? 'agy.exe' : 'agy';
  try {
    const out = execFileSync(cmd, [target], {
      encoding: 'utf8',
      env,
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return out
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
  } catch {
    return [];
  }
}

/**
 * Discovers the Antigravity CLI (`agy`) using optional explicit path, PATH lookup,
 * and standard platform installation locations (`~/.local/bin/agy`, `/usr/local/bin/agy`, etc.).
 */
export function discoverAgyCli(options?: {
  explicitPath?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  probeVersion?: boolean;
}): AgyDiscoveryResult {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const homeDir = options?.homeDir ?? os.homedir();
  const shouldProbeVersion = options?.probeVersion ?? true;

  const rawCandidates: string[] = [];

  if (options?.explicitPath && options.explicitPath.trim().length > 0) {
    rawCandidates.push(options.explicitPath.trim());
  }

  rawCandidates.push(...probePathCliCandidates(platform, env));

  if (platform === 'win32') {
    const localAppData = env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local');
    const programFiles = env.ProgramFiles || 'C:\\Program Files';
    rawCandidates.push(
      path.join(homeDir, '.local', 'bin', 'agy.exe'),
      path.join(localAppData, 'Programs', 'Antigravity', 'agy.exe'),
      path.join(programFiles, 'Antigravity', 'agy.exe')
    );
  } else {
    rawCandidates.push(
      path.join(homeDir, '.local', 'bin', 'agy'),
      '/usr/local/bin/agy',
      '/opt/homebrew/bin/agy',
      '/usr/bin/agy'
    );
    if (platform === 'darwin') {
      rawCandidates.push('/Applications/Antigravity.app/Contents/Resources/app/bin/agy');
    }
  }

  const seen = new Set<string>();
  const checkedCandidates: string[] = [];

  for (const candidate of rawCandidates) {
    const resolved = path.resolve(candidate);
    if (seen.has(resolved)) {
      continue;
    }
    seen.add(resolved);
    checkedCandidates.push(resolved);

    if (!fs.existsSync(resolved)) {
      continue;
    }

    if (!shouldProbeVersion) {
      return {
        found: true,
        cliPath: resolved,
        checkedCandidates,
      };
    }

    try {
      const verOut = execFileSync(resolved, ['--version'], {
        encoding: 'utf8',
        env,
        timeout: 3000,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      return {
        found: true,
        cliPath: resolved,
        version: verOut.trim() || undefined,
        checkedCandidates,
      };
    } catch {
      // Candidate exists but failed --version probe; continue checking next
    }
  }

  return {
    found: false,
    checkedCandidates,
    error: 'Antigravity CLI (agy) was not found on PATH or standard install locations.',
  };
}

function normalizeCommandString(cmd: string): string {
  return cmd.trim().replace(/\s+/g, ' ');
}

/**
 * Strictly parses the JSON returned by `agy -p "/hooks" --output-format json`.
 */
export function parseAgyHooksOutput(
  rawStdout: string,
  expectedBridgePath?: string
): ParsedAgyHooksVerification {
  const checkedAt = new Date().toISOString();
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawStdout);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      verified: false,
      checkedAt,
      leakShieldPresent: false,
      leakShieldEnabled: false,
      eventsLoaded: [],
      loadedCommands: {},
      staleCommandMismatch: false,
      siblingPostToolUseHooks: [],
      rawParseFailed: true,
      error: `Invalid /hooks JSON output: ${msg}`,
    };
  }

  if (!isPlainRecord(parsed)) {
    return {
      verified: false,
      checkedAt,
      leakShieldPresent: false,
      leakShieldEnabled: false,
      eventsLoaded: [],
      loadedCommands: {},
      staleCommandMismatch: false,
      siblingPostToolUseHooks: [],
      rawParseFailed: true,
      error: 'Unexpected /hooks payload: expected JSON object.',
    };
  }

  const commandObj = parsed.command;
  if (
    parsed.status !== 'SUCCESS' ||
    !isPlainRecord(commandObj) ||
    commandObj.name !== 'hooks' ||
    !isPlainRecord(commandObj.data) ||
    !Array.isArray(commandObj.data.hooks)
  ) {
    return {
      verified: false,
      checkedAt,
      leakShieldPresent: false,
      leakShieldEnabled: false,
      eventsLoaded: [],
      loadedCommands: {},
      staleCommandMismatch: false,
      siblingPostToolUseHooks: [],
      rawParseFailed: true,
      error: 'Malformed /hooks response: missing status="SUCCESS" or command.data.hooks[].',
    };
  }

  const hooksArray = commandObj.data.hooks;
  let leakShieldIndex = -1;
  let leakShieldEntry: Record<string, unknown> | undefined;

  for (let i = 0; i < hooksArray.length; i++) {
    const item = hooksArray[i];
    if (isPlainRecord(item) && item.name === LEAK_SHIELD_HOOK_KEY) {
      leakShieldIndex = i;
      leakShieldEntry = item;
      break;
    }
  }

  const eventsLoaded: AntigravityHookEventName[] = [];
  const loadedCommands: Partial<Record<AntigravityHookEventName, string>> = {};
  let staleCommandMismatch = false;
  let leakShieldEnabled = false;

  if (leakShieldEntry) {
    leakShieldEnabled = leakShieldEntry.enabled === true;
    const actions = Array.isArray(leakShieldEntry.actions) ? leakShieldEntry.actions : [];
    for (const act of actions) {
      if (!isPlainRecord(act) || typeof act.event !== 'string') {
        continue;
      }
      if (
        act.event === 'PreInvocation' ||
        act.event === 'PreToolUse' ||
        act.event === 'PostToolUse'
      ) {
        if (!eventsLoaded.includes(act.event)) {
          eventsLoaded.push(act.event);
        }
        if (typeof act.command === 'string') {
          loadedCommands[act.event] = act.command;
          const normalizedCmd = normalizeCommandString(act.command).replace(/'\\''/g, "'");
          if (expectedBridgePath && !normalizedCmd.includes(expectedBridgePath)) {
            staleCommandMismatch = true;
          }
        }
      }
    }
  }

  const siblingPostToolUseHooks: SiblingPostToolUseHook[] = [];
  const loadedSourcesSet = new Set<string>();
  for (let i = 0; i < hooksArray.length; i++) {
    const item = hooksArray[i];
    if (!isPlainRecord(item) || typeof item.name !== 'string') {
      continue;
    }
    const enabled = item.enabled !== false;
    const sourceStr = typeof item.source === 'string' ? item.source : undefined;
    if (enabled && sourceStr) {
      loadedSourcesSet.add(path.resolve(sourceStr));
    }
    if (item.name === LEAK_SHIELD_HOOK_KEY) {
      continue;
    }
    const actions = Array.isArray(item.actions) ? item.actions : [];
    const hasPostTool = actions.some(
      (a) => isPlainRecord(a) && a.event === 'PostToolUse'
    );
    if (enabled && hasPostTool) {
      const scope = inferSourceScope(sourceStr);
      siblingPostToolUseHooks.push({
        name: item.name,
        source: sourceStr,
        enabled: true,
        position: leakShieldIndex === -1 ? 'unknown' : i < leakShieldIndex ? 'before' : 'after',
        scope,
      });
    }
  }

  return {
    verified: true,
    checkedAt,
    leakShieldPresent: Boolean(leakShieldEntry),
    leakShieldEnabled,
    eventsLoaded,
    loadedCommands,
    staleCommandMismatch,
    siblingPostToolUseHooks,
    loadedSources: Array.from(loadedSourcesSet),
  };
}

/**
 * Executes `agy -p "/hooks" --output-format json` asynchronously without blocking VS Code UI.
 */
export function verifyAntigravityHooksAsync(options?: {
  explicitCliPath?: string;
  workspaceRoot?: string;
  binDir?: string;
  timeoutMs?: number;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
}): Promise<ParsedAgyHooksVerification> {
  const cli = discoverAgyCli({
    explicitPath: options?.explicitCliPath,
    platform: options?.platform,
    env: options?.env,
  });

  if (!cli.found || !cli.cliPath) {
    return Promise.resolve({
      verified: false,
      checkedAt: new Date().toISOString(),
      leakShieldPresent: false,
      leakShieldEnabled: false,
      eventsLoaded: [],
      loadedCommands: {},
      staleCommandMismatch: false,
      siblingPostToolUseHooks: [],
      error: cli.error || 'Antigravity CLI (agy) not found.',
    });
  }

  const expectedBridgePath = path.join(getGlobalBinDir(options?.binDir), 'agentBridge.js');
  const timeoutMs = options?.timeoutMs ?? DEFAULT_AGY_VERIFY_TIMEOUT_MS;
  const cwd =
    options?.workspaceRoot && fs.existsSync(options.workspaceRoot)
      ? options.workspaceRoot
      : os.homedir();

  return new Promise((resolve) => {
    execFile(
      cli.cliPath!,
      ['-p', '/hooks', '--output-format', 'json'],
      {
        cwd,
        env: options?.env ?? process.env,
        timeout: timeoutMs,
        maxBuffer: 2 * 1024 * 1024,
      },
      (err, stdout) => {
        if (err) {
          const anyErr = err as NodeJS.ErrnoException & { killed?: boolean; signal?: string };
          const timedOut = Boolean(anyErr.killed || anyErr.code === 'ETIMEDOUT');
          resolve({
            verified: false,
            checkedAt: new Date().toISOString(),
            cliPath: cli.cliPath,
            cliVersion: cli.version,
            leakShieldPresent: false,
            leakShieldEnabled: false,
            eventsLoaded: [],
            loadedCommands: {},
            staleCommandMismatch: false,
            siblingPostToolUseHooks: [],
            timedOut,
            error: timedOut
              ? `Antigravity /hooks verification timed out after ${timeoutMs}ms.`
              : `Antigravity /hooks verification failed: ${err.message}`,
          });
          return;
        }

        const parsed = parseAgyHooksOutput(stdout, expectedBridgePath);
        parsed.cliPath = cli.cliPath;
        parsed.cliVersion = cli.version;
        resolve(parsed);
      }
    );
  });
}

/**
 * Computes accurate per-event policy behavior labels so PreInvocation `ask` (terminate),
 * PreToolUse `ask` (`force_ask` prompt), and PostToolUse `ask` (redact/withhold)
 * are never conflated into a single misleading "Ask Only" label.
 */
export function computePerEventBehavior(policy: LeakShieldPolicy): EventEffectiveBehavior[] {
  const events = policy.agentPolicy.events;

  const promptBehavior: EventEffectiveBehavior = {
    event: 'PreInvocation',
    configuredAction: events.prompt,
    effectiveSummary:
      events.prompt === 'allow'
        ? 'Allows prompts'
        : events.prompt === 'ask'
          ? 'Terminates prompt (no host approval dialog)'
          : 'Terminates prompt on finding',
    interactivePrompt: false,
  };

  const fileReadBehavior: EventEffectiveBehavior = {
    event: 'PreToolUse (fileRead)',
    configuredAction: events.fileRead,
    effectiveSummary:
      events.fileRead === 'allow'
        ? 'Allows configurable reads (symlinks still denied)'
        : events.fileRead === 'ask'
          ? 'Prompts user (force_ask)'
          : 'Denies sensitive reads',
    interactivePrompt: events.fileRead === 'ask',
  };

  const toolArgsBehavior: EventEffectiveBehavior = {
    event: 'PreToolUse (toolArgs)',
    configuredAction: events.toolArgs,
    effectiveSummary:
      events.toolArgs === 'allow'
        ? 'Allows tool arguments'
        : events.toolArgs === 'ask'
          ? 'Prompts user (force_ask)'
          : 'Denies secret tool arguments',
    interactivePrompt: events.toolArgs === 'ask',
  };

  const toolOutputBehavior: EventEffectiveBehavior = {
    event: 'PostToolUse',
    configuredAction: events.toolOutput,
    effectiveSummary:
      events.toolOutput === 'allow'
        ? 'Allows tool output'
        : events.toolOutput === 'ask'
          ? 'Redacts / withholds output (no host approval gate)'
          : 'Redacts / withholds output via overwriteResult',
    interactivePrompt: false,
  };

  return [promptBehavior, fileReadBehavior, toolArgsBehavior, toolOutputBehavior];
}

function isStagedRunnerHealthy(options: {
  binDir: string;
  bundledBridgePath?: string;
  bundledWorkerPath?: string;
}): { healthy: boolean; reason?: string } {
  const bridgePath = path.join(options.binDir, 'agentBridge.js');
  const workerPath = path.join(options.binDir, 'regexWorker.js');
  if (!fs.existsSync(bridgePath)) {
    return { healthy: false, reason: `Missing staged runner: ${bridgePath}` };
  }
  if (!fs.existsSync(workerPath)) {
    return { healthy: false, reason: `Missing companion static worker: ${workerPath}` };
  }

  const manifest = readRunnerManifest(options.binDir);
  const actualBridgeHash = sha256(fs.readFileSync(bridgePath, 'utf8'));
  const actualWorkerHash = sha256(fs.readFileSync(workerPath, 'utf8'));

  if (
    manifest.runners['agentBridge.js']?.sha256 &&
    manifest.runners['agentBridge.js'].sha256 !== actualBridgeHash
  ) {
    return { healthy: false, reason: 'Staged agentBridge.js checksum mismatch.' };
  }
  if (
    manifest.runners['regexWorker.js']?.sha256 &&
    manifest.runners['regexWorker.js'].sha256 !== actualWorkerHash
  ) {
    return { healthy: false, reason: 'Staged regexWorker.js checksum mismatch.' };
  }

  if (options.bundledBridgePath && fs.existsSync(options.bundledBridgePath)) {
    const bundledHash = sha256(fs.readFileSync(options.bundledBridgePath, 'utf8'));
    if (bundledHash !== actualBridgeHash) {
      return { healthy: false, reason: 'Staged agentBridge.js is stale compared to extension bundle.' };
    }
  }
  if (options.bundledWorkerPath && fs.existsSync(options.bundledWorkerPath)) {
    const bundledWorkerHash = sha256(fs.readFileSync(options.bundledWorkerPath, 'utf8'));
    if (bundledWorkerHash !== actualWorkerHash) {
      return { healthy: false, reason: 'Staged regexWorker.js is stale compared to extension bundle.' };
    }
  }

  return { healthy: true };
}

/**
 * Evaluates honest, surface-separated Antigravity protection status synchronously
 * using disk config, staged runner manifest/Node >=20 checks, policy validation,
 * and optional cached `/hooks` verification results.
 *
 * - Never infers `CLI Hooks Loaded / Verified` solely from writing `hooks.json`.
 * - Never certifies Antigravity Desktop from CLI `/hooks` verification.
 * - Flags `Output Redaction Ordering Unverified` whenever any enabled sibling PostToolUse hook exists.
 */
export function evaluateAntigravityHealth(options?: {
  hooksPath?: string;
  binDir?: string;
  policyPath?: string;
  policyLoad?: PolicyLoadResult;
  workspaceRoot?: string;
  bundledBridgePath?: string;
  bundledWorkerPath?: string;
  nodeOverridePath?: string;
  strictNodeOverride?: boolean;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  cachedVerification?: ParsedAgyHooksVerification;
  globalPluginsDir?: string;
  importManifestPath?: string;
  explicitCliPath?: string;
  pluginListOverride?: InstalledAgyPluginRecord[];
  cliListError?: string;
}): AntigravityProtectionHealth {
  const hooksPath = getGlobalHooksPath(options?.hooksPath);
  const binDir = getGlobalBinDir(options?.binDir);
  const stagedBridgePath = path.join(binDir, 'agentBridge.js');

  const hooksRead = readHooksConfigFile(hooksPath);
  const policyLoad = options?.policyLoad ?? new PolicyStore(options?.policyPath).load();
  const perEventBehavior = computePerEventBehavior(policyLoad.policy);
  const nodeRes = resolveBridgeNodeRuntime(options);

  const runnerCheck = isStagedRunnerHealthy({
    binDir,
    bundledBridgePath: options?.bundledBridgePath,
    bundledWorkerPath: options?.bundledWorkerPath,
  });

  const reasons: string[] = [];
  const warnings: string[] = [];

  if (!hooksRead.valid && hooksRead.error) {
    reasons.push(hooksRead.error);
  }
  if (!policyLoad.valid) {
    reasons.push(
      `Canonical policy invalid: ${policyLoad.errors[0] || 'validation error'}`
    );
  } else if (!policyLoad.policy.scanner.enabled) {
    reasons.push('Scanner is disabled in canonical policy (~/.leakshield/policy.json).');
  }
  if (!nodeRes.found) {
    reasons.push(nodeRes.reason || 'Node.js >= 20.0.0 runtime not found.');
  }
  if (!runnerCheck.healthy && runnerCheck.reason) {
    reasons.push(runnerCheck.reason);
  }

  const entry = hooksRead.valid ? hooksRead.config[LEAK_SHIELD_HOOK_KEY] : undefined;
  const configuredInHooksJson = Boolean(entry && isPlainRecord(entry));
  const configuredEnabled = Boolean(configuredInHooksJson && entry?.enabled !== false && entry?.disabled !== true);
  const diskCmds = getLeakShieldCommands(entry);
  const hasAllThreeEvents = Boolean(
    diskCmds.PreInvocation && diskCmds.PreToolUse && diskCmds.PostToolUse
  );

  if (configuredInHooksJson && !configuredEnabled) {
    reasons.push('The "leak-shield" entry in hooks.json is disabled.');
  } else if (configuredInHooksJson && !hasAllThreeEvents) {
    reasons.push('The "leak-shield" entry in hooks.json is missing required PreInvocation/PreToolUse/PostToolUse hooks.');
  }

  // Verify hook commands point at the current staged bridge (catch stale/wrong commands)
  if (configuredInHooksJson && hasAllThreeEvents) {
    const cmds = [diskCmds.PreInvocation!, diskCmds.PreToolUse!, diskCmds.PostToolUse!];
    if (cmds.some((c) => !c.replace(/'\\''/g, "'").includes(stagedBridgePath))) {
      reasons.push(`Configured hook commands in hooks.json do not point to staged "${stagedBridgePath}".`);
    }
  }

  const diskSiblings = hooksRead.valid
    ? collectDiskSiblingPostToolUseHooks(hooksRead.config, hooksPath, options?.workspaceRoot)
    : [];
  const cached = options?.cachedVerification;

  const discoveredCliPath =
    cached?.cliPath ??
    (options?.pluginListOverride || options?.cliListError
      ? undefined
      : discoverAgyCli({
          explicitPath: options?.explicitCliPath,
          platform: options?.platform,
          env: options?.env,
          probeVersion: false,
        }).cliPath);

  const pluginInspection = inspectInstalledPlugins({
    globalPluginsDir: options?.globalPluginsDir,
    importManifestPath: options?.importManifestPath,
    workspaceRoot: options?.workspaceRoot,
    cliPath: discoveredCliPath,
    env: options?.env,
    cachedVerification: cached,
    pluginListOverride: options?.pluginListOverride,
    cliListError: options?.cliListError,
  });

  const mergedSiblings = new Map<string, SiblingPostToolUseHook>();
  const makeMergeKey = (s: SiblingPostToolUseHook) => {
    const bareName = s.pluginName && s.name.startsWith(`${s.pluginName}:`)
      ? s.name.slice(s.pluginName.length + 1)
      : s.name;
    return `${s.source ? path.resolve(s.source) : ''}:${bareName}`;
  };

  for (const s of diskSiblings) {
    mergedSiblings.set(makeMergeKey(s), s);
  }
  for (const s of pluginInspection.siblings) {
    mergedSiblings.set(makeMergeKey(s), s);
  }
  if (cached?.verified) {
    for (const s of cached.siblingPostToolUseHooks) {
      const resolvedScope = inferSourceScope(
        s.source,
        hooksPath,
        options?.workspaceRoot,
        options?.globalPluginsDir
      );
      const key = makeMergeKey(s);
      const existing = mergedSiblings.get(key);
      mergedSiblings.set(key, {
        ...existing,
        ...s,
        scope: existing?.scope ?? (resolvedScope !== 'unknown' ? resolvedScope : s.scope),
      });
    }
  }
  const siblingPostToolUseHooks = Array.from(mergedSiblings.values());
  const outputRedactionOrderingUnverified =
    siblingPostToolUseHooks.length > 0 || pluginInspection.hasUnverifiedPluginState;

  const warningSegments: string[] = [];
  if (siblingPostToolUseHooks.length > 0) {
    const descList = siblingPostToolUseHooks
      .map((s) => {
        const meta: string[] = [];
        if (s.scope && s.scope !== 'unknown') meta.push(s.scope);
        if (s.schemaKind === 'portable-agent-plugins-1.1') meta.push('portable-1.1/additional_context');
        return meta.length > 0 ? `${s.name} [${meta.join(', ')}]` : s.name;
      })
      .join(', ');
    warningSegments.push(
      `enabled sibling PostToolUse hook(s) detected (${descList}). Antigravity applies the last PostToolUse overwriteResult or model-visible context update; redaction may be overridden.`
    );
  }
  if (pluginInspection.hasUnverifiedPluginState) {
    const unverifiedDesc = pluginInspection.summary.unverifiedPlugins
      .map((u) => `${u.name} (${u.scope}: ${u.reason})`)
      .join('; ');
    warningSegments.push(`plugin hook state or schema could not be verified (${unverifiedDesc}).`);
  }

  const orderingWarning = outputRedactionOrderingUnverified
    ? `Output Redaction Ordering Unverified: ${warningSegments.join(' ')}`
    : undefined;

  if (orderingWarning) {
    warnings.push(orderingWarning);
  }

  const localPrereqsHealthy =
    hooksRead.valid &&
    policyLoad.valid &&
    policyLoad.policy.scanner.enabled &&
    nodeRes.found &&
    runnerCheck.healthy &&
    configuredInHooksJson &&
    configuredEnabled &&
    hasAllThreeEvents &&
    reasons.length === 0;

  let cliState: AntigravityCliHealthState;
  let desktopState: AntigravityDesktopHealthState;
  let cliStatusLabel: string;
  let desktopStatusLabel: string;
  let verificationPending = false;
  let repairNeeded = false;

  if (!hooksRead.valid) {
    cliState = 'hook_missing_or_unhealthy';
    desktopState = 'hook_missing_or_unhealthy';
    cliStatusLabel = 'CLI Hooks: Hook Missing / Unhealthy (Malformed hooks.json)';
    desktopStatusLabel = 'Desktop Hooks: Hook Missing / Unhealthy';
    repairNeeded = true;
  } else if (!configuredInHooksJson) {
    cliState = 'not_configured';
    desktopState = 'not_configured';
    cliStatusLabel = 'CLI Hooks: Not Configured';
    desktopStatusLabel = 'Desktop Hooks: Not Configured';
  } else if (!localPrereqsHealthy) {
    cliState = 'hook_missing_or_unhealthy';
    desktopState = 'hook_missing_or_unhealthy';
    cliStatusLabel = 'CLI Hooks: Hook Missing / Unhealthy';
    desktopStatusLabel = 'Desktop Hooks: Hook Missing / Unhealthy';
    repairNeeded = true;
  } else {
    // Local files and Node >= 20 look healthy; Desktop remains independently unverified
    // regardless of CLI /hooks results.
    desktopState = 'configured_independently_unverified';
    desktopStatusLabel = 'Desktop Hooks: Configured / Independently Unverified';

    if (!cached) {
      cliState = 'configured_verification_pending';
      cliStatusLabel = 'CLI Hooks: Configured / Verification Pending';
      verificationPending = true;
    } else if (!cached.verified) {
      cliState = 'configured_verification_pending';
      cliStatusLabel = 'CLI Hooks: Configured / Verification Pending';
      verificationPending = true;
      if (cached.error) {
        warnings.push(cached.error);
      }
    } else if (
      !cached.leakShieldPresent ||
      !cached.leakShieldEnabled ||
      cached.staleCommandMismatch ||
      cached.eventsLoaded.length < 3
    ) {
      cliState = 'hook_missing_or_unhealthy';
      cliStatusLabel = 'CLI Hooks: Hook Missing / Unhealthy';
      repairNeeded = true;
      if (!cached.leakShieldPresent) {
        reasons.push('agy /hooks did not report "leak-shield" among loaded hooks.');
      } else if (!cached.leakShieldEnabled) {
        reasons.push('agy /hooks reported "leak-shield" as disabled.');
      } else if (cached.staleCommandMismatch) {
        reasons.push('agy /hooks reported a stale or mismatched "leak-shield" command.');
      } else if (cached.eventsLoaded.length < 3) {
        reasons.push(
          `agy /hooks only loaded events [${cached.eventsLoaded.join(', ')}] (expected PreInvocation, PreToolUse, PostToolUse).`
        );
      }
    } else if (outputRedactionOrderingUnverified) {
      cliState = 'output_redaction_ordering_unverified';
      cliStatusLabel = 'CLI Hooks: Loaded (Output Redaction Ordering Unverified)';
    } else {
      cliState = 'cli_hooks_loaded_verified';
      cliStatusLabel = 'CLI Hooks: Loaded / Verified';
    }
  }

  return {
    cliState,
    desktopState,
    cliStatusLabel,
    desktopStatusLabel,
    outputRedactionOrderingUnverified,
    orderingWarning,
    repairNeeded,
    configuredInHooksJson,
    hooksJsonValid: hooksRead.valid,
    hooksJsonPath: hooksPath,
    runnerHealthy: runnerCheck.healthy,
    nodeCompatible: nodeRes.found,
    policyValid: policyLoad.valid,
    verificationCached: Boolean(cached),
    verificationPending,
    perEventBehavior,
    siblingPostToolUseHooks,
    pluginInspection: pluginInspection.summary,
    reasons,
    warnings,
  };
}

function inferSourceScope(
  sourcePath?: string,
  hooksPath?: string,
  workspaceRoot?: string,
  customGlobalPluginsDir?: string
): SiblingHookScope {
  if (!sourcePath) {
    return 'unknown';
  }
  const resolved = path.resolve(sourcePath);
  const globalHooks = path.resolve(hooksPath || getGlobalHooksPath());
  if (resolved === globalHooks) {
    return 'global';
  }
  const globalPluginsDir = path.resolve(getGlobalPluginsDir(customGlobalPluginsDir));
  if (resolved.startsWith(globalPluginsDir + path.sep)) {
    return 'global-plugin';
  }
  if (workspaceRoot) {
    const wsHooks = path.resolve(getWorkspaceHooksPath(workspaceRoot));
    if (resolved === wsHooks) {
      return 'workspace';
    }
    const wsPluginsDir = path.resolve(getWorkspacePluginsDir(workspaceRoot));
    if (resolved.startsWith(wsPluginsDir + path.sep)) {
      return 'workspace-plugin';
    }
  }
  // Heuristic fallback when `/hooks` source string is provided without workspaceRoot arg
  const normalized = resolved.replace(/\\/g, '/');
  if (normalized.includes('/.agents/plugins/')) {
    return 'workspace-plugin';
  }
  if (normalized.includes('/.gemini/config/plugins/')) {
    return 'global-plugin';
  }
  if (normalized.endsWith('/.agents/hooks.json')) {
    return 'workspace';
  }
  if (normalized.endsWith('/.gemini/config/hooks.json')) {
    return 'global';
  }
  return 'unknown';
}
