import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  InstalledAgyPluginRecord,
  ParsedAgyHooksVerification,
  PluginHookSchemaKind,
  PluginHookScope,
  PluginInspectionSummary,
  SiblingPostToolUseHook,
} from '../types';

export interface PluginInspectorOptions {
  globalPluginsDir?: string;
  importManifestPath?: string;
  workspaceRoot?: string;
  cliPath?: string;
  env?: NodeJS.ProcessEnv;
  cachedVerification?: ParsedAgyHooksVerification;
  pluginListOverride?: InstalledAgyPluginRecord[];
  cliListError?: string;
}

export interface PluginInspectionResult {
  siblings: SiblingPostToolUseHook[];
  summary: PluginInspectionSummary;
  hasUnverifiedPluginState: boolean;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function safeParseJsonObject(raw: string): { ok: boolean; value?: Record<string, unknown>; error?: string } {
  if (raw.trim().length === 0) {
    return { ok: false, error: 'JSON file is empty.' };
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
    return { ok: false, error: msg };
  }
  if (!isPlainRecord(parsed)) {
    return { ok: false, error: 'Root value must be a JSON object.' };
  }
  return { ok: true, value: parsed };
}

export function getGlobalPluginsDir(customDir?: string): string {
  if (customDir && customDir.trim().length > 0) {
    return path.resolve(customDir.trim());
  }
  const envOverride = process.env.LEAK_SHIELD_AGY_PLUGINS_DIR;
  if (envOverride && envOverride.trim().length > 0) {
    return path.resolve(envOverride.trim());
  }
  return path.join(os.homedir(), '.gemini', 'config', 'plugins');
}

export function getImportManifestPath(customPath?: string): string {
  if (customPath && customPath.trim().length > 0) {
    return path.resolve(customPath.trim());
  }
  const envOverride = process.env.LEAK_SHIELD_AGY_IMPORT_MANIFEST_PATH;
  if (envOverride && envOverride.trim().length > 0) {
    return path.resolve(envOverride.trim());
  }
  return path.join(os.homedir(), '.gemini', 'config', 'import_manifest.json');
}

export function getWorkspacePluginsDir(workspaceRoot: string): string {
  return path.join(workspaceRoot, '.agents', 'plugins');
}

/**
 * Reads `~/.gemini/config/import_manifest.json` if present to cross-check global plugin
 * enablement metadata when CLI discovery is unavailable.
 */
function readImportManifestStates(manifestPath: string): {
  valid: boolean;
  enabledByName: Map<string, boolean>;
  error?: string;
} {
  const enabledByName = new Map<string, boolean>();
  if (!fs.existsSync(manifestPath)) {
    return { valid: true, enabledByName };
  }

  try {
    const raw = fs.readFileSync(manifestPath, 'utf8');
    const parsed = JSON.parse(raw, (key, val) => {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        return undefined;
      }
      return val;
    }) as unknown;

    if (!isPlainRecord(parsed)) {
      return {
        valid: false,
        enabledByName,
        error: 'import_manifest.json root must be an object.',
      };
    }

    const pluginLists = [parsed.plugins, parsed.installedPlugins, parsed.entries];
    for (const list of pluginLists) {
      if (!Array.isArray(list)) {
        continue;
      }
      for (const entry of list) {
        if (!isPlainRecord(entry) || typeof entry.name !== 'string') {
          continue;
        }
        if (typeof entry.enabled === 'boolean') {
          enabledByName.set(entry.name, entry.enabled);
        } else if (entry.disabled === true) {
          enabledByName.set(entry.name, false);
        }
      }
    }

    return { valid: true, enabledByName };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      enabledByName,
      error: `Failed to parse import_manifest.json: ${msg}`,
    };
  }
}

/**
 * Queries `agy plugin list --json` (fast local CLI command requiring no auth) to obtain
 * authoritative enablement state for globally installed Antigravity plugins.
 */
export function queryCliPluginList(options?: {
  cliPath?: string;
  env?: NodeJS.ProcessEnv;
  pluginListOverride?: InstalledAgyPluginRecord[];
  cliListError?: string;
}): {
  available: boolean;
  plugins: InstalledAgyPluginRecord[];
  error?: string;
} {
  if (options?.cliListError) {
    return { available: false, plugins: [], error: options.cliListError };
  }
  if (options?.pluginListOverride) {
    return { available: true, plugins: options.pluginListOverride };
  }
  if (!options?.cliPath) {
    return { available: false, plugins: [] };
  }

  try {
    const stdout = execFileSync(options.cliPath, ['plugin', 'list', '--json'], {
      encoding: 'utf8',
      env: options.env ?? process.env,
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const parsed = JSON.parse(stdout) as unknown;
    if (!Array.isArray(parsed)) {
      return {
        available: false,
        plugins: [],
        error: 'agy plugin list --json did not return an array.',
      };
    }
    const plugins: InstalledAgyPluginRecord[] = [];
    for (const item of parsed) {
      if (!isPlainRecord(item) || typeof item.name !== 'string' || typeof item.path !== 'string') {
        continue;
      }
      plugins.push({
        name: item.name,
        enabled: typeof item.enabled === 'boolean' ? item.enabled : undefined,
        version: typeof item.version === 'string' ? item.version : undefined,
        source: typeof item.source === 'string' ? item.source : undefined,
        path: item.path,
        hooks: Array.isArray(item.hooks)
          ? item.hooks.filter((h): h is string => typeof h === 'string')
          : undefined,
      });
    }
    return { available: true, plugins };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      available: false,
      plugins: [],
      error: `Failed to execute agy plugin list --json: ${msg}`,
    };
  }
}

interface ManifestMeta {
  found: boolean;
  valid: boolean;
  name?: string;
  enabled?: boolean;
  schemaUrl?: string;
  error?: string;
}

function readPluginManifestMeta(pluginDir: string, fallbackName: string): ManifestMeta {
  const candidates = [
    path.join(pluginDir, 'plugin.json'),
    path.join(pluginDir, '.antigravity-plugin', 'plugin.json'),
    path.join(pluginDir, '.gemini-plugin', 'plugin.json'),
  ];

  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) {
      continue;
    }
    try {
      const parsed = safeParseJsonObject(fs.readFileSync(candidate, 'utf8'));
      if (!parsed.ok || !parsed.value) {
        return {
          found: true,
          valid: false,
          error: `Malformed plugin manifest (${path.basename(candidate)}): ${parsed.error}`,
        };
      }
      const obj = parsed.value;
      const enabled =
        typeof obj.enabled === 'boolean'
          ? obj.enabled
          : obj.disabled === true
            ? false
            : undefined;
      return {
        found: true,
        valid: true,
        name: typeof obj.name === 'string' && obj.name.trim() ? obj.name.trim() : fallbackName,
        enabled,
        schemaUrl: typeof obj.$schema === 'string' ? obj.$schema.trim() : undefined,
      };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        found: true,
        valid: false,
        error: `Failed reading plugin manifest (${candidate}): ${msg}`,
      };
    }
  }

  return { found: false, valid: true, name: fallbackName };
}

function classifyPluginHooksSchema(
  manifestSchema?: string,
  hooksSchema?: string,
  hooksObj?: Record<string, unknown>
): PluginHookSchemaKind {
  const isPortableUrl = (url: string) => /agent-?plugins\.org|agent-?plugins/i.test(url);
  const isNativeUrl = (url: string) => /antigravity\.google/i.test(url);

  if (hooksSchema) {
    if (isPortableUrl(hooksSchema)) {
      return /1\.1/i.test(hooksSchema) || !/\/\d+\.\d+/i.test(hooksSchema)
        ? 'portable-agent-plugins-1.1'
        : 'unrecognized';
    }
    if (isNativeUrl(hooksSchema)) {
      return 'native-antigravity';
    }
    return 'unrecognized';
  }

  if (manifestSchema) {
    if (isPortableUrl(manifestSchema)) {
      return /1\.1/i.test(manifestSchema) || !/\/\d+\.\d+/i.test(manifestSchema)
        ? 'portable-agent-plugins-1.1'
        : 'unrecognized';
    }
    if (!isNativeUrl(manifestSchema)) {
      return 'unrecognized';
    }
  }

  // Without explicit $schema, check if top-level looks like unsupported flat event arrays
  if (hooksObj) {
    const keys = Object.keys(hooksObj).filter((k) => k !== '$schema');
    if (keys.some((k) => k === 'PostToolUse' || k === 'PreToolUse' || k === 'PreInvocation')) {
      return 'unrecognized';
    }
  }

  return 'native-antigravity';
}

interface HookParseResult {
  schemaKind: PluginHookSchemaKind;
  valid: boolean;
  siblings: SiblingPostToolUseHook[];
  disabledHookGroupsExcluded: string[];
  notes: string[];
  unverifiedReason?: string;
}

/**
 * Parser 1: Native Antigravity plugin `hooks.json` parser.
 * Expects top-level named hook groups `{ "<groupName>": { enabled?, PreToolUse?, PostToolUse? } }`
 * with native matcher objects `{ matcher, hooks: [...] }`.
 */
export function parseNativePluginHooks(
  pluginName: string,
  hooksFilePath: string,
  hooksObj: Record<string, unknown>,
  scope: PluginHookScope
): HookParseResult {
  const siblings: SiblingPostToolUseHook[] = [];
  const disabledHookGroupsExcluded: string[] = [];

  for (const groupName of Object.keys(hooksObj)) {
    if (groupName === '$schema') {
      continue;
    }
    const groupVal = hooksObj[groupName];
    if (!isPlainRecord(groupVal)) {
      return {
        schemaKind: 'unrecognized',
        valid: false,
        siblings: [],
        disabledHookGroupsExcluded: [],
        notes: [],
        unverifiedReason: `Plugin "${pluginName}" has non-object top-level hook group "${groupName}" in native hooks.json.`,
      };
    }

    if (groupVal.enabled === false || groupVal.disabled === true) {
      disabledHookGroupsExcluded.push(`${pluginName}:${groupName}`);
      continue;
    }

    if (groupVal.PostToolUse === undefined) {
      continue;
    }

    if (!Array.isArray(groupVal.PostToolUse)) {
      return {
        schemaKind: 'unrecognized',
        valid: false,
        siblings: [],
        disabledHookGroupsExcluded: [],
        notes: [],
        unverifiedReason: `Plugin "${pluginName}" hook group "${groupName}" defines non-array PostToolUse.`,
      };
    }

    let hasEnabledHandler = false;
    let groupWasExplicitlyDisabled = false;

    for (const matcherEntry of groupVal.PostToolUse) {
      if (!isPlainRecord(matcherEntry)) {
        continue;
      }
      if (matcherEntry.enabled === false || matcherEntry.disabled === true) {
        groupWasExplicitlyDisabled = true;
        continue;
      }
      if (!Array.isArray(matcherEntry.hooks)) {
        return {
          schemaKind: 'unrecognized',
          valid: false,
          siblings: [],
          disabledHookGroupsExcluded: [],
          notes: [],
          unverifiedReason: `Plugin "${pluginName}" native PostToolUse entry is missing nested matcher "hooks" array.`,
        };
      }
      for (const h of matcherEntry.hooks) {
        if (!isPlainRecord(h)) {
          continue;
        }
        if (h.enabled === false || h.disabled === true) {
          groupWasExplicitlyDisabled = true;
          continue;
        }
        hasEnabledHandler = true;
      }
    }

    if (hasEnabledHandler) {
      siblings.push({
        name: `${pluginName}:${groupName}`,
        pluginName,
        source: hooksFilePath,
        enabled: true,
        position: 'unknown',
        scope,
        schemaKind: 'native-antigravity',
        outputCapability: 'overwriteResult',
      });
    } else if (groupWasExplicitlyDisabled) {
      disabledHookGroupsExcluded.push(`${pluginName}:${groupName}`);
    }
  }

  return {
    schemaKind: 'native-antigravity',
    valid: true,
    siblings,
    disabledHookGroupsExcluded,
    notes: [],
  };
}

/**
 * Parser 2: Portable Agent Plugins 1.1.0 `hooks.json` parser.
 * Expects root `{ $schema?, hooks: { <event_name>: [...] } }` with snake_case or event-keyed
 * handler arrays, where `PostToolUse` documents `additional_context` (model-visible context injection)
 * rather than native `overwriteResult`. Never applies native group/matcher requirements.
 */
export function parsePortableAgentPluginHooks(
  pluginName: string,
  hooksFilePath: string,
  hooksObj: Record<string, unknown>,
  scope: PluginHookScope
): HookParseResult {
  const siblings: SiblingPostToolUseHook[] = [];
  const disabledHookGroupsExcluded: string[] = [];
  const notes: string[] = [];

  if (!isPlainRecord(hooksObj.hooks)) {
    return {
      schemaKind: 'unrecognized',
      valid: false,
      siblings: [],
      disabledHookGroupsExcluded: [],
      notes: [],
      unverifiedReason: `Portable Agent Plugins 1.1.0 hooks.json in "${pluginName}" must define a root "hooks" event map.`,
    };
  }

  const eventsMap = hooksObj.hooks;
  for (const eventKey of Object.keys(eventsMap)) {
    const normalizedKey = eventKey.toLowerCase();
    if (
      normalizedKey !== 'post_tool_use' &&
      normalizedKey !== 'posttooluse' &&
      normalizedKey !== 'post_tool_execution'
    ) {
      continue;
    }

    const entries = eventsMap[eventKey];
    if (!Array.isArray(entries)) {
      return {
        schemaKind: 'unrecognized',
        valid: false,
        siblings: [],
        disabledHookGroupsExcluded: [],
        notes: [],
        unverifiedReason: `Portable Agent Plugins 1.1.0 event "${eventKey}" in "${pluginName}" must be an array.`,
      };
    }

    let hasEnabledHandler = false;
    let sawDisabled = false;

    for (const item of entries) {
      if (!isPlainRecord(item)) {
        continue;
      }
      if (item.enabled === false || item.disabled === true) {
        sawDisabled = true;
        continue;
      }
      // Portable event handlers can be direct handler objects or nested matcher handler lists
      if (Array.isArray(item.hooks)) {
        for (const nested of item.hooks) {
          if (isPlainRecord(nested)) {
            if (nested.enabled === false || nested.disabled === true) {
              sawDisabled = true;
            } else {
              hasEnabledHandler = true;
            }
          }
        }
      } else {
        hasEnabledHandler = true;
      }
    }

    if (hasEnabledHandler) {
      siblings.push({
        name: `${pluginName}:${eventKey}`,
        pluginName,
        source: hooksFilePath,
        enabled: true,
        position: 'unknown',
        scope,
        schemaKind: 'portable-agent-plugins-1.1',
        outputCapability: 'additional_context',
      });
      notes.push(
        `Plugin "${pluginName}" uses Portable Agent Plugins 1.1.0 PostToolUse ("${eventKey}", supports additional_context rather than overwriteResult; App v2.39+ documented, CLI v1.5.31 behavior unverified without live /hooks confirmation).`
      );
    } else if (sawDisabled) {
      disabledHookGroupsExcluded.push(`${pluginName}:${eventKey}`);
    }
  }

  return {
    schemaKind: 'portable-agent-plugins-1.1',
    valid: true,
    siblings,
    disabledHookGroupsExcluded,
    notes,
  };
}

function inspectPluginDirectory(
  pluginDir: string,
  pluginName: string,
  scope: PluginHookScope,
  activeState: boolean | undefined,
  activeStateReason?: string
): {
  siblings: SiblingPostToolUseHook[];
  disabledPluginExcluded?: string;
  disabledHookGroupsExcluded: string[];
  unverifiedPlugin?: { name: string; scope: PluginHookScope; reason: string };
  informationalNotes: string[];
} {
  const informationalNotes: string[] = [];
  const disabledHookGroupsExcluded: string[] = [];

  if (activeState === false) {
    return {
      siblings: [],
      disabledPluginExcluded: pluginName,
      disabledHookGroupsExcluded,
      informationalNotes,
    };
  }

  const manifest = readPluginManifestMeta(pluginDir, pluginName);
  if (!manifest.valid) {
    return {
      siblings: [],
      disabledHookGroupsExcluded,
      unverifiedPlugin: {
        name: pluginName,
        scope,
        reason: manifest.error || 'Malformed plugin manifest.',
      },
      informationalNotes,
    };
  }

  if (manifest.enabled === false) {
    return {
      siblings: [],
      disabledPluginExcluded: manifest.name || pluginName,
      disabledHookGroupsExcluded,
      informationalNotes,
    };
  }

  const effectiveName = manifest.name || pluginName;
  const rootHooksPath = path.join(pluginDir, 'hooks.json');
  const legacyHooksPath = path.join(pluginDir, 'hooks', 'hooks.json');

  if (!fs.existsSync(rootHooksPath)) {
    if (fs.existsSync(legacyHooksPath)) {
      informationalNotes.push(
        `Plugin "${effectiveName}" (${scope}) has legacy hooks/hooks.json without root hooks.json; ignored by Antigravity and excluded from PostToolUse ordering.`
      );
    }
    return {
      siblings: [],
      disabledHookGroupsExcluded,
      informationalNotes,
    };
  }

  if (fs.existsSync(legacyHooksPath)) {
    informationalNotes.push(
      `Plugin "${effectiveName}" (${scope}) also contains legacy hooks/hooks.json; ignored by Antigravity in favor of root hooks.json.`
    );
  }

  // Root hooks.json exists: parse it using schema inspection
  let parsedHooks: { ok: boolean; value?: Record<string, unknown>; error?: string };
  try {
    parsedHooks = safeParseJsonObject(fs.readFileSync(rootHooksPath, 'utf8'));
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    parsedHooks = { ok: false, error: msg };
  }

  if (!parsedHooks.ok || !parsedHooks.value) {
    return {
      siblings: [],
      disabledHookGroupsExcluded,
      unverifiedPlugin: {
        name: effectiveName,
        scope,
        reason: `Malformed plugin hooks.json: ${parsedHooks.error}`,
      },
      informationalNotes,
    };
  }

  const hooksSchema =
    typeof parsedHooks.value.$schema === 'string' ? parsedHooks.value.$schema.trim() : undefined;
  const schemaKind = classifyPluginHooksSchema(manifest.schemaUrl, hooksSchema, parsedHooks.value);

  if (schemaKind === 'unrecognized' || schemaKind === 'malformed') {
    return {
      siblings: [],
      disabledHookGroupsExcluded,
      unverifiedPlugin: {
        name: effectiveName,
        scope,
        reason: `Unsupported or unrecognized plugin hook schema in "${effectiveName}" (${hooksSchema || manifest.schemaUrl || 'unknown structure'}).`,
      },
      informationalNotes,
    };
  }

  const parseRes =
    schemaKind === 'portable-agent-plugins-1.1'
      ? parsePortableAgentPluginHooks(effectiveName, rootHooksPath, parsedHooks.value, scope)
      : parseNativePluginHooks(effectiveName, rootHooksPath, parsedHooks.value, scope);

  informationalNotes.push(...parseRes.notes);
  disabledHookGroupsExcluded.push(...parseRes.disabledHookGroupsExcluded);

  if (!parseRes.valid) {
    return {
      siblings: [],
      disabledHookGroupsExcluded,
      unverifiedPlugin: {
        name: effectiveName,
        scope,
        reason: parseRes.unverifiedReason || `Unrecognized hooks schema in "${effectiveName}".`,
      },
      informationalNotes,
    };
  }

  // If plugin active/disabled state could not be determined from host evidence, never assume
  // harmless or active solely from directory existence: flag unverified + include parsed risks.
  if (activeState === undefined) {
    return {
      siblings: parseRes.siblings,
      disabledHookGroupsExcluded,
      unverifiedPlugin: {
        name: effectiveName,
        scope,
        reason:
          activeStateReason ||
          `Plugin "${effectiveName}" (${scope}) defines root hooks.json, but its active enabled state could not be verified.`,
      },
      informationalNotes,
    };
  }

  return {
    siblings: parseRes.siblings,
    disabledHookGroupsExcluded,
    informationalNotes,
  };
}

function listSubdirs(dirPath: string): Array<{ name: string; fullPath: string }> {
  if (!fs.existsSync(dirPath)) {
    return [];
  }
  try {
    return fs
      .readdirSync(dirPath, { withFileTypes: true })
      .filter((d) => d.isDirectory() || d.isSymbolicLink())
      .map((d) => ({ name: d.name, fullPath: path.join(dirPath, d.name) }));
  } catch {
    return [];
  }
}

/**
 * Inspects global plugins (`~/.gemini/config/plugins/`) and workspace plugins
 * (`<workspaceRoot>/.agents/plugins/`), separating native Antigravity vs Portable
 * Agent Plugins 1.1.0 schemas, excluding disabled plugins/handlers and legacy `hooks/hooks.json`,
 * and flagging any unverified active state or unrecognized schema conservatively.
 */
export function inspectInstalledPlugins(options?: PluginInspectorOptions): PluginInspectionResult {
  const globalPluginsDir = getGlobalPluginsDir(options?.globalPluginsDir);
  const manifestPath = getImportManifestPath(options?.importManifestPath);

  const cliQuery = queryCliPluginList({
    cliPath: options?.cliPath,
    env: options?.env,
    pluginListOverride: options?.pluginListOverride,
    cliListError: options?.cliListError,
  });
  const importManifest = readImportManifestStates(manifestPath);

  const cliMap = new Map<string, InstalledAgyPluginRecord>();
  for (const p of cliQuery.plugins) {
    cliMap.set(p.name, p);
    cliMap.set(path.resolve(p.path), p);
  }

  const siblings: SiblingPostToolUseHook[] = [];
  const disabledPluginsExcluded: string[] = [];
  const disabledHookGroupsExcluded: string[] = [];
  const unverifiedPlugins: Array<{
    name: string;
    scope: 'global-plugin' | 'workspace-plugin';
    reason: string;
  }> = [];
  const informationalNotes: string[] = [];

  // 1. Global plugins
  const globalCandidates = new Map<string, string>();
  for (const sub of listSubdirs(globalPluginsDir)) {
    globalCandidates.set(path.resolve(sub.fullPath), sub.name);
  }
  for (const p of cliQuery.plugins) {
    globalCandidates.set(path.resolve(p.path), p.name);
  }

  let globalPluginsChecked = 0;
  for (const [resolvedPath, dirName] of globalCandidates.entries()) {
    globalPluginsChecked++;
    const cliRec = cliMap.get(resolvedPath) || cliMap.get(dirName);
    let activeState: boolean | undefined = cliRec?.enabled;
    let stateReason: string | undefined;

    if (activeState === undefined && importManifest.valid && importManifest.enabledByName.has(dirName)) {
      activeState = importManifest.enabledByName.get(dirName);
    }

    if (activeState === undefined) {
      if (!importManifest.valid) {
        stateReason = importManifest.error;
      } else if (cliQuery.error) {
        stateReason = cliQuery.error;
      } else if (!cliQuery.available) {
        stateReason =
          'Global plugin directory present on disk, but active status could not be verified (agy CLI plugin list unavailable).';
      }
    }

    const res = inspectPluginDirectory(
      resolvedPath,
      cliRec?.name || dirName,
      'global-plugin',
      activeState,
      stateReason
    );
    siblings.push(...res.siblings);
    if (res.disabledPluginExcluded) {
      disabledPluginsExcluded.push(res.disabledPluginExcluded);
    }
    disabledHookGroupsExcluded.push(...res.disabledHookGroupsExcluded);
    if (res.unverifiedPlugin) {
      unverifiedPlugins.push(res.unverifiedPlugin);
    }
    informationalNotes.push(...res.informationalNotes);
  }

  // 2. Workspace plugins (<workspaceRoot>/.agents/plugins/)
  // NOTE: `agy plugin list --json` lists global plugins only; workspace plugin loading must
  // be confirmed via live `/hooks` evidence rather than inferred solely from folder existence.
  let workspacePluginsChecked = 0;
  if (options?.workspaceRoot) {
    const wsPluginsDir = getWorkspacePluginsDir(options.workspaceRoot);
    const verifiedSources = new Set<string>(
      (options.cachedVerification?.verified ? options.cachedVerification.loadedSources || [] : []).map(
        (s) => path.resolve(s)
      )
    );
    if (options.cachedVerification?.verified) {
      for (const s of options.cachedVerification.siblingPostToolUseHooks) {
        if (s.source) {
          verifiedSources.add(path.resolve(s.source));
        }
      }
    }

    for (const sub of listSubdirs(wsPluginsDir)) {
      workspacePluginsChecked++;
      const rootHooksPath = path.resolve(sub.fullPath, 'hooks.json');
      let wsActiveState: boolean | undefined;
      let wsReason: string | undefined;

      if (options.cachedVerification?.verified) {
        if (verifiedSources.has(rootHooksPath)) {
          wsActiveState = true;
        } else {
          // Schema may be valid on disk (e.g. portable App v2.39+ format), yet CLI /hooks did
          // not load it; record note & exclude CLI active-state claim without asserting Desktop.
          wsActiveState = false;
          if (fs.existsSync(rootHooksPath)) {
            informationalNotes.push(
              `Workspace plugin "${sub.name}" defines hooks.json on disk, but was not loaded by CLI /hooks (Desktop App behavior remains independently unverified).`
            );
          }
        }
      } else {
        wsActiveState = undefined;
        wsReason = `Workspace plugin "${sub.name}" defines root hooks.json, but active CLI state requires /hooks verification (never inferred from directory presence).`;
      }

      const res = inspectPluginDirectory(
        sub.fullPath,
        sub.name,
        'workspace-plugin',
        wsActiveState,
        wsReason
      );
      siblings.push(...res.siblings);
      if (res.disabledPluginExcluded) {
        disabledPluginsExcluded.push(res.disabledPluginExcluded);
      }
      disabledHookGroupsExcluded.push(...res.disabledHookGroupsExcluded);
      if (res.unverifiedPlugin) {
        unverifiedPlugins.push(res.unverifiedPlugin);
      }
      informationalNotes.push(...res.informationalNotes);
    }
  }

  return {
    siblings,
    summary: {
      globalPluginsChecked,
      workspacePluginsChecked,
      enabledPluginPostToolUseCount: siblings.length,
      disabledPluginsExcluded,
      disabledHookGroupsExcluded,
      unverifiedPlugins,
      informationalNotes,
    },
    hasUnverifiedPluginState: unverifiedPlugins.length > 0,
  };
}
