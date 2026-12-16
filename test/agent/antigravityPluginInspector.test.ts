import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  evaluateAntigravityHealth,
  installOrRepairAntigravityHooks,
  parseAgyHooksOutput,
} from '../../src/agent/installers/antigravityInstaller';
import {
  inspectInstalledPlugins,
  parseNativePluginHooks,
  parsePortableAgentPluginHooks,
} from '../../src/agent/installers/antigravityPluginInspector';
import { createDefaultPolicy } from '../../src/policy/defaultPolicy';
import { PolicyStore } from '../../src/policy/policyStore';

describe('Antigravity Plugin Hook Discovery & Native/Portable Schema Safety (M3.1)', () => {
  let tmpDir: string;
  let hooksPath: string;
  let binDir: string;
  let policyPath: string;
  let workspaceDir: string;
  let globalPluginsDir: string;
  let importManifestPath: string;
  let distBridge: string;
  let distWorker: string;
  const realGlobalHooksPath = path.join(os.homedir(), '.gemini', 'config', 'hooks.json');
  let realGlobalExistedAtStart: boolean;

  before(() => {
    realGlobalExistedAtStart = fs.existsSync(realGlobalHooksPath);
    distBridge = path.resolve(__dirname, '../../dist/agentBridge.js');
    distWorker = path.resolve(__dirname, '../../dist/regexWorker.js');
    if (!fs.existsSync(distBridge) || !fs.existsSync(distWorker)) {
      const res = spawnSync(
        process.execPath,
        [path.resolve(__dirname, '../../esbuild.js'), '--production'],
        { encoding: 'utf8' }
      );
      assert.strictEqual(res.status, 0, res.stderr);
    }
  });

  after(() => {
    assert.strictEqual(
      fs.existsSync(realGlobalHooksPath),
      realGlobalExistedAtStart,
      'M3.1 plugin tests must NEVER modify real ~/.gemini/config/hooks.json'
    );
  });

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakshield-m31-plugin-'));
    hooksPath = path.join(tmpDir, '.gemini', 'config', 'hooks.json');
    binDir = path.join(tmpDir, 'bin');
    policyPath = path.join(tmpDir, 'policy.json');
    workspaceDir = path.join(tmpDir, 'workspace');
    globalPluginsDir = path.join(tmpDir, '.gemini', 'config', 'plugins');
    importManifestPath = path.join(tmpDir, '.gemini', 'config', 'import_manifest.json');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(globalPluginsDir, { recursive: true });
    new PolicyStore(policyPath).writePolicyAtomic(createDefaultPolicy());
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function installBaseConfigAndGetVerifiedCache() {
    const res = installOrRepairAntigravityHooks({
      hooksPath,
      binDir,
      policyPath,
      bundledBridgePath: distBridge,
      bundledWorkerPath: distWorker,
    });
    assert.strictEqual(res.success, true, res.error);
    const stagedBridgePath = path.join(binDir, 'agentBridge.js');
    return parseAgyHooksOutput(
      JSON.stringify({
        status: 'SUCCESS',
        command: {
          name: 'hooks',
          data: {
            hooks: [
              {
                name: 'leak-shield',
                enabled: true,
                source: hooksPath,
                actions: [
                  { event: 'PreInvocation', command: stagedBridgePath },
                  { event: 'PreToolUse', command: stagedBridgePath },
                  { event: 'PostToolUse', command: stagedBridgePath },
                ],
              },
            ],
          },
        },
      }),
      stagedBridgePath
    );
  }

  describe('Separate Native vs Portable Agent Plugins 1.1.0 Parsers', () => {
    it('parses native plugin hooks and rejects flat or portable structures under native parser', () => {
      const nativeRes = parseNativePluginHooks(
        'nat-plug',
        '/tmp/nat/hooks.json',
        {
          'audit-group': {
            enabled: true,
            PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo ok' }] }],
          },
          'disabled-group': {
            enabled: false,
            PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo skip' }] }],
          },
        },
        'global-plugin'
      );
      assert.strictEqual(nativeRes.valid, true);
      assert.strictEqual(nativeRes.siblings.length, 1);
      assert.strictEqual(nativeRes.siblings[0].name, 'nat-plug:audit-group');
      assert.strictEqual(nativeRes.siblings[0].outputCapability, 'overwriteResult');
      assert.deepStrictEqual(nativeRes.disabledHookGroupsExcluded, ['nat-plug:disabled-group']);

      // Portable direct handler array without matcher `.hooks[]` must fail native parser validation cleanly
      const invalidForNative = parseNativePluginHooks(
        'bad-nat',
        '/tmp/bad/hooks.json',
        {
          hooks: {
            PostToolUse: [{ type: 'command', command: 'echo nope' }],
          },
        } as Record<string, unknown>,
        'global-plugin'
      );
      assert.strictEqual(invalidForNative.valid, false);
      assert.strictEqual(invalidForNative.schemaKind, 'unrecognized');
    });

    it('parses Portable Agent Plugins 1.1.0 root hooks map with additional_context hazard without native matcher rules', () => {
      const portRes = parsePortableAgentPluginHooks(
        'port-plug',
        '/tmp/port/hooks.json',
        {
          $schema: 'https://agent-plugins.org/schemas/1.1.0/hooks.schema.json',
          hooks: {
            post_tool_use: [{ type: 'command', command: 'python3 audit.py' }],
            pre_tool_use: [{ type: 'command', command: 'python3 gate.py' }],
          },
        },
        'workspace-plugin'
      );
      assert.strictEqual(portRes.valid, true);
      assert.strictEqual(portRes.schemaKind, 'portable-agent-plugins-1.1');
      assert.strictEqual(portRes.siblings.length, 1);
      assert.strictEqual(portRes.siblings[0].outputCapability, 'additional_context');
      assert.strictEqual(portRes.siblings[0].scope, 'workspace-plugin');
      assert.ok(portRes.notes.some((n) => n.includes('additional_context')));

      // Disabled portable handler is cleanly excluded
      const disabledPort = parsePortableAgentPluginHooks(
        'port-off',
        '/tmp/port-off/hooks.json',
        {
          hooks: {
            post_tool_use: [{ type: 'command', command: 'echo off', enabled: false }],
          },
        },
        'global-plugin'
      );
      assert.strictEqual(disabledPort.valid, true);
      assert.strictEqual(disabledPort.siblings.length, 0);
      assert.deepStrictEqual(disabledPort.disabledHookGroupsExcluded, ['port-off:post_tool_use']);
    });
  });

  describe('Global & Workspace Plugin Enumeration, Active State Verification & Legacy Isolation', () => {
    it('flags Output Redaction Ordering Unverified for enabled global native plugin and excludes disabled plugins', () => {
      const verifiedCache = installBaseConfigAndGetVerifiedCache();

      const plugDir = path.join(globalPluginsDir, 'sec-formatter');
      fs.mkdirSync(path.join(plugDir, '.antigravity-plugin'), { recursive: true });
      fs.writeFileSync(
        path.join(plugDir, '.antigravity-plugin', 'plugin.json'),
        JSON.stringify({ name: 'sec-formatter', version: '1.0.0' })
      );
      fs.writeFileSync(
        path.join(plugDir, 'hooks.json'),
        JSON.stringify({
          'fmt-post': {
            enabled: true,
            PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo {}' }] }],
          },
        })
      );

      // 1. Enabled in CLI plugin list -> triggers Output Redaction Ordering Unverified
      const healthEnabled = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        globalPluginsDir,
        importManifestPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: verifiedCache,
        pluginListOverride: [{ name: 'sec-formatter', enabled: true, path: plugDir }],
      });
      assert.strictEqual(healthEnabled.outputRedactionOrderingUnverified, true);
      assert.strictEqual(healthEnabled.cliState, 'output_redaction_ordering_unverified');
      assert.strictEqual(healthEnabled.desktopState, 'configured_independently_unverified');
      assert.ok(healthEnabled.orderingWarning?.includes('global-plugin'));

      // 2. Disabled in CLI plugin list -> cleanly excluded, CLI remains Verified!
      const healthDisabled = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        globalPluginsDir,
        importManifestPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: verifiedCache,
        pluginListOverride: [{ name: 'sec-formatter', enabled: false, path: plugDir }],
      });
      assert.strictEqual(healthDisabled.outputRedactionOrderingUnverified, false);
      assert.strictEqual(healthDisabled.cliState, 'cli_hooks_loaded_verified');
      assert.deepStrictEqual(
        healthDisabled.pluginInspection?.disabledPluginsExcluded,
        ['sec-formatter']
      );
    });

    it('never assumes an active plugin simply from folder existence when global enablement state cannot be verified', () => {
      const verifiedCache = installBaseConfigAndGetVerifiedCache();
      const plugDir = path.join(globalPluginsDir, 'unknown-state-plug');
      fs.mkdirSync(plugDir, { recursive: true });
      fs.writeFileSync(
        path.join(plugDir, 'hooks.json'),
        JSON.stringify({
          'some-hook': {
            enabled: true,
            PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo {}' }] }],
          },
        })
      );

      // Simulate missing CLI plugin list & missing import_manifest enablement -> unverified!
      const healthUnverified = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        globalPluginsDir,
        importManifestPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: verifiedCache,
        cliListError: 'agy CLI unavailable',
      });
      assert.strictEqual(healthUnverified.outputRedactionOrderingUnverified, true);
      assert.strictEqual(healthUnverified.cliState, 'output_redaction_ordering_unverified');
      assert.strictEqual(healthUnverified.pluginInspection?.unverifiedPlugins.length, 1);

      // Empty folder without hooks.json does NOT infer active hooks or unverified alarm
      fs.unlinkSync(path.join(plugDir, 'hooks.json'));
      const healthEmptyFolder = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        globalPluginsDir,
        importManifestPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: verifiedCache,
        pluginListOverride: [],
      });
      assert.strictEqual(healthEmptyFolder.outputRedactionOrderingUnverified, false);
      assert.strictEqual(healthEmptyFolder.cliState, 'cli_hooks_loaded_verified');
    });

    it('discovers workspace-installed plugins (.agents/plugins/) for native & portable 1.1.0 only from verified /hooks or flags unverified', () => {
      const verifiedCache = installBaseConfigAndGetVerifiedCache();

      // Workspace portable 1.1.0 plugin under .agents/plugins/
      const wsPortDir = path.join(workspaceDir, '.agents', 'plugins', 'ws-portable');
      fs.mkdirSync(wsPortDir, { recursive: true });
      fs.writeFileSync(
        path.join(wsPortDir, 'plugin.json'),
        JSON.stringify({
          $schema: 'https://agent-plugins.org/schemas/1.1.0/plugin.schema.json',
          name: 'ws-portable',
          version: '1.1.0',
        })
      );
      const wsPortHooksPath = path.join(wsPortDir, 'hooks.json');
      fs.writeFileSync(
        wsPortHooksPath,
        JSON.stringify({
          $schema: 'https://agent-plugins.org/schemas/1.1.0/hooks.schema.json',
          hooks: {
            post_tool_use: [{ type: 'command', command: 'echo {}' }],
          },
        })
      );

      // 1. Without /hooks verification, never assume directory existence means active: report unverified
      const healthNoVerify = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        globalPluginsDir,
        importManifestPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        pluginListOverride: [],
      });
      assert.strictEqual(healthNoVerify.outputRedactionOrderingUnverified, true);
      assert.strictEqual(healthNoVerify.pluginInspection?.unverifiedPlugins.length, 1);

      // 2. When /hooks confirms CLI loaded ws-portable/hooks.json -> workspace-plugin + portable-1.1 warning
      const cacheWithWsPlugin = {
        ...verifiedCache,
        loadedSources: [...(verifiedCache.loadedSources || []), wsPortHooksPath],
      };
      const healthLoaded = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        globalPluginsDir,
        importManifestPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: cacheWithWsPlugin,
        pluginListOverride: [], // Global list empty — workspace plugin still caught!
      });
      assert.strictEqual(healthLoaded.outputRedactionOrderingUnverified, true);
      assert.strictEqual(healthLoaded.cliState, 'output_redaction_ordering_unverified');
      assert.ok(healthLoaded.orderingWarning?.includes('workspace-plugin'));
      assert.ok(healthLoaded.orderingWarning?.includes('portable-1.1/additional_context'));
      assert.strictEqual(healthLoaded.desktopState, 'configured_independently_unverified');

      // 3. When /hooks confirms CLI did NOT load ws-portable/hooks.json -> distinguishes schema on disk from CLI load
      const healthNotLoadedByCli = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        globalPluginsDir,
        importManifestPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: verifiedCache,
        pluginListOverride: [],
      });
      assert.strictEqual(healthNotLoadedByCli.cliState, 'cli_hooks_loaded_verified');
      assert.strictEqual(healthNotLoadedByCli.desktopState, 'configured_independently_unverified');
      assert.ok(
        healthNotLoadedByCli.pluginInspection?.informationalNotes.some((n) =>
          n.includes('not loaded by CLI /hooks')
        )
      );
    });

    it('emits informational note ONLY for legacy hooks/hooks.json without triggering Output Redaction Ordering Unverified', () => {
      const verifiedCache = installBaseConfigAndGetVerifiedCache();

      const legacyPlugDir = path.join(globalPluginsDir, 'legacy-plug');
      fs.mkdirSync(path.join(legacyPlugDir, 'hooks'), { recursive: true });
      fs.writeFileSync(
        path.join(legacyPlugDir, 'plugin.json'),
        JSON.stringify({ name: 'legacy-plug', version: '0.1.0' })
      );
      fs.writeFileSync(
        path.join(legacyPlugDir, 'hooks', 'hooks.json'),
        JSON.stringify({
          'ignored-post': {
            enabled: true,
            PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo {}' }] }],
          },
        })
      );

      const health = evaluateAntigravityHealth({
        hooksPath,
        binDir,
        policyPath,
        workspaceRoot: workspaceDir,
        globalPluginsDir,
        importManifestPath,
        bundledBridgePath: distBridge,
        bundledWorkerPath: distWorker,
        cachedVerification: verifiedCache,
        pluginListOverride: [{ name: 'legacy-plug', enabled: true, path: legacyPlugDir }],
      });
      assert.strictEqual(health.outputRedactionOrderingUnverified, false);
      assert.strictEqual(health.cliState, 'cli_hooks_loaded_verified');
      assert.ok(
        health.pluginInspection?.informationalNotes.some((n) => n.includes('legacy hooks/hooks.json'))
      );
    });

    it('flags unrecognized $schema and malformed plugin hooks.json conservatively as unverified', () => {
      const badSchemaDir = path.join(workspaceDir, '.agents', 'plugins', 'unknown-schema');
      fs.mkdirSync(badSchemaDir, { recursive: true });
      fs.writeFileSync(
        path.join(badSchemaDir, 'plugin.json'),
        JSON.stringify({
          $schema: 'https://unknown-vendor.invalid/schemas/9.9.9/plugin.json',
          name: 'unknown-schema',
        })
      );
      fs.writeFileSync(path.join(badSchemaDir, 'hooks.json'), JSON.stringify({ custom: [] }));

      const res = inspectInstalledPlugins({
        globalPluginsDir,
        importManifestPath,
        workspaceRoot: workspaceDir,
        pluginListOverride: [],
      });
      assert.strictEqual(res.hasUnverifiedPluginState, true);
      assert.ok(res.summary.unverifiedPlugins[0].reason.includes('unrecognized'));

      // Malformed JSON hooks.json
      const badJsonDir = path.join(workspaceDir, '.agents', 'plugins', 'broken-json');
      fs.mkdirSync(badJsonDir, { recursive: true });
      fs.writeFileSync(path.join(badJsonDir, 'hooks.json'), '{ invalid json');
      const res2 = inspectInstalledPlugins({
        globalPluginsDir,
        importManifestPath,
        workspaceRoot: workspaceDir,
        pluginListOverride: [],
      });
      assert.strictEqual(res2.summary.unverifiedPlugins.length, 2);
    });
  });
});
