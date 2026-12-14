import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { resolveNodeRuntime } from '../runtime/nodeResolver';
import {
  formatPosixSingleQuotedPath,
  getGlobalBinDir,
  stageGlobalRunner,
} from '../runtime/runnerInstaller';

export const BEGIN_MARKER = '# BEGIN LEAK SHIELD PRE-COMMIT HOOK';
export const END_MARKER = '# END LEAK SHIELD PRE-COMMIT HOOK';
const LEGACY_LOCAL_RUNNER_NAME = 'leak-shield-runner.js';

export interface GitProtectionInstallOptions {
  binDir?: string;
  nodePath?: string;
  version?: string;
  minNodeMajor?: number;
}

/**
 * Generates the POSIX-compatible pre-commit hook block pointing to the staged global runner
 * (`~/.leakshield/bin/hookRunner.js`) and a verified external Node binary.
 * Never swallows missing-runner states silently: emits a clear unverified warning on stderr.
 */
export function buildGitHookBlock(nodePath: string, stagedRunnerPath: string): string {
  const quotedNode = formatPosixSingleQuotedPath(nodePath);
  const quotedRunner = formatPosixSingleQuotedPath(stagedRunnerPath);

  return `${BEGIN_MARKER}
# Managed automatically by Leak Shield. Do not edit this block manually.
LEAK_SHIELD_NODE=${quotedNode}
LEAK_SHIELD_RUNNER=${quotedRunner}
if [ ! -f "$LEAK_SHIELD_NODE" ] && ! command -v "$LEAK_SHIELD_NODE" >/dev/null 2>&1; then
  LEAK_SHIELD_NODE="node"
fi
if [ ! -f "$LEAK_SHIELD_RUNNER" ]; then
  echo "Leak Shield warning: staged hook runner not found at $LEAK_SHIELD_RUNNER. Pre-commit scan unverified." >&2
elif ! command -v "$LEAK_SHIELD_NODE" >/dev/null 2>&1 && [ ! -f "$LEAK_SHIELD_NODE" ]; then
  echo "Leak Shield warning: usable Node.js runtime not found. Pre-commit scan unverified." >&2
else
  "$LEAK_SHIELD_NODE" "$LEAK_SHIELD_RUNNER"
  LEAK_SHIELD_EXIT=$?
  if [ $LEAK_SHIELD_EXIT -ne 0 ]; then
    exit $LEAK_SHIELD_EXIT
  fi
fi
${END_MARKER}`;
}

function extractRunnerPathFromHook(hookContent: string): string | undefined {
  const match = hookContent.match(/LEAK_SHIELD_RUNNER=(?:'([^']+)'|"([^"]+)")/);
  if (!match) {
    return undefined;
  }
  return match[1] || match[2];
}

function removeLegacyLocalRunner(hooksDir: string): void {
  const legacyPath = path.join(hooksDir, LEGACY_LOCAL_RUNNER_NAME);
  if (fs.existsSync(legacyPath)) {
    try {
      fs.unlinkSync(legacyPath);
    } catch {
      // Ignore cleanup failures
    }
  }
}

/**
 * Safely resolves the active Git hooks directory for a workspace.
 * Resolves core.hooksPath and validates safety boundaries.
 */
export function resolveGitHooksDirectory(
  workspaceRoot: string
): { success: boolean; hooksDir?: string; reason?: string } {
  if (!workspaceRoot || !fs.existsSync(workspaceRoot)) {
    return { success: false, reason: 'Workspace root does not exist.' };
  }

  // 1. Verify workspace is a git repository
  try {
    execFileSync('git', ['rev-parse', '--git-dir'], {
      cwd: workspaceRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return { success: false, reason: 'The current workspace is not a Git repository.' };
  }

  // 2. Resolve hooks directory via git rev-parse --git-path hooks
  let rawHooksPath = '';
  try {
    rawHooksPath = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], {
      cwd: workspaceRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return { success: false, reason: 'Could not resolve Git hooks directory.' };
  }

  const resolvedHooksDir = path.isAbsolute(rawHooksPath)
    ? path.resolve(rawHooksPath)
    : path.resolve(workspaceRoot, rawHooksPath);

  // 3. Safety Boundary Check: Check if core.hooksPath points outside repo
  try {
    const customHooksPath = execFileSync('git', ['config', '--get', 'core.hooksPath'], {
      cwd: workspaceRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();

    if (customHooksPath) {
      const resolvedCustom = path.isAbsolute(customHooksPath)
        ? path.resolve(customHooksPath)
        : path.resolve(workspaceRoot, customHooksPath);

      const rel = path.relative(path.resolve(workspaceRoot), resolvedCustom);
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        return {
          success: false,
          reason: `Git core.hooksPath is configured outside the repository ("${customHooksPath}"). Leak Shield will not modify external hooks.`,
        };
      }
    }
  } catch {
    // core.hooksPath is not set, standard repository hooks dir is used
  }

  return { success: true, hooksDir: resolvedHooksDir };
}

/**
 * Checks whether Leak Shield Git pre-commit protection is currently installed and active
 * (with its referenced runner script present).
 */
export function isGitProtectionEnabled(
  workspaceRoot: string,
  options?: { binDir?: string }
): boolean {
  const resolution = resolveGitHooksDirectory(workspaceRoot);
  if (!resolution.success || !resolution.hooksDir) {
    return false;
  }

  const preCommitPath = path.join(resolution.hooksDir, 'pre-commit');
  if (!fs.existsSync(preCommitPath)) {
    return false;
  }

  try {
    const content = fs.readFileSync(preCommitPath, 'utf8');
    if (!content.includes(BEGIN_MARKER) || !content.includes(END_MARKER)) {
      return false;
    }

    const referencedRunner = extractRunnerPathFromHook(content);
    if (referencedRunner) {
      if (referencedRunner.includes('$(dirname "$0")')) {
        return fs.existsSync(path.join(resolution.hooksDir, LEGACY_LOCAL_RUNNER_NAME));
      }
      return fs.existsSync(path.resolve(referencedRunner));
    }

    // Fallback check against staged global runner
    const defaultGlobalRunner = path.join(getGlobalBinDir(options?.binDir), 'hookRunner.js');
    return (
      fs.existsSync(defaultGlobalRunner) ||
      fs.existsSync(path.join(resolution.hooksDir, LEGACY_LOCAL_RUNNER_NAME))
    );
  } catch {
    return false;
  }
}

/**
 * Enables Git pre-commit protection by staging/updating the stable global runner in
 * `~/.leakshield/bin/hookRunner.js`, adding the delimited hook block to `pre-commit`,
 * and cleaning up any obsolete repo-local `.git/hooks/leak-shield-runner.js` copy.
 */
export function enableGitProtection(
  workspaceRoot: string,
  runnerSourceCodeOrPath: string,
  options?: GitProtectionInstallOptions
): { success: boolean; message: string; stagedRunnerPath?: string } {
  const resolution = resolveGitHooksDirectory(workspaceRoot);
  if (!resolution.success || !resolution.hooksDir) {
    return { success: false, message: resolution.reason || 'Could not resolve Git hooks directory.' };
  }

  const hooksDir = resolution.hooksDir;
  if (!fs.existsSync(hooksDir)) {
    try {
      fs.mkdirSync(hooksDir, { recursive: true });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, message: `Could not create hooks directory: ${msg}` };
    }
  }

  // 1. Resolve external Node runtime (>= 16 for Git hook runner)
  let resolvedNode = options?.nodePath;
  let resolvedNodeVersion: string | undefined;
  if (!resolvedNode) {
    const nodeRes = resolveNodeRuntime({ minMajor: options?.minNodeMajor ?? 16 });
    if (nodeRes.found && nodeRes.nodePath) {
      resolvedNode = nodeRes.nodePath;
      resolvedNodeVersion = nodeRes.version;
    } else {
      resolvedNode = 'node';
    }
  }

  // 2. Stage / update stable global runner (~/.leakshield/bin/hookRunner.js)
  const stageRes = stageGlobalRunner('hookRunner.js', runnerSourceCodeOrPath, {
    binDir: options?.binDir,
    version: options?.version,
    nodePath: resolvedNode,
    nodeVersion: resolvedNodeVersion,
  });

  if (!stageRes.success) {
    return {
      success: false,
      message: stageRes.error || 'Failed to stage global hook runner.',
    };
  }

  const hookBlock = buildGitHookBlock(resolvedNode, stageRes.runnerPath);
  const preCommitPath = path.join(hooksDir, 'pre-commit');

  // 3. Configure pre-commit hook file safely
  try {
    if (!fs.existsSync(preCommitPath)) {
      const newHookContent = `#!/bin/sh\n\n${hookBlock}\n`;
      fs.writeFileSync(preCommitPath, newHookContent, { mode: 0o755 });
    } else {
      const existingBuffer = fs.readFileSync(preCommitPath);

      // Check if file is binary (null byte heuristic)
      for (let i = 0; i < Math.min(existingBuffer.length, 512); i++) {
        if (existingBuffer[i] === 0) {
          return {
            success: false,
            message: 'Existing pre-commit hook appears to be a binary executable. Cannot safely coexist.',
          };
        }
      }

      const existingContent = existingBuffer.toString('utf8');
      const stat = fs.statSync(preCommitPath);
      const mode = (stat.mode | 0o755) & 0o777;

      if (existingContent.includes(BEGIN_MARKER) && existingContent.includes(END_MARKER)) {
        // Update existing Leak Shield section in-place using function replacement to avoid `$` pattern issues
        const regex = new RegExp(`${BEGIN_MARKER}[\\s\\S]*?${END_MARKER}`, 'g');
        const updated = existingContent.replace(regex, () => hookBlock);
        fs.writeFileSync(preCommitPath, updated, { mode });
      } else {
        let updated: string;
        const shebangMatch = existingContent.match(/^#!.*\r?\n/);
        if (shebangMatch) {
          const shebang = shebangMatch[0];
          const rest = existingContent.substring(shebang.length);
          updated = `${shebang}\n${hookBlock}\n\n${rest}`;
        } else {
          updated = `#!/bin/sh\n\n${hookBlock}\n\n${existingContent}`;
        }
        fs.writeFileSync(preCommitPath, updated, { mode });
      }
    }

    // 4. Remove any obsolete repo-local runner copy so pre-commit only invokes the staged global runner
    removeLegacyLocalRunner(hooksDir);

    return {
      success: true,
      message: 'Leak Shield Git pre-commit protection enabled successfully.',
      stagedRunnerPath: stageRes.runnerPath,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { success: false, message: `Failed to configure pre-commit hook: ${msg}` };
  }
}

/**
 * Upgrades an existing Leak Shield pre-commit hook in-place (for example migrating from
 * legacy local `.git/hooks/leak-shield-runner.js` to `~/.leakshield/bin/hookRunner.js`)
 * while preserving all unrelated hook logic.
 */
export function syncExistingGitHookIfEnabled(
  workspaceRoot: string,
  runnerSourceCodeOrPath: string,
  options?: GitProtectionInstallOptions
): { synced: boolean; upgradedFromLegacy: boolean } {
  const resolution = resolveGitHooksDirectory(workspaceRoot);
  if (!resolution.success || !resolution.hooksDir) {
    return { synced: false, upgradedFromLegacy: false };
  }

  const preCommitPath = path.join(resolution.hooksDir, 'pre-commit');
  if (!fs.existsSync(preCommitPath)) {
    return { synced: false, upgradedFromLegacy: false };
  }

  try {
    const content = fs.readFileSync(preCommitPath, 'utf8');
    if (!content.includes(BEGIN_MARKER) || !content.includes(END_MARKER)) {
      return { synced: false, upgradedFromLegacy: false };
    }

    const hadLegacyRef =
      content.includes(LEGACY_LOCAL_RUNNER_NAME) ||
      fs.existsSync(path.join(resolution.hooksDir, LEGACY_LOCAL_RUNNER_NAME));

    const res = enableGitProtection(workspaceRoot, runnerSourceCodeOrPath, options);
    return {
      synced: res.success,
      upgradedFromLegacy: res.success && hadLegacyRef,
    };
  } catch {
    return { synced: false, upgradedFromLegacy: false };
  }
}

/**
 * Disables Git pre-commit protection by removing the Leak Shield block from pre-commit
 * and cleaning any obsolete repo-local runner copy. Preserves any unrelated hook logic
 * and leaves the shared global `~/.leakshield/bin/hookRunner.js` intact for other repos.
 */
export function disableGitProtection(
  workspaceRoot: string
): { success: boolean; message: string } {
  const resolution = resolveGitHooksDirectory(workspaceRoot);
  if (!resolution.success || !resolution.hooksDir) {
    return { success: false, message: resolution.reason || 'Could not resolve Git hooks directory.' };
  }

  const hooksDir = resolution.hooksDir;
  const preCommitPath = path.join(hooksDir, 'pre-commit');

  // Remove obsolete repo-local runner script if present
  removeLegacyLocalRunner(hooksDir);

  // Clean pre-commit hook file
  if (fs.existsSync(preCommitPath)) {
    try {
      const content = fs.readFileSync(preCommitPath, 'utf8');
      if (content.includes(BEGIN_MARKER)) {
        const regex = new RegExp(`\\r?\\n?${BEGIN_MARKER}[\\s\\S]*?${END_MARKER}\\r?\\n?`, 'g');
        const remaining = content.replace(regex, '').trim();

        if (
          !remaining ||
          remaining === '#!/bin/sh' ||
          remaining === '#!/bin/bash' ||
          remaining === '#!/usr/bin/env sh' ||
          remaining === '#!/usr/bin/env bash'
        ) {
          fs.unlinkSync(preCommitPath);
        } else {
          const stat = fs.statSync(preCommitPath);
          fs.writeFileSync(preCommitPath, `${remaining}\n`, { mode: stat.mode });
        }
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, message: `Could not clean pre-commit hook: ${msg}` };
    }
  }

  return { success: true, message: 'Leak Shield Git pre-commit protection disabled.' };
}

export interface GitActivationState {
  isGitRepo: boolean;
  isEnabled: boolean;
  isPromptDismissed: boolean;
  globalAutoEnable: boolean;
}

export type GitActivationAction = 'auto_enable' | 'prompt' | 'none';

/**
 * Determines the appropriate activation action when a repository is opened.
 */
export function determineGitActivationAction(state: GitActivationState): GitActivationAction {
  if (!state.isGitRepo) {
    return 'none';
  }
  if (state.globalAutoEnable) {
    return 'auto_enable';
  }
  if (state.isEnabled || state.isPromptDismissed) {
    return 'none';
  }
  return 'prompt';
}
