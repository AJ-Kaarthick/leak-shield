import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';

export const BEGIN_MARKER = '# BEGIN LEAK SHIELD PRE-COMMIT HOOK';
export const END_MARKER = '# END LEAK SHIELD PRE-COMMIT HOOK';

export const HOOK_BLOCK = `${BEGIN_MARKER}
# Managed automatically by Leak Shield. Do not edit this block manually.
LEAK_SHIELD_RUNNER="$(dirname "$0")/leak-shield-runner.js"
if [ -f "$LEAK_SHIELD_RUNNER" ] && command -v node >/dev/null 2>&1; then
  node "$LEAK_SHIELD_RUNNER"
  LEAK_SHIELD_EXIT=$?
  if [ $LEAK_SHIELD_EXIT -ne 0 ]; then
    exit $LEAK_SHIELD_EXIT
  fi
fi
${END_MARKER}`;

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
 * Checks whether Leak Shield Git pre-commit protection is currently installed and active.
 */
export function isGitProtectionEnabled(workspaceRoot: string): boolean {
  const resolution = resolveGitHooksDirectory(workspaceRoot);
  if (!resolution.success || !resolution.hooksDir) {
    return false;
  }

  const preCommitPath = path.join(resolution.hooksDir, 'pre-commit');
  const runnerPath = path.join(resolution.hooksDir, 'leak-shield-runner.js');

  if (!fs.existsSync(preCommitPath) || !fs.existsSync(runnerPath)) {
    return false;
  }

  try {
    const content = fs.readFileSync(preCommitPath, 'utf8');
    return content.includes(BEGIN_MARKER) && content.includes(END_MARKER);
  } catch {
    return false;
  }
}

/**
 * Enables Git pre-commit protection by installing leak-shield-runner.js and adding the
 * delimited hook block to pre-commit. Preserves all existing hook commands and permissions.
 */
export function enableGitProtection(
  workspaceRoot: string,
  runnerSourceCodeOrPath: string
): { success: boolean; message: string } {
  const resolution = resolveGitHooksDirectory(workspaceRoot);
  if (!resolution.success || !resolution.hooksDir) {
    return { success: false, message: resolution.reason || 'Could not resolve Git hooks directory.' };
  }

  const hooksDir = resolution.hooksDir;
  if (!fs.existsSync(hooksDir)) {
    try {
      fs.mkdirSync(hooksDir, { recursive: true });
    } catch (err: any) {
      return { success: false, message: `Could not create hooks directory: ${err?.message || err}` };
    }
  }

  const preCommitPath = path.join(hooksDir, 'pre-commit');
  const runnerPath = path.join(hooksDir, 'leak-shield-runner.js');

  // 1. Install / update leak-shield-runner.js
  try {
    let runnerContent: string;
    if (fs.existsSync(runnerSourceCodeOrPath)) {
      runnerContent = fs.readFileSync(runnerSourceCodeOrPath, 'utf8');
    } else {
      runnerContent = runnerSourceCodeOrPath;
    }

    fs.writeFileSync(runnerPath, runnerContent, { mode: 0o755 });
  } catch (err: any) {
    return { success: false, message: `Failed to install runner script: ${err?.message || err}` };
  }

  // 2. Configure pre-commit hook file safely
  try {
    if (!fs.existsSync(preCommitPath)) {
      // Fresh pre-commit hook
      const newHookContent = `#!/bin/sh\n\n${HOOK_BLOCK}\n`;
      fs.writeFileSync(preCommitPath, newHookContent, { mode: 0o755 });
    } else {
      // Existing pre-commit hook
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
        // Update existing Leak Shield section in-place
        const regex = new RegExp(`${BEGIN_MARKER}[\\s\\S]*?${END_MARKER}`, 'g');
        const updated = existingContent.replace(regex, HOOK_BLOCK);
        fs.writeFileSync(preCommitPath, updated, { mode });
      } else {
        // Insert Leak Shield block after shebang if present, otherwise prepend
        let updated: string;
        const shebangMatch = existingContent.match(/^#!.*\r?\n/);
        if (shebangMatch) {
          const shebang = shebangMatch[0];
          const rest = existingContent.substring(shebang.length);
          updated = `${shebang}\n${HOOK_BLOCK}\n\n${rest}`;
        } else {
          updated = `#!/bin/sh\n\n${HOOK_BLOCK}\n\n${existingContent}`;
        }
        fs.writeFileSync(preCommitPath, updated, { mode });
      }
    }

    return { success: true, message: 'Leak Shield Git pre-commit protection enabled successfully.' };
  } catch (err: any) {
    return { success: false, message: `Failed to configure pre-commit hook: ${err?.message || err}` };
  }
}

/**
 * Disables Git pre-commit protection by removing the Leak Shield block from pre-commit
 * and deleting leak-shield-runner.js. Preserves any unrelated hook logic.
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
  const runnerPath = path.join(hooksDir, 'leak-shield-runner.js');

  // Remove runner script
  if (fs.existsSync(runnerPath)) {
    try {
      fs.unlinkSync(runnerPath);
    } catch {
      // Ignore if already deleted
    }
  }

  // Clean pre-commit hook file
  if (fs.existsSync(preCommitPath)) {
    try {
      const content = fs.readFileSync(preCommitPath, 'utf8');
      if (content.includes(BEGIN_MARKER)) {
        const regex = new RegExp(`\\r?\\n?${BEGIN_MARKER}[\\s\\S]*?${END_MARKER}\\r?\\n?`, 'g');
        let remaining = content.replace(regex, '').trim();

        // If remaining is empty or only shebang line, remove hook file entirely
        if (
          !remaining ||
          remaining === '#!/bin/sh' ||
          remaining === '#!/bin/bash' ||
          remaining === '#!/usr/bin/env sh' ||
          remaining === '#!/usr/bin/env bash'
        ) {
          fs.unlinkSync(preCommitPath);
        } else {
          // Preserve unrelated commands
          const stat = fs.statSync(preCommitPath);
          fs.writeFileSync(preCommitPath, `${remaining}\n`, { mode: stat.mode });
        }
      }
    } catch (err: any) {
      return { success: false, message: `Could not clean pre-commit hook: ${err?.message || err}` };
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
