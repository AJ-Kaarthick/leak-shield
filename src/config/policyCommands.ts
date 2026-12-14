import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import { DiagnosticManager } from '../diagnostics/diagnosticManager';
import { createDefaultPolicy, createMigratedPolicy } from '../policy/defaultPolicy';
import {
  getSharedPolicyStore,
  initializeCanonicalPolicy,
  readLegacyGlobalSettingsSnapshot,
  reloadCanonicalPolicy,
} from './configuration';

export function registerPolicyCommands(
  context: vscode.ExtensionContext,
  diagnosticManager: DiagnosticManager,
  onPolicyReloaded?: () => void
): void {
  const store = getSharedPolicyStore();

  // 1. Open Policy File
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.openPolicyFile', async () => {
      initializeCanonicalPolicy();
      const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(store.policyPath));
      await vscode.window.showTextDocument(doc, { preview: false });
    })
  );

  // 2. Validate / Reload Policy
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.validateReloadPolicy', async () => {
      const result = reloadCanonicalPolicy();
      diagnosticManager.reloadConfiguration();
      for (const editor of vscode.window.visibleTextEditors) {
        diagnosticManager.scanDocument(editor.document, true);
      }
      onPolicyReloaded?.();

      if (!result.valid) {
        vscode.window.showErrorMessage(
          `Leak Shield: Policy validation failed (${result.errors.join('; ')}). Retained previous valid settings.`
        );
        return;
      }

      if (result.warnings.length > 0 || result.regexIssues.length > 0) {
        vscode.window.showWarningMessage(
          `Leak Shield: Policy reloaded with warnings (${[...result.warnings].slice(0, 2).join('; ')}).`
        );
        return;
      }

      vscode.window.showInformationMessage(
        `Leak Shield: Canonical policy validated and reloaded (${store.policyPath}).`
      );
    })
  );

  // 3. Reset / Import Legacy Settings
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.resetOrImportPolicy', async () => {
      const choice = await vscode.window.showQuickPick(
        [
          {
            label: '$(cloud-download) Import from Legacy VS Code User Settings',
            description: 'Overwrites scanner policy in ~/.leakshield/policy.json with leakShield.* global settings',
            mode: 'import' as const,
          },
          {
            label: '$(refresh) Reset Canonical Policy to Built-In Defaults',
            description: 'Restores default scanner, path, and agent rules in ~/.leakshield/policy.json',
            mode: 'reset' as const,
          },
        ],
        {
          title: 'Leak Shield: Reset / Import Legacy Settings',
          placeHolder: 'Choose how to update ~/.leakshield/policy.json (a .bak backup will be created)',
        }
      );

      if (!choice) {
        return;
      }

      const currentLoad = reloadCanonicalPolicy();
      const targetPolicy =
        choice.mode === 'import'
          ? createMigratedPolicy(readLegacyGlobalSettingsSnapshot())
          : createDefaultPolicy();

      targetPolicy.revision = currentLoad.policy.revision || 1;

      const writeRes = store.writePolicyAtomic(targetPolicy, {
        expectedFileHash: currentLoad.fileHash,
        createBackup: true,
      });

      if (!writeRes.success) {
        vscode.window.showErrorMessage(
          `Leak Shield: Could not update policy (${writeRes.error}).`
        );
        return;
      }

      reloadCanonicalPolicy();
      diagnosticManager.reloadConfiguration();
      for (const editor of vscode.window.visibleTextEditors) {
        diagnosticManager.scanDocument(editor.document, true);
      }
      onPolicyReloaded?.();

      vscode.window.showInformationMessage(
        choice.mode === 'import'
          ? 'Leak Shield: Imported legacy VS Code user settings into ~/.leakshield/policy.json.'
          : 'Leak Shield: Reset ~/.leakshield/policy.json to built-in defaults (backup saved to policy.json.bak).'
      );
    })
  );

  // Watch external edits to ~/.leakshield/policy.json cleanly
  let reloadTimer: NodeJS.Timeout | undefined;
  let watcher: fs.FSWatcher | undefined;

  const scheduleExternalReload = () => {
    if (reloadTimer) {
      clearTimeout(reloadTimer);
    }
    reloadTimer = setTimeout(() => {
      reloadTimer = undefined;
      const result = reloadCanonicalPolicy();
      diagnosticManager.reloadConfiguration();
      for (const editor of vscode.window.visibleTextEditors) {
        diagnosticManager.scanDocument(editor.document, true);
      }
      onPolicyReloaded?.();

      if (!result.valid) {
        vscode.window.showWarningMessage(
          `Leak Shield: External edit to policy.json is invalid (${result.errors[0] || 'parse error'}). Keeping last valid policy.`
        );
      }
    }, 200);
  };

  try {
    const policyDir = path.dirname(store.policyPath);
    if (fs.existsSync(policyDir)) {
      watcher = fs.watch(policyDir, (_eventType, filename) => {
        if (!filename || filename === 'policy.json') {
          scheduleExternalReload();
        }
      });
    }
  } catch {
    // Non-fatal if fs.watch unavailable; onDidSaveTextDocument fallback still triggers reload
  }

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (doc.uri.scheme === 'file' && doc.uri.fsPath === store.policyPath) {
        scheduleExternalReload();
      }
    }),
    {
      dispose: () => {
        if (reloadTimer) {
          clearTimeout(reloadTimer);
        }
        watcher?.close();
      },
    }
  );
}
