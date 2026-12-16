import * as fs from 'fs';
import * as vscode from 'vscode';
import {
  evaluateAntigravityHealth,
  getGlobalHooksPath,
  installOrRepairAntigravityHooks,
  previewAntigravityInstall,
  readHooksConfigFile,
  uninstallAntigravityHooks,
  verifyAntigravityHooksAsync,
} from '../agent/installers/antigravityInstaller';
import {
  AntigravityProtectionHealth,
  ParsedAgyHooksVerification,
} from '../agent/types';
import { getGlobalBinDir } from '../runtime/runnerInstaller';

const CACHED_VERIFICATION_STATE_KEY = 'leakShield.antigravity.cachedVerification';

export class AntigravityVerificationController {
  private cached: ParsedAgyHooksVerification | undefined;
  private inFlight: Promise<ParsedAgyHooksVerification> | undefined;
  private readonly context: vscode.ExtensionContext;
  private readonly onStatusChanged: () => void;

  constructor(context: vscode.ExtensionContext, onStatusChanged: () => void) {
    this.context = context;
    this.onStatusChanged = onStatusChanged;
    this.cached = context.globalState.get<ParsedAgyHooksVerification>(CACHED_VERIFICATION_STATE_KEY);
  }

  public getCachedVerification(): ParsedAgyHooksVerification | undefined {
    return this.cached;
  }

  public isVerifying(): boolean {
    return Boolean(this.inFlight);
  }

  public async clearCache(): Promise<void> {
    this.cached = undefined;
    await this.context.globalState.update(CACHED_VERIFICATION_STATE_KEY, undefined);
    this.onStatusChanged();
  }

  public getHealth(workspaceRoot?: string): AntigravityProtectionHealth {
    const extVersion = String(this.context.extension?.packageJSON?.version || '1.2.0');
    void extVersion;
    const config = vscode.workspace.getConfiguration('leakShield');
    const explicitCliPath = config.get<string>('agentProtection.cliPath', '').trim() || undefined;
    return evaluateAntigravityHealth({
      workspaceRoot,
      explicitCliPath,
      bundledBridgePath: this.context.asAbsolutePath('dist/agentBridge.js'),
      bundledWorkerPath: this.context.asAbsolutePath('dist/regexWorker.js'),
      cachedVerification: this.cached,
    });
  }

  public verifyInBackground(workspaceRoot?: string): Promise<ParsedAgyHooksVerification> {
    if (this.inFlight) {
      return this.inFlight;
    }

    const config = vscode.workspace.getConfiguration('leakShield');
    const explicitCliPath = config.get<string>('agentProtection.cliPath', '').trim() || undefined;

    const promise = verifyAntigravityHooksAsync({
      explicitCliPath,
      workspaceRoot,
      binDir: getGlobalBinDir(),
    })
      .then(async (result) => {
        this.cached = result;
        await this.context.globalState.update(CACHED_VERIFICATION_STATE_KEY, result);
        this.inFlight = undefined;
        this.onStatusChanged();
        return result;
      })
      .catch(async (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        const fallback: ParsedAgyHooksVerification = {
          verified: false,
          checkedAt: new Date().toISOString(),
          leakShieldPresent: false,
          leakShieldEnabled: false,
          eventsLoaded: [],
          loadedCommands: {},
          staleCommandMismatch: false,
          siblingPostToolUseHooks: [],
          error: msg,
        };
        this.cached = fallback;
        await this.context.globalState.update(CACHED_VERIFICATION_STATE_KEY, fallback);
        this.inFlight = undefined;
        this.onStatusChanged();
        return fallback;
      });

    this.inFlight = promise;
    this.onStatusChanged();
    return promise;
  }
}

async function confirmAndApplyInstallOrRepair(
  context: vscode.ExtensionContext,
  verifier: AntigravityVerificationController,
  mode: 'install' | 'repair'
): Promise<void> {
  const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
  const bundledBridgePath = context.asAbsolutePath('dist/agentBridge.js');
  const bundledWorkerPath = context.asAbsolutePath('dist/regexWorker.js');
  const extVersion = String(context.extension?.packageJSON?.version || '1.2.0');

  const preview = previewAntigravityInstall({
    workspaceRoot,
    bundledBridgePath,
    bundledWorkerPath,
    version: extVersion,
  });

  if (!preview.valid) {
    const hooksRead = readHooksConfigFile(preview.hooksPath);
    if (!hooksRead.valid) {
      const choice = await vscode.window.showErrorMessage(
        `Leak Shield refused to modify malformed Antigravity hooks configuration (${preview.hooksPath}): ${preview.error}`,
        'Open Hooks Configuration'
      );
      if (choice === 'Open Hooks Configuration') {
        await openHooksConfigFile();
      }
      return;
    }

    vscode.window.showErrorMessage(
      `Leak Shield cannot configure Antigravity Agent Protection: ${preview.error || preview.nodeError}`
    );
    return;
  }

  const actionLabel = mode === 'repair' ? 'Repair Protection' : 'Enable Protection';
  const warningNote =
    preview.warnings.length > 0 ? `\n\nWarnings:\n- ${preview.warnings.join('\n- ')}` : '';
  const detailText = `${preview.diffSummary}${warningNote}`;

  const choice = await vscode.window.showInformationMessage(
    mode === 'repair'
      ? 'Review changes before repairing Leak Shield hooks in ~/.gemini/config/hooks.json:'
      : 'Review changes before enabling Leak Shield Antigravity hooks in ~/.gemini/config/hooks.json:',
    { modal: true, detail: detailText },
    actionLabel,
    'Open Preview Document'
  );

  if (choice === 'Open Preview Document') {
    const doc = await vscode.workspace.openTextDocument({
      language: 'json',
      content: `${preview.diffSummary}\n`,
    });
    await vscode.window.showTextDocument(doc, { preview: true });
    const confirmAfterPreview = await vscode.window.showInformationMessage(
      'Apply these Leak Shield changes to ~/.gemini/config/hooks.json?',
      { modal: true },
      actionLabel
    );
    if (confirmAfterPreview !== actionLabel) {
      return;
    }
  } else if (choice !== actionLabel) {
    return;
  }

  const result = installOrRepairAntigravityHooks({
    workspaceRoot,
    bundledBridgePath,
    bundledWorkerPath,
    version: extVersion,
    expectedHash: preview.expectedHash,
  });

  if (!result.success) {
    if (result.conflict) {
      vscode.window.showWarningMessage(
        `Leak Shield aborted update because ${result.hooksPath} was modified concurrently. Please retry.`
      );
      return;
    }
    vscode.window.showErrorMessage(`Leak Shield: ${result.error}`);
    return;
  }

  // Trigger non-blocking /hooks verification in background (never claim Verified from write alone)
  void runInteractiveVerificationWithProgress(verifier, workspaceRoot, true);

  const siblingNote =
    result.preservedSiblingKeys.length > 0
      ? ` Preserved existing hook(s): ${result.preservedSiblingKeys.join(', ')}.`
      : '';
  const backupNote = result.backupCreated ? ` Backup saved to ${result.backupPath}.` : '';
  vscode.window.showInformationMessage(
    `Leak Shield configured in ${result.hooksPath}.${backupNote}${siblingNote} Verifying loaded hooks via agy /hooks in background...`
  );
}

async function runInteractiveVerificationWithProgress(
  verifier: AntigravityVerificationController,
  workspaceRoot: string | undefined,
  quietIfPending = false
): Promise<void> {
  const verification = await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: 'Leak Shield: Verifying Antigravity /hooks...',
      cancellable: false,
    },
    async () => verifier.verifyInBackground(workspaceRoot)
  );

  const health = verifier.getHealth(workspaceRoot);

  if (!verification.verified && quietIfPending) {
    vscode.window.showWarningMessage(
      `Leak Shield hooks configured, but live /hooks verification could not complete (${verification.error || 'CLI unavailable'}). Status remains Verification Pending.`
    );
    return;
  }

  if (health.cliState === 'cli_hooks_loaded_verified') {
    vscode.window.showInformationMessage(
      `Leak Shield: ${health.cliStatusLabel}. (${health.desktopStatusLabel})`
    );
  } else if (health.cliState === 'output_redaction_ordering_unverified') {
    vscode.window.showWarningMessage(
      `Leak Shield: ${health.orderingWarning || health.cliStatusLabel}`
    );
  } else if (health.cliState === 'hook_missing_or_unhealthy') {
    const choice = await vscode.window.showWarningMessage(
      `Leak Shield: ${health.cliStatusLabel}. ${health.reasons.join(' ')}`,
      'Repair Agent Protection'
    );
    if (choice === 'Repair Agent Protection') {
      await vscode.commands.executeCommand('leak-shield.repairAntigravityProtection');
    }
  } else {
    vscode.window.showWarningMessage(
      `Leak Shield: ${health.cliStatusLabel}. ${[...health.reasons, ...health.warnings].join(' ')}`
    );
  }
}

async function openHooksConfigFile(): Promise<void> {
  const hooksPath = getGlobalHooksPath();
  if (!fs.existsSync(hooksPath)) {
    const choice = await vscode.window.showInformationMessage(
      `Antigravity global hooks file does not exist yet at ${hooksPath}.`,
      'Enable Antigravity Protection'
    );
    if (choice === 'Enable Antigravity Protection') {
      await vscode.commands.executeCommand('leak-shield.enableAntigravityProtection');
    }
    return;
  }

  const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(hooksPath));
  await vscode.window.showTextDocument(doc);
}

export function registerAgentProtectionCommands(
  context: vscode.ExtensionContext,
  verifier: AntigravityVerificationController
): void {
  context.subscriptions.push(
    vscode.commands.registerCommand('leak-shield.enableAntigravityProtection', async () => {
      await confirmAndApplyInstallOrRepair(context, verifier, 'install');
    }),

    vscode.commands.registerCommand('leak-shield.repairAntigravityProtection', async () => {
      await confirmAndApplyInstallOrRepair(context, verifier, 'repair');
    }),

    vscode.commands.registerCommand('leak-shield.verifyAntigravityHooks', async () => {
      const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
      await runInteractiveVerificationWithProgress(verifier, workspaceRoot, false);
    }),

    vscode.commands.registerCommand('leak-shield.openAntigravityHooksConfig', async () => {
      await openHooksConfigFile();
    }),

    vscode.commands.registerCommand('leak-shield.uninstallAntigravityProtection', async () => {
      const hooksPath = getGlobalHooksPath();
      const hooksRead = readHooksConfigFile(hooksPath);
      if (!hooksRead.valid) {
        const choice = await vscode.window.showErrorMessage(
          `Leak Shield refused to modify malformed ${hooksPath}: ${hooksRead.error}`,
          'Open Hooks Configuration'
        );
        if (choice === 'Open Hooks Configuration') {
          await openHooksConfigFile();
        }
        return;
      }

      const confirm = await vscode.window.showWarningMessage(
        `Remove only the "leak-shield" entry from ${hooksPath}? All other hooks and backup files will be preserved.`,
        { modal: true },
        'Uninstall Protection'
      );
      if (confirm !== 'Uninstall Protection') {
        return;
      }

      const res = uninstallAntigravityHooks({
        hooksPath,
        expectedHash: hooksRead.fileHash,
      });
      if (!res.success) {
        vscode.window.showErrorMessage(`Leak Shield: ${res.error}`);
        return;
      }

      await verifier.clearCache();
      vscode.window.showInformationMessage(
        res.removed
          ? `Leak Shield entry removed from ${res.hooksPath}. Existing unrelated hooks were preserved.`
          : 'Leak Shield was not present in hooks.json.'
      );
    })
  );
}
