import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

export interface FileSnapshotRecord {
  path: string;
  existed: boolean;
  mode: number | null;
  sha256: string | null;
  contentBase64: string | null;
  expectedPostMutationExisted?: boolean;
  expectedPostMutationSha256?: string | null;
}

export interface PluginSnapshotRecord {
  name: string;
  pluginDir: string;
  existedInitially: boolean;
}

export interface RecoveryJournal {
  schemaVersion: 1;
  createdAt: string;
  pid: number;
  resolved: boolean;
  files: FileSnapshotRecord[];
  plugins: PluginSnapshotRecord[];
}

export interface DryRunRecoveryPlan {
  journalPath: string;
  lockPath: string;
  staleJournalDetected: boolean;
  lockHeld: boolean;
  targets: Array<{
    path: string;
    currentlyExists: boolean;
    mode: number | null;
    sha256: string | null;
    plannedAction: string;
  }>;
  pluginNames: string[];
  safeToProceed: boolean;
  abortReason?: string;
}

export interface RestoreVerificationResult {
  success: boolean;
  conflict: boolean;
  journalRetained: boolean;
  verifiedFiles: string[];
  failures: string[];
  recoveryInstructions: string[];
}

export interface GlobalRecoveryOptions {
  recoveryDir?: string;
  lockPath?: string;
  journalPath?: string;
  hooksPath?: string;
  importManifestPath?: string;
  pluginsDir?: string;
  extraTrackedFiles?: string[];
  canaryPluginNames?: string[];
  uninstallPluginCallback?: (pluginName: string) => void;
}

function sha256Buffer(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function writePrivateAtomicFile(targetPath: string, content: string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${targetPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmpPath, 'w', 0o600);
    fs.writeFileSync(fd, content, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close cleanup errors
      }
    }
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Ignore temp unlink errors
    }
    throw err;
  }
}

function snapshotFile(filePath: string): FileSnapshotRecord {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    return {
      path: resolved,
      existed: false,
      mode: null,
      sha256: null,
      contentBase64: null,
    };
  }
  const stat = fs.statSync(resolved);
  const rawBuf = fs.readFileSync(resolved);
  return {
    path: resolved,
    existed: true,
    mode: stat.mode & 0o777,
    sha256: sha256Buffer(rawBuf),
    contentBase64: rawBuf.toString('base64'),
  };
}

/**
 * Durable transaction/recovery manager for opt-in cross-scope global Antigravity live tests.
 *
 * Guarantees:
 * - Exclusive lock (`O_CREAT | O_EXCL` + PID) preventing concurrent global test runs.
 * - Stale recovery-journal detection aborting before any global state is touched.
 * - Restrictive POSIX `0o600` permissions on lockfile and journal (Windows uses process owner ACLs).
 * - Never logs raw configuration file snapshots.
 * - Optimistic SHA-256 verification before restoration so concurrent user edits are never clobbered.
 * - Signal-aware + finally restoration with byte-for-byte & permission verification before journal cleanup.
 */
export class GlobalTestRecoveryManager {
  public readonly recoveryDir: string;
  public readonly lockPath: string;
  public readonly journalPath: string;
  public readonly hooksPath: string;
  public readonly importManifestPath: string;
  public readonly pluginsDir: string;
  private readonly trackedFiles: string[];
  private readonly canaryPluginNames: string[];
  private readonly uninstallPluginCallback?: (pluginName: string) => void;

  private lockHeld = false;
  private activeJournal: RecoveryJournal | null = null;
  private signalHandlers: Array<{ signal: NodeJS.Signals; handler: () => void }> = [];

  constructor(options?: GlobalRecoveryOptions) {
    const home = os.homedir();
    this.recoveryDir = path.resolve(
      options?.recoveryDir || path.join(home, '.leakshield', 'recovery')
    );
    this.lockPath = path.resolve(
      options?.lockPath || path.join(this.recoveryDir, 'live-global-test.lock')
    );
    this.journalPath = path.resolve(
      options?.journalPath || path.join(this.recoveryDir, 'live-global-recovery.json')
    );
    this.hooksPath = path.resolve(
      options?.hooksPath || path.join(home, '.gemini', 'config', 'hooks.json')
    );
    this.importManifestPath = path.resolve(
      options?.importManifestPath || path.join(home, '.gemini', 'config', 'import_manifest.json')
    );
    this.pluginsDir = path.resolve(
      options?.pluginsDir || path.join(home, '.gemini', 'config', 'plugins')
    );

    const files = new Set<string>([this.hooksPath, this.importManifestPath]);
    for (const extra of options?.extraTrackedFiles || []) {
      files.add(path.resolve(extra));
    }
    this.trackedFiles = Array.from(files);
    this.canaryPluginNames = [...(options?.canaryPluginNames || [])];
    this.uninstallPluginCallback = options?.uninstallPluginCallback;
  }

  public dryRunPlan(): DryRunRecoveryPlan {
    const staleJournalDetected = fs.existsSync(this.journalPath);
    const lockHeld = fs.existsSync(this.lockPath);
    const targets = this.trackedFiles.map((filePath) => {
      const exists = fs.existsSync(filePath);
      let mode: number | null = null;
      let sha256: string | null = null;
      if (exists) {
        const stat = fs.statSync(filePath);
        mode = stat.mode & 0o777;
        sha256 = sha256Buffer(fs.readFileSync(filePath));
      }
      return {
        path: filePath,
        currentlyExists: exists,
        mode,
        sha256,
        plannedAction: exists
          ? 'Snapshot exact bytes/mode before temporary edit, then verify hash & restore byte-for-byte'
          : 'Snapshot non-existence before temporary creation, then remove & verify absence',
      };
    });

    const conflictingPlugin = this.canaryPluginNames.find((name) =>
      fs.existsSync(path.join(this.pluginsDir, name))
    );

    let abortReason: string | undefined;
    if (staleJournalDetected) {
      abortReason = `Stale recovery journal exists at "${this.journalPath}". Inspect/recover before running global tests.`;
    } else if (lockHeld) {
      abortReason = `Exclusive global test lock already held at "${this.lockPath}".`;
    } else if (conflictingPlugin) {
      abortReason = `Canary plugin directory "${conflictingPlugin}" already exists in "${this.pluginsDir}"; refusing to touch pre-existing plugin.`;
    }

    return {
      journalPath: this.journalPath,
      lockPath: this.lockPath,
      staleJournalDetected,
      lockHeld,
      targets,
      pluginNames: [...this.canaryPluginNames],
      safeToProceed: !abortReason,
      abortReason,
    };
  }

  public beginTransaction(): RecoveryJournal {
    // 1. Refuse if stale recovery journal is unresolved
    if (fs.existsSync(this.journalPath)) {
      throw new Error(
        `Stale global test recovery journal detected at "${this.journalPath}". Resolve or restore previous state manually before continuing.`
      );
    }

    // 2. Acquire exclusive lock cleanly (`wx` => O_CREAT | O_EXCL)
    fs.mkdirSync(path.dirname(this.lockPath), { recursive: true, mode: 0o700 });
    let lockFd: number | undefined;
    try {
      lockFd = fs.openSync(this.lockPath, 'wx', 0o600);
      fs.writeFileSync(
        lockFd,
        JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }),
        'utf8'
      );
      fs.fsyncSync(lockFd);
      fs.closeSync(lockFd);
      lockFd = undefined;
      fs.chmodSync(this.lockPath, 0o600);
      this.lockHeld = true;
    } catch (err: unknown) {
      if (lockFd !== undefined) {
        try {
          fs.closeSync(lockFd);
        } catch {
          // Ignore close cleanup error
        }
      }
      const anyErr = err as NodeJS.ErrnoException;
      if (anyErr.code === 'EEXIST') {
        throw new Error(
          `Exclusive lock already exists at "${this.lockPath}". Abort to avoid concurrent global test runs.`
        );
      }
      throw err;
    }

    try {
      // 3. Verify no canary plugin pre-exists
      const plugins: PluginSnapshotRecord[] = this.canaryPluginNames.map((name) => {
        const pluginDir = path.join(this.pluginsDir, name);
        const existedInitially = fs.existsSync(pluginDir);
        if (existedInitially) {
          throw new Error(
            `Canary plugin "${name}" already exists at "${pluginDir}". Aborting before modifying global state.`
          );
        }
        return { name, pluginDir, existedInitially };
      });

      // 4. Snapshot exact files and persist durable journal BEFORE first mutation
      const journal: RecoveryJournal = {
        schemaVersion: 1,
        createdAt: new Date().toISOString(),
        pid: process.pid,
        resolved: false,
        files: this.trackedFiles.map(snapshotFile),
        plugins,
      };
      writePrivateAtomicFile(this.journalPath, JSON.stringify(journal));
      this.activeJournal = journal;
      this.installSignalHandlers();
      return journal;
    } catch (err) {
      this.releaseLock();
      throw err;
    }
  }

  /**
   * Records the expected post-mutation disk state for optimistic hash verification
   * before restoration so external user edits can never be overwritten silently.
   */
  public recordExpectedPostMutationState(filePath: string): void {
    if (!this.activeJournal) {
      return;
    }
    const resolved = path.resolve(filePath);
    const entry = this.activeJournal.files.find((f) => f.path === resolved);
    if (!entry) {
      return;
    }
    if (!fs.existsSync(resolved)) {
      entry.expectedPostMutationExisted = false;
      entry.expectedPostMutationSha256 = null;
    } else {
      entry.expectedPostMutationExisted = true;
      entry.expectedPostMutationSha256 = sha256Buffer(fs.readFileSync(resolved));
    }
    writePrivateAtomicFile(this.journalPath, JSON.stringify(this.activeJournal));
  }

  public restoreAll(): RestoreVerificationResult {
    this.removeSignalHandlers();

    if (!fs.existsSync(this.journalPath)) {
      this.releaseLock();
      return {
        success: true,
        conflict: false,
        journalRetained: false,
        verifiedFiles: [],
        failures: [],
        recoveryInstructions: [],
      };
    }

    let journal: RecoveryJournal;
    try {
      journal = JSON.parse(fs.readFileSync(this.journalPath, 'utf8')) as RecoveryJournal;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      this.releaseLock();
      return {
        success: false,
        conflict: false,
        journalRetained: true,
        verifiedFiles: [],
        failures: [`Recovery journal unreadable: ${msg}`],
        recoveryInstructions: [
          `Inspect recovery journal manually at: ${this.journalPath}`,
        ],
      };
    }

    const verifiedFiles: string[] = [];
    const failures: string[] = [];
    const recoveryInstructions: string[] = [];
    const conflictedPaths = new Set<string>();
    let conflict = false;

    // 0. Run optimistic hash check across all tracked files BEFORE uninstall callbacks
    // mutate manifest metadata so external user modifications are never overwritten.
    for (const snap of journal.files) {
      try {
        const currentlyExists = fs.existsSync(snap.path);
        const currentHash = currentlyExists ? sha256Buffer(fs.readFileSync(snap.path)) : null;
        if (
          snap.expectedPostMutationSha256 !== undefined &&
          currentHash !== snap.expectedPostMutationSha256 &&
          !(currentlyExists === snap.existed && currentHash === snap.sha256)
        ) {
          conflict = true;
          conflictedPaths.add(snap.path);
          failures.push(
            `Concurrent external modification detected on "${snap.path}"; refused to overwrite.`
          );
          recoveryInstructions.push(
            `Inspect "${snap.path}" carefully. Original pre-test backup remains stored in "${this.journalPath}".`
          );
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        conflictedPaths.add(snap.path);
        failures.push(`Failed pre-restore inspection for "${snap.path}": ${msg}`);
        recoveryInstructions.push(`Inspect "${snap.path}" manually against "${this.journalPath}".`);
      }
    }

    // 1. Uninstall/remove temporary canary plugins created during this transaction
    for (const plug of journal.plugins) {
      if (plug.existedInitially) {
        continue;
      }
      try {
        if (fs.existsSync(plug.pluginDir)) {
          this.uninstallPluginCallback?.(plug.name);
        }
        if (fs.existsSync(plug.pluginDir)) {
          fs.rmSync(plug.pluginDir, { recursive: true, force: true });
        }
        if (fs.existsSync(plug.pluginDir)) {
          failures.push(`Temporary plugin directory could not be removed: ${plug.pluginDir}`);
          recoveryInstructions.push(`Manually remove temporary test plugin directory: ${plug.pluginDir}`);
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        failures.push(`Failed removing temporary plugin "${plug.name}": ${msg}`);
        recoveryInstructions.push(`Run plugin uninstall or remove directory: ${plug.pluginDir}`);
      }
    }

    // 2. Restore non-conflicting tracked files with byte-for-byte + mode verification
    for (const snap of journal.files) {
      if (conflictedPaths.has(snap.path)) {
        continue;
      }
      try {

        if (!snap.existed) {
          if (fs.existsSync(snap.path)) {
            fs.unlinkSync(snap.path);
          }
          if (fs.existsSync(snap.path)) {
            failures.push(`Post-restoration verification failed: expected "${snap.path}" to be absent.`);
            recoveryInstructions.push(`Remove temporary file: ${snap.path}`);
          } else {
            verifiedFiles.push(snap.path);
          }
          continue;
        }

        const expectedBuf = Buffer.from(snap.contentBase64 || '', 'base64');
        const tmpRestore = `${snap.path}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.restore.tmp`;
        fs.mkdirSync(path.dirname(snap.path), { recursive: true });
        const fd = fs.openSync(tmpRestore, 'w', snap.mode ?? 0o600);
        try {
          fs.writeFileSync(fd, expectedBuf);
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        if (snap.mode !== null) {
          fs.chmodSync(tmpRestore, snap.mode);
        }
        fs.renameSync(tmpRestore, snap.path);

        // Byte-for-byte + permission post-restoration verification
        if (!fs.existsSync(snap.path)) {
          failures.push(`Post-restoration check failed: "${snap.path}" missing after restore.`);
          recoveryInstructions.push(`Restore "${snap.path}" from "${this.journalPath}".`);
          continue;
        }
        const restoredBuf = fs.readFileSync(snap.path);
        const restoredMode = fs.statSync(snap.path).mode & 0o777;
        if (!restoredBuf.equals(expectedBuf)) {
          failures.push(`Byte-for-byte mismatch after restoring "${snap.path}".`);
          recoveryInstructions.push(`Inspect "${snap.path}" and restore from "${this.journalPath}".`);
          continue;
        }
        if (snap.mode !== null && process.platform !== 'win32' && restoredMode !== snap.mode) {
          failures.push(
            `Permission mode mismatch on "${snap.path}" (expected 0${snap.mode.toString(8)}, got 0${restoredMode.toString(8)}).`
          );
          recoveryInstructions.push(`Run chmod 0${snap.mode.toString(8)} "${snap.path}".`);
          continue;
        }

        verifiedFiles.push(snap.path);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        failures.push(`Failed restoring "${snap.path}": ${msg}`);
        recoveryInstructions.push(
          `Restore "${snap.path}" manually using backup metadata in "${this.journalPath}".`
        );
      }
    }

    const success = failures.length === 0 && !conflict;
    let journalRetained = true;

    if (success) {
      try {
        if (fs.existsSync(this.journalPath)) {
          fs.unlinkSync(this.journalPath);
        }
        journalRetained = fs.existsSync(this.journalPath);
      } catch {
        journalRetained = true;
      }
      this.activeJournal = null;
    } else {
      recoveryInstructions.push(
        `Recovery journal retained at: ${this.journalPath}. Do not re-run global tests until resolved.`
      );
    }

    this.releaseLock();

    return {
      success: success && !journalRetained,
      conflict,
      journalRetained,
      verifiedFiles,
      failures,
      recoveryInstructions,
    };
  }

  private releaseLock(): void {
    if (!this.lockHeld) {
      return;
    }
    try {
      if (fs.existsSync(this.lockPath)) {
        fs.unlinkSync(this.lockPath);
      }
    } catch {
      // Ignore cleanup failure
    }
    this.lockHeld = false;
  }

  private installSignalHandlers(): void {
    const signals: NodeJS.Signals[] = ['SIGINT', 'SIGTERM', 'SIGHUP'];
    for (const sig of signals) {
      const handler = () => {
        try {
          this.restoreAll();
        } finally {
          process.exit(130);
        }
      };
      this.signalHandlers.push({ signal: sig, handler });
      process.once(sig, handler);
    }
  }

  private removeSignalHandlers(): void {
    for (const { signal, handler } of this.signalHandlers) {
      process.removeListener(signal, handler);
    }
    this.signalHandlers = [];
  }
}
