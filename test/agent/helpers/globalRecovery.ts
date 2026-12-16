import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

export type RecoveryTargetKind = 'file' | 'directory' | 'plugin_directory';

export type RecoveryTargetRole =
  | 'tracked_file'
  | 'config_dir'
  | 'plugins_parent_dir'
  | 'plugin_dir'
  | 'antigravity_dir'
  | 'plugin_data_dir'
  | 'plugin_cli_shims_dir'
  | 'watched_dir'
  | 'recovery_metadata_dir';

export interface FileSnapshotRecord {
  path: string;
  existed: boolean;
  mode: number | null;
  uid: number | null;
  gid: number | null;
  sha256: string | null;
  contentBase64: string | null;
  expectedPostMutationExisted?: boolean;
  expectedPostMutationSha256?: string | null;
}

export interface DirectorySnapshotRecord {
  path: string;
  kind: 'directory' | 'plugin_directory';
  role: RecoveryTargetRole;
  existed: boolean;
  mode: number | null;
  uid: number | null;
  gid: number | null;
  initialEntries: string[];
  restorationStrategy: string;
}

export interface PluginSnapshotRecord {
  name: string;
  pluginDir: string;
  existedInitially: boolean;
  mode: number | null;
  uid: number | null;
  gid: number | null;
  initialEntries: string[];
  restorationStrategy: string;
}

export interface RecoveryJournal {
  schemaVersion: 2;
  createdAt: string;
  pid: number;
  resolved: boolean;
  files: FileSnapshotRecord[];
  directories: DirectorySnapshotRecord[];
  recoveryDirectories: DirectorySnapshotRecord[];
  plugins: PluginSnapshotRecord[];
}

export interface DryRunTargetRecord {
  path: string;
  kind: RecoveryTargetKind;
  role: RecoveryTargetRole;
  currentlyExists: boolean;
  mode: number | null;
  uid: number | null;
  gid: number | null;
  sha256: string | null;
  initialEntries: string[] | null;
  plannedAction: string;
  restorationStrategy: string;
}

export interface DryRunRecoveryPlan {
  journalPath: string;
  lockPath: string;
  staleJournalDetected: boolean;
  lockHeld: boolean;
  targets: DryRunTargetRecord[];
  pluginNames: string[];
  safeToProceed: boolean;
  abortReason?: string;
}

export interface DirectoryAuditResult {
  ok: boolean;
  unexpectedAdditions: string[];
  missingInitialEntries: string[];
  permissionOrOwnershipDrifts: string[];
  issues: string[];
}

export interface RestoreVerificationResult {
  success: boolean;
  conflict: boolean;
  journalRetained: boolean;
  verifiedFiles: string[];
  verifiedDirectories: string[];
  unexpectedChanges: string[];
  failures: string[];
  recoveryInstructions: string[];
}

export interface GlobalRecoveryOptions {
  recoveryDir?: string;
  leakShieldDir?: string;
  lockPath?: string;
  journalPath?: string;
  hooksPath?: string;
  importManifestPath?: string;
  pluginsDir?: string;
  antigravityDir?: string;
  extraTrackedFiles?: string[];
  extraWatchedDirs?: string[];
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

function getPosixOwner(stat: fs.Stats): { uid: number | null; gid: number | null } {
  if (process.platform === 'win32') {
    return { uid: null, gid: null };
  }
  return { uid: stat.uid, gid: stat.gid };
}

function readSortedEntries(dirPath: string): string[] {
  return fs.readdirSync(dirPath).slice().sort();
}

function collectNestedEntries(dirPath: string, prefix = '', maxEntries = 50, depth = 0): string[] {
  if (depth > 4) {
    return [];
  }
  const results: string[] = [];
  let entries: string[];
  try {
    entries = readSortedEntries(dirPath);
  } catch {
    return results;
  }
  for (const entry of entries) {
    if (results.length >= maxEntries) {
      break;
    }
    const rel = prefix ? path.join(prefix, entry) : entry;
    const full = path.join(dirPath, entry);
    results.push(rel);
    try {
      const st = fs.lstatSync(full);
      if (st.isDirectory() && results.length < maxEntries) {
        const nested = collectNestedEntries(full, rel, maxEntries - results.length, depth + 1);
        results.push(...nested);
      }
    } catch {
      // Ignore stat errors while enumerating unexpected entries
    }
  }
  return results;
}

function snapshotFile(filePath: string): FileSnapshotRecord {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    return {
      path: resolved,
      existed: false,
      mode: null,
      uid: null,
      gid: null,
      sha256: null,
      contentBase64: null,
    };
  }
  const stat = fs.statSync(resolved);
  const owner = getPosixOwner(stat);
  const rawBuf = fs.readFileSync(resolved);
  return {
    path: resolved,
    existed: true,
    mode: stat.mode & 0o777,
    uid: owner.uid,
    gid: owner.gid,
    sha256: sha256Buffer(rawBuf),
    contentBase64: rawBuf.toString('base64'),
  };
}

function snapshotDirectory(
  dirPath: string,
  kind: 'directory' | 'plugin_directory',
  role: RecoveryTargetRole,
  restorationStrategy: string
): DirectorySnapshotRecord {
  const resolved = path.resolve(dirPath);
  if (!fs.existsSync(resolved)) {
    return {
      path: resolved,
      kind,
      role,
      existed: false,
      mode: null,
      uid: null,
      gid: null,
      initialEntries: [],
      restorationStrategy,
    };
  }
  const stat = fs.lstatSync(resolved);
  const owner = getPosixOwner(stat);
  const isDir = stat.isDirectory();
  return {
    path: resolved,
    kind,
    role,
    existed: true,
    mode: stat.mode & 0o777,
    uid: owner.uid,
    gid: owner.gid,
    initialEntries: isDir ? readSortedEntries(resolved) : [],
    restorationStrategy,
  };
}

interface WatchedDirectorySpec {
  path: string;
  kind: 'directory' | 'plugin_directory';
  role: RecoveryTargetRole;
  plannedAction: string;
  restorationStrategyExisting: string;
  restorationStrategyAbsent: string;
}

/**
 * Durable transaction/recovery manager for opt-in cross-scope global Antigravity live tests.
 *
 * Guarantees:
 * - Exclusive lock (`O_CREAT | O_EXCL` + PID) preventing concurrent global test runs.
 * - Stale recovery-journal detection aborting before any global state is touched.
 * - Complete directory snapshots (existence, permissions, POSIX ownership, child inventory).
 * - Restrictive POSIX `0o600` permissions on lockfile and journal (Windows uses process owner ACLs).
 * - Never logs raw configuration file snapshots.
 * - Optimistic SHA-256 verification before restoration so concurrent user edits are never clobbered.
 * - Empty-only `rmdirSync` cleanup on test-created directories (never unrestricted recursive deletion).
 * - Signal-aware + finally restoration with byte-for-byte, permission, and directory inventory verification.
 */
export class GlobalTestRecoveryManager {
  public readonly recoveryDir: string;
  public readonly leakShieldDir: string | null;
  public readonly lockPath: string;
  public readonly journalPath: string;
  public readonly hooksPath: string;
  public readonly hooksBackupPath: string;
  public readonly importManifestPath: string;
  public readonly configDir: string;
  public readonly pluginsDir: string;
  public readonly antigravityDir: string;
  public readonly pluginDataDir: string;
  public readonly pluginCliShimsDir: string;
  private readonly trackedFiles: string[];
  private readonly canaryPluginNames: string[];
  private readonly watchedDirSpecs: WatchedDirectorySpec[];
  private readonly recoveryDirSpecs: WatchedDirectorySpec[];
  private readonly uninstallPluginCallback?: (pluginName: string) => void;

  private lockHeld = false;
  private activeJournal: RecoveryJournal | null = null;
  private signalHandlers: Array<{ signal: NodeJS.Signals; handler: () => void }> = [];

  constructor(options?: GlobalRecoveryOptions) {
    const home = os.homedir();
    this.recoveryDir = path.resolve(
      options?.recoveryDir || path.join(home, '.leakshield', 'recovery')
    );

    if (options?.leakShieldDir) {
      this.leakShieldDir = path.resolve(options.leakShieldDir);
    } else if (
      !options?.recoveryDir ||
      (path.basename(this.recoveryDir) === 'recovery' &&
        path.basename(path.dirname(this.recoveryDir)) === '.leakshield')
    ) {
      this.leakShieldDir = path.dirname(this.recoveryDir);
    } else {
      this.leakShieldDir = null;
    }

    this.lockPath = path.resolve(
      options?.lockPath || path.join(this.recoveryDir, 'live-global-test.lock')
    );
    this.journalPath = path.resolve(
      options?.journalPath || path.join(this.recoveryDir, 'live-global-recovery.json')
    );
    this.hooksPath = path.resolve(
      options?.hooksPath || path.join(home, '.gemini', 'config', 'hooks.json')
    );
    this.hooksBackupPath = path.resolve(`${this.hooksPath}.leakshield.bak`);
    this.importManifestPath = path.resolve(
      options?.importManifestPath || path.join(home, '.gemini', 'config', 'import_manifest.json')
    );
    this.configDir = path.dirname(this.hooksPath);
    this.pluginsDir = path.resolve(
      options?.pluginsDir || path.join(this.configDir, 'plugins')
    );
    const geminiRoot = path.dirname(this.configDir);
    this.antigravityDir = path.resolve(
      options?.antigravityDir || path.join(geminiRoot, 'antigravity')
    );
    this.pluginDataDir = path.join(this.antigravityDir, 'plugin_data');
    this.pluginCliShimsDir = path.join(this.antigravityDir, 'plugin_cli_shims');

    const files = new Set<string>([this.hooksPath, this.hooksBackupPath, this.importManifestPath]);
    for (const extra of options?.extraTrackedFiles || []) {
      files.add(path.resolve(extra));
    }
    this.trackedFiles = Array.from(files);
    this.canaryPluginNames = Array.from(new Set(options?.canaryPluginNames || []));
    this.uninstallPluginCallback = options?.uninstallPluginCallback;

    const watchedMap = new Map<string, WatchedDirectorySpec>();
    const addWatched = (spec: WatchedDirectorySpec) => {
      const resolved = path.resolve(spec.path);
      if (!watchedMap.has(resolved)) {
        watchedMap.set(resolved, { ...spec, path: resolved });
      }
    };

    addWatched({
      path: this.configDir,
      kind: 'directory',
      role: 'config_dir',
      plannedAction: 'Host temporary hooks.json / import_manifest.json edits; monitor child entries & permissions',
      restorationStrategyExisting:
        'Preserve directory and existing contents; restore/verify original mode & ownership and fail if unexpected entries remain',
      restorationStrategyAbsent:
        'Snapshot original absence; remove via rmdirSync ONLY if empty after file cleanup (fail and retain journal if non-empty)',
    });
    addWatched({
      path: this.pluginsDir,
      kind: 'directory',
      role: 'plugins_parent_dir',
      plannedAction: 'Temporarily host global canary plugin directory; monitor child entries & permissions',
      restorationStrategyExisting:
        'Preserve directory and pre-existing plugins; restore/verify original mode & ownership and verify unexpected entries absent',
      restorationStrategyAbsent:
        'Snapshot original absence; remove via rmdirSync ONLY if empty after plugin cleanup (fail and retain journal if non-empty)',
    });
    for (const canaryName of this.canaryPluginNames) {
      addWatched({
        path: path.join(this.pluginsDir, canaryName),
        kind: 'plugin_directory',
        role: 'plugin_dir',
        plannedAction: `Install local temporary canary plugin "${canaryName}" via agy plugin install, verify, disable, and uninstall`,
        restorationStrategyExisting:
          'Abort transaction before modifying global state (pre-existing plugin directory)',
        restorationStrategyAbsent:
          'Snapshot original absence; run agy plugin uninstall, remove only if still empty via rmdirSync (fail and retain journal if non-empty), verify absence',
      });
    }
    addWatched({
      path: this.antigravityDir,
      kind: 'directory',
      role: 'antigravity_dir',
      plannedAction: 'Monitor Antigravity state directory for unexpected plugin-manager artifacts or permission changes',
      restorationStrategyExisting:
        'Preserve directory and existing contents; restore/verify original mode & ownership and fail on unexpected child changes',
      restorationStrategyAbsent:
        'Snapshot original absence; verify absent or remove via rmdirSync ONLY if empty (fail and retain journal if non-empty)',
    });
    addWatched({
      path: this.pluginDataDir,
      kind: 'directory',
      role: 'plugin_data_dir',
      plannedAction: 'Monitor plugin_data directory for unexpected plugin-manager artifacts',
      restorationStrategyExisting:
        'Preserve directory and pre-existing plugin data; verify initial inventory, mode & ownership',
      restorationStrategyAbsent:
        'Snapshot original absence; verify absent or remove via rmdirSync ONLY if empty (fail and retain journal if non-empty)',
    });
    addWatched({
      path: this.pluginCliShimsDir,
      kind: 'directory',
      role: 'plugin_cli_shims_dir',
      plannedAction: 'Monitor plugin_cli_shims directory for unexpected shim creation',
      restorationStrategyExisting:
        'Preserve directory and pre-existing shims; verify initial inventory, mode & ownership',
      restorationStrategyAbsent:
        'Snapshot original absence; verify absent or remove via rmdirSync ONLY if empty (fail and retain journal if non-empty)',
    });
    for (const extraDir of options?.extraWatchedDirs || []) {
      addWatched({
        path: extraDir,
        kind: 'directory',
        role: 'watched_dir',
        plannedAction: 'Monitor watched directory inventory, permissions & ownership across transaction',
        restorationStrategyExisting:
          'Preserve directory and existing contents; restore/verify original mode & ownership and fail on unexpected child changes',
        restorationStrategyAbsent:
          'Snapshot original absence; remove via rmdirSync ONLY if empty (fail and retain journal if non-empty)',
      });
    }
    this.watchedDirSpecs = Array.from(watchedMap.values());

    const recMap = new Map<string, WatchedDirectorySpec>();
    if (this.leakShieldDir && this.leakShieldDir !== path.dirname(this.configDir)) {
      recMap.set(this.leakShieldDir, {
        path: this.leakShieldDir,
        kind: 'directory',
        role: 'recovery_metadata_dir',
        plannedAction: 'Host temporary recovery metadata subdirectory if needed',
        restorationStrategyExisting:
          'Preserve directory and all pre-existing .leakshield content; never remove pre-existing directory',
        restorationStrategyAbsent:
          'Remove via rmdirSync ONLY after recovery dir cleanup and ONLY if empty',
      });
    }
    recMap.set(this.recoveryDir, {
      path: this.recoveryDir,
      kind: 'directory',
      role: 'recovery_metadata_dir',
      plannedAction: 'Hold exclusive test lockfile and 0600 recovery journal during transaction',
      restorationStrategyExisting:
        'Preserve pre-existing directory and unrelated contents; unlink only test lock/journal after verification',
      restorationStrategyAbsent:
        'Remove via rmdirSync ONLY after journal & lockfile unlink and ONLY if empty',
    });
    this.recoveryDirSpecs = Array.from(recMap.values());
  }

  public dryRunPlan(): DryRunRecoveryPlan {
    const staleJournalDetected = fs.existsSync(this.journalPath);
    const lockHeld = fs.existsSync(this.lockPath);

    const fileTargets: DryRunTargetRecord[] = this.trackedFiles.map((filePath) => {
      const snap = snapshotFile(filePath);
      return {
        path: snap.path,
        kind: 'file',
        role: 'tracked_file',
        currentlyExists: snap.existed,
        mode: snap.mode,
        uid: snap.uid,
        gid: snap.gid,
        sha256: snap.sha256,
        initialEntries: null,
        plannedAction: snap.existed
          ? 'Temporarily update existing file during test lifecycle'
          : 'Temporarily create or allow installer/plugin-manager output if emitted',
        restorationStrategy: snap.existed
          ? 'Snapshot exact bytes, mode & ownership; verify optimistic SHA-256 and restore byte-for-byte + mode'
          : 'Snapshot original absence; verify optimistic SHA-256, unlink temporary file and verify absence',
      };
    });

    const dirTargets: DryRunTargetRecord[] = [...this.watchedDirSpecs, ...this.recoveryDirSpecs].map(
      (spec) => {
        const snap = snapshotDirectory(spec.path, spec.kind, spec.role, '');
        const strategy = snap.existed
          ? spec.restorationStrategyExisting
          : spec.restorationStrategyAbsent;
        return {
          path: snap.path,
          kind: snap.kind,
          role: snap.role,
          currentlyExists: snap.existed,
          mode: snap.mode,
          uid: snap.uid,
          gid: snap.gid,
          sha256: null,
          initialEntries: snap.initialEntries,
          plannedAction: spec.plannedAction,
          restorationStrategy: strategy,
        };
      }
    );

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
      targets: [...fileTargets, ...dirTargets],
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
    if (fs.existsSync(this.lockPath)) {
      throw new Error(
        `Exclusive lock already exists at "${this.lockPath}". Abort to avoid concurrent global test runs.`
      );
    }

    // 2. Capture recovery-metadata directory baselines BEFORE creating lock/journal directories
    const recoveryDirectories: DirectorySnapshotRecord[] = this.recoveryDirSpecs.map((spec) =>
      snapshotDirectory(
        spec.path,
        spec.kind,
        spec.role,
        fs.existsSync(spec.path)
          ? spec.restorationStrategyExisting
          : spec.restorationStrategyAbsent
      )
    );

    // 3. Acquire exclusive lock cleanly (`wx` => O_CREAT | O_EXCL)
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
      // 4. Verify no canary plugin pre-exists and snapshot plugin state
      const plugins: PluginSnapshotRecord[] = this.canaryPluginNames.map((name) => {
        const pluginDir = path.join(this.pluginsDir, name);
        const snap = snapshotDirectory(
          pluginDir,
          'plugin_directory',
          'plugin_dir',
          'Remove via uninstall callback + empty-only rmdirSync'
        );
        if (snap.existed) {
          throw new Error(
            `Canary plugin "${name}" already exists at "${pluginDir}". Aborting before modifying global state.`
          );
        }
        return {
          name,
          pluginDir,
          existedInitially: false,
          mode: snap.mode,
          uid: snap.uid,
          gid: snap.gid,
          initialEntries: snap.initialEntries,
          restorationStrategy: snap.restorationStrategy,
        };
      });

      // 5. Snapshot watched directories and exact files and persist durable journal BEFORE first mutation
      const directories: DirectorySnapshotRecord[] = this.watchedDirSpecs.map((spec) =>
        snapshotDirectory(
          spec.path,
          spec.kind,
          spec.role,
          fs.existsSync(spec.path)
            ? spec.restorationStrategyExisting
            : spec.restorationStrategyAbsent
        )
      );

      const journal: RecoveryJournal = {
        schemaVersion: 2,
        createdAt: new Date().toISOString(),
        pid: process.pid,
        resolved: false,
        files: this.trackedFiles.map(snapshotFile),
        directories,
        recoveryDirectories,
        plugins,
      };
      writePrivateAtomicFile(this.journalPath, JSON.stringify(journal));
      this.activeJournal = journal;
      this.installSignalHandlers();
      return journal;
    } catch (err) {
      this.releaseLock();
      this.cleanupAbsentEmptyRecoveryDirs(recoveryDirectories);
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

  /**
   * Compares current watched directories against their pre-transaction baseline.
   * When `allowActiveTransactionTargets` is true (default during mid-test checkpoints),
   * tracked files and declared absent canary plugin directories are permitted additions;
   * any other added files/directories, missing initial entries, or permission/ownership
   * changes are reported without mutating disk.
   */
  public auditWatchedDirectories(options?: {
    allowActiveTransactionTargets?: boolean;
  }): DirectoryAuditResult {
    const allowActive = options?.allowActiveTransactionTargets ?? true;
    const journal = this.loadCurrentJournal();
    if (!journal) {
      return {
        ok: false,
        unexpectedAdditions: [],
        missingInitialEntries: [],
        permissionOrOwnershipDrifts: [],
        issues: ['No active or on-disk recovery journal found to audit against.'],
      };
    }

    const allowedPaths = new Set<string>();
    if (allowActive) {
      for (const f of journal.files) {
        allowedPaths.add(path.resolve(f.path));
      }
      for (const p of journal.plugins) {
        if (!p.existedInitially) {
          allowedPaths.add(path.resolve(p.pluginDir));
        }
      }
    }

    const unexpectedAdditions: string[] = [];
    const missingInitialEntries: string[] = [];
    const permissionOrOwnershipDrifts: string[] = [];
    const issues: string[] = [];

    for (const dirSnap of journal.directories) {
      if (dirSnap.kind === 'plugin_directory') {
        if (!dirSnap.existed && fs.existsSync(dirSnap.path) && !allowedPaths.has(dirSnap.path)) {
          unexpectedAdditions.push(dirSnap.path);
          const nested = collectNestedEntries(dirSnap.path);
          for (const rel of nested) {
            unexpectedAdditions.push(path.join(dirSnap.path, rel));
          }
          issues.push(
            `Unexpected plugin directory present at "${dirSnap.path}"${nested.length > 0 ? ` containing: ${nested.join(', ')}` : ''}.`
          );
        }
        continue;
      }

      if (!dirSnap.existed) {
        if (fs.existsSync(dirSnap.path)) {
          const entries = readSortedEntries(dirSnap.path);
          for (const entry of entries) {
            const fullEntry = path.join(dirSnap.path, entry);
            if (!allowedPaths.has(fullEntry)) {
              unexpectedAdditions.push(fullEntry);
              issues.push(
                `Unexpected entry "${fullEntry}" created inside originally-absent directory "${dirSnap.path}".`
              );
              if (fs.lstatSync(fullEntry).isDirectory()) {
                for (const rel of collectNestedEntries(fullEntry)) {
                  unexpectedAdditions.push(path.join(fullEntry, rel));
                }
              }
            }
          }
          if (entries.length === 0) {
            unexpectedAdditions.push(dirSnap.path);
            issues.push(`Originally-absent directory "${dirSnap.path}" exists unexpectedly.`);
          }
        }
        continue;
      }

      if (!fs.existsSync(dirSnap.path)) {
        missingInitialEntries.push(dirSnap.path);
        issues.push(`Pre-existing directory "${dirSnap.path}" is missing.`);
        continue;
      }

      const stat = fs.lstatSync(dirSnap.path);
      if (process.platform !== 'win32') {
        const currentMode = stat.mode & 0o777;
        if (dirSnap.mode !== null && currentMode !== dirSnap.mode) {
          const msg = `Directory "${dirSnap.path}" mode drifted (expected 0${dirSnap.mode.toString(8)}, got 0${currentMode.toString(8)}).`;
          permissionOrOwnershipDrifts.push(msg);
          issues.push(msg);
        }
        if (
          dirSnap.uid !== null &&
          dirSnap.gid !== null &&
          (stat.uid !== dirSnap.uid || stat.gid !== dirSnap.gid)
        ) {
          const msg = `Directory "${dirSnap.path}" ownership drifted (expected ${dirSnap.uid}:${dirSnap.gid}, got ${stat.uid}:${stat.gid}).`;
          permissionOrOwnershipDrifts.push(msg);
          issues.push(msg);
        }
      }

      const currentEntries = readSortedEntries(dirSnap.path);
      const initialSet = new Set(dirSnap.initialEntries);
      const currentSet = new Set(currentEntries);

      for (const entry of currentEntries) {
        if (!initialSet.has(entry)) {
          const fullEntry = path.join(dirSnap.path, entry);
          if (!allowedPaths.has(fullEntry)) {
            unexpectedAdditions.push(fullEntry);
            let detail = `Unexpected entry "${fullEntry}" detected in "${dirSnap.path}".`;
            if (fs.lstatSync(fullEntry).isDirectory()) {
              const nested = collectNestedEntries(fullEntry);
              for (const rel of nested) {
                unexpectedAdditions.push(path.join(fullEntry, rel));
              }
              if (nested.length > 0) {
                detail += ` Nested contents: ${nested.join(', ')}.`;
              }
            }
            issues.push(detail);
          }
        }
      }

      for (const initialEntry of dirSnap.initialEntries) {
        if (!currentSet.has(initialEntry)) {
          const fullMissing = path.join(dirSnap.path, initialEntry);
          missingInitialEntries.push(fullMissing);
          issues.push(`Pre-existing entry "${fullMissing}" is missing.`);
        }
      }
    }

    return {
      ok: issues.length === 0,
      unexpectedAdditions,
      missingInitialEntries,
      permissionOrOwnershipDrifts,
      issues,
    };
  }

  public restoreAll(): RestoreVerificationResult {
    this.removeSignalHandlers();

    if (!fs.existsSync(this.journalPath)) {
      const activeRecoveryDirs = this.activeJournal?.recoveryDirectories || [];
      this.releaseLock();
      this.cleanupAbsentEmptyRecoveryDirs(activeRecoveryDirs);
      this.activeJournal = null;
      return {
        success: true,
        conflict: false,
        journalRetained: false,
        verifiedFiles: [],
        verifiedDirectories: [],
        unexpectedChanges: [],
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
        verifiedDirectories: [],
        unexpectedChanges: [],
        failures: [`Recovery journal unreadable: ${msg}`],
        recoveryInstructions: [
          `Inspect recovery journal manually at: ${this.journalPath}`,
        ],
      };
    }

    const verifiedFiles: string[] = [];
    const verifiedDirectories: string[] = [];
    const unexpectedChanges: string[] = [];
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

    // 1. Uninstall temporary canary plugins created during this transaction (never recursively force-delete non-empty dirs)
    for (const plug of journal.plugins) {
      if (plug.existedInitially) {
        continue;
      }
      try {
        if (fs.existsSync(plug.pluginDir)) {
          this.uninstallPluginCallback?.(plug.name);
        }
        if (fs.existsSync(plug.pluginDir)) {
          const remaining = readSortedEntries(plug.pluginDir);
          if (remaining.length === 0) {
            fs.rmdirSync(plug.pluginDir);
          } else {
            const nested = collectNestedEntries(plug.pluginDir);
            for (const rel of nested) {
              unexpectedChanges.push(path.join(plug.pluginDir, rel));
            }
            failures.push(
              `Temporary plugin directory "${plug.pluginDir}" remained non-empty after uninstall (${nested.join(', ')}); refused recursive deletion.`
            );
            recoveryInstructions.push(
              `Inspect and manually clean residual entries in temporary plugin directory: ${plug.pluginDir}`
            );
          }
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        failures.push(`Failed removing temporary plugin "${plug.name}": ${msg}`);
        recoveryInstructions.push(`Run plugin uninstall or inspect directory: ${plug.pluginDir}`);
      }
    }

    // 2. Restore non-conflicting tracked files with byte-for-byte + permission + ownership verification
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

        // Byte-for-byte + permission + ownership post-restoration verification
        if (!fs.existsSync(snap.path)) {
          failures.push(`Post-restoration check failed: "${snap.path}" missing after restore.`);
          recoveryInstructions.push(`Restore "${snap.path}" from "${this.journalPath}".`);
          continue;
        }
        const restoredBuf = fs.readFileSync(snap.path);
        const restoredStat = fs.statSync(snap.path);
        const restoredMode = restoredStat.mode & 0o777;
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
        if (
          process.platform !== 'win32' &&
          snap.uid !== null &&
          snap.gid !== null &&
          (restoredStat.uid !== snap.uid || restoredStat.gid !== snap.gid)
        ) {
          failures.push(
            `Ownership mismatch on "${snap.path}" (expected ${snap.uid}:${snap.gid}, got ${restoredStat.uid}:${restoredStat.gid}).`
          );
          recoveryInstructions.push(`Run chown ${snap.uid}:${snap.gid} "${snap.path}".`);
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

    // 3. Restore/verify watched directories (deepest-first; empty-only rmdirSync on absent dirs)
    const dirsDeepestFirst = [...(journal.directories || [])].sort(
      (a, b) => b.path.length - a.path.length
    );
    for (const dirSnap of dirsDeepestFirst) {
      if (dirSnap.kind === 'plugin_directory') {
        if (!fs.existsSync(dirSnap.path)) {
          verifiedDirectories.push(dirSnap.path);
        }
        continue;
      }

      const dirOk = this.verifyOrRestoreWatchedDirectory(
        dirSnap,
        conflictedPaths,
        unexpectedChanges,
        failures,
        recoveryInstructions
      );
      if (dirOk) {
        verifiedDirectories.push(dirSnap.path);
      }
    }

    let journalRetained = true;
    const preMetadataSuccess = failures.length === 0 && !conflict && unexpectedChanges.length === 0;

    if (preMetadataSuccess) {
      try {
        if (fs.existsSync(this.journalPath)) {
          fs.unlinkSync(this.journalPath);
        }
        journalRetained = fs.existsSync(this.journalPath);
      } catch {
        journalRetained = true;
      }
      this.releaseLock();

      if (!journalRetained && !fs.existsSync(this.lockPath)) {
        const recDirsDeepestFirst = [...(journal.recoveryDirectories || [])].sort(
          (a, b) => b.path.length - a.path.length
        );
        for (const recDir of recDirsDeepestFirst) {
          const recOk = this.verifyOrRestoreWatchedDirectory(
            recDir,
            conflictedPaths,
            unexpectedChanges,
            failures,
            recoveryInstructions
          );
          if (recOk) {
            verifiedDirectories.push(recDir.path);
          }
        }
        this.activeJournal = null;
      } else {
        if (journalRetained) {
          failures.push(`Failed removing recovery journal at "${this.journalPath}".`);
          recoveryInstructions.push(`Remove recovery journal manually: ${this.journalPath}`);
        }
        if (fs.existsSync(this.lockPath)) {
          failures.push(`Failed removing recovery lock at "${this.lockPath}".`);
          recoveryInstructions.push(`Remove recovery lock manually: ${this.lockPath}`);
        }
      }
    } else {
      this.releaseLock();
      recoveryInstructions.push(
        `Recovery journal retained at: ${this.journalPath}. Do not re-run global tests until resolved.`
      );
    }

    const finalSuccess =
      failures.length === 0 &&
      !conflict &&
      unexpectedChanges.length === 0 &&
      !journalRetained;

    return {
      success: finalSuccess,
      conflict,
      journalRetained,
      verifiedFiles,
      verifiedDirectories,
      unexpectedChanges,
      failures,
      recoveryInstructions,
    };
  }

  private loadCurrentJournal(): RecoveryJournal | null {
    if (this.activeJournal) {
      return this.activeJournal;
    }
    if (!fs.existsSync(this.journalPath)) {
      return null;
    }
    try {
      return JSON.parse(fs.readFileSync(this.journalPath, 'utf8')) as RecoveryJournal;
    } catch {
      return null;
    }
  }

  private verifyOrRestoreWatchedDirectory(
    dirSnap: DirectorySnapshotRecord,
    conflictedPaths: Set<string>,
    unexpectedChanges: string[],
    failures: string[],
    recoveryInstructions: string[]
  ): boolean {
    let dirOk = true;
    if (!dirSnap.existed) {
      if (!fs.existsSync(dirSnap.path)) {
        return true;
      }
      let entries: string[];
      try {
        entries = readSortedEntries(dirSnap.path);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        failures.push(`Failed inspecting directory "${dirSnap.path}": ${msg}`);
        recoveryInstructions.push(`Inspect directory manually: ${dirSnap.path}`);
        return false;
      }

      if (entries.length === 0) {
        try {
          fs.rmdirSync(dirSnap.path);
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          failures.push(`Failed removing empty directory "${dirSnap.path}": ${msg}`);
          recoveryInstructions.push(`Remove empty directory manually: rmdir "${dirSnap.path}"`);
          return false;
        }
        if (fs.existsSync(dirSnap.path)) {
          failures.push(`Post-restoration verification failed: expected "${dirSnap.path}" to be absent.`);
          recoveryInstructions.push(`Remove empty directory manually: rmdir "${dirSnap.path}"`);
          return false;
        }
        return true;
      }

      const nested = collectNestedEntries(dirSnap.path);
      const nonConflictEntries = nested.filter(
        (rel) => !conflictedPaths.has(path.join(dirSnap.path, rel))
      );
      for (const rel of nonConflictEntries) {
        unexpectedChanges.push(path.join(dirSnap.path, rel));
      }
      failures.push(
        `Originally-absent directory "${dirSnap.path}" is not empty after restoration (${nested.join(', ')}); refused recursive deletion.`
      );
      recoveryInstructions.push(
        `Inspect unexpected entries in "${dirSnap.path}" (${nested.map((r) => path.join(dirSnap.path, r)).join(', ')}) and remove them manually if safe.`
      );
      return false;
    }

    if (!fs.existsSync(dirSnap.path)) {
      failures.push(`Pre-existing directory "${dirSnap.path}" is missing after test.`);
      recoveryInstructions.push(
        `Recreate or restore missing directory "${dirSnap.path}" manually (expected mode ${dirSnap.mode !== null ? '0' + dirSnap.mode.toString(8) : 'default'}).`
      );
      return false;
    }

    try {
      let stat = fs.lstatSync(dirSnap.path);
      if (!stat.isDirectory()) {
        failures.push(`Expected "${dirSnap.path}" to remain a directory.`);
        recoveryInstructions.push(`Inspect non-directory replacement at "${dirSnap.path}".`);
        return false;
      }

      if (process.platform !== 'win32' && dirSnap.mode !== null) {
        const currentMode = stat.mode & 0o777;
        if (currentMode !== dirSnap.mode) {
          fs.chmodSync(dirSnap.path, dirSnap.mode);
          stat = fs.lstatSync(dirSnap.path);
          const restoredMode = stat.mode & 0o777;
          if (restoredMode !== dirSnap.mode) {
            dirOk = false;
            failures.push(
              `Permission mode mismatch on directory "${dirSnap.path}" (expected 0${dirSnap.mode.toString(8)}, got 0${restoredMode.toString(8)}).`
            );
            recoveryInstructions.push(`Run chmod 0${dirSnap.mode.toString(8)} "${dirSnap.path}".`);
          }
        }
      }

      if (
        process.platform !== 'win32' &&
        dirSnap.uid !== null &&
        dirSnap.gid !== null &&
        (stat.uid !== dirSnap.uid || stat.gid !== dirSnap.gid)
      ) {
        dirOk = false;
        failures.push(
          `Ownership mismatch on directory "${dirSnap.path}" (expected ${dirSnap.uid}:${dirSnap.gid}, got ${stat.uid}:${stat.gid}).`
        );
        recoveryInstructions.push(`Run chown ${dirSnap.uid}:${dirSnap.gid} "${dirSnap.path}".`);
      }

      const currentEntries = readSortedEntries(dirSnap.path);
      const initialSet = new Set(dirSnap.initialEntries);
      const currentSet = new Set(currentEntries);

      for (const entry of currentEntries) {
        if (!initialSet.has(entry)) {
          const fullEntry = path.join(dirSnap.path, entry);
          if (conflictedPaths.has(fullEntry)) {
            continue;
          }
          dirOk = false;
          unexpectedChanges.push(fullEntry);
          const isSubdir = fs.lstatSync(fullEntry).isDirectory();
          const nested = isSubdir ? collectNestedEntries(fullEntry) : [];
          for (const rel of nested) {
            unexpectedChanges.push(path.join(fullEntry, rel));
          }
          failures.push(
            `Unexpected entry "${fullEntry}" remained in "${dirSnap.path}"${nested.length > 0 ? ` (nested: ${nested.join(', ')})` : ''}.`
          );
          recoveryInstructions.push(
            `Inspect and remove unexpected ${isSubdir ? 'directory' : 'file'} manually if safe: "${fullEntry}"`
          );
        }
      }

      for (const initialEntry of dirSnap.initialEntries) {
        if (!currentSet.has(initialEntry)) {
          const fullMissing = path.join(dirSnap.path, initialEntry);
          if (conflictedPaths.has(fullMissing)) {
            continue;
          }
          dirOk = false;
          failures.push(`Pre-existing entry "${fullMissing}" is missing from "${dirSnap.path}".`);
          recoveryInstructions.push(
            `Investigate missing pre-existing entry "${fullMissing}". Journal metadata retained at "${this.journalPath}".`
          );
        }
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      dirOk = false;
      failures.push(`Failed restoring/verifying directory "${dirSnap.path}": ${msg}`);
      recoveryInstructions.push(`Inspect directory "${dirSnap.path}" manually.`);
    }

    return dirOk;
  }

  private cleanupAbsentEmptyRecoveryDirs(recoveryDirs: DirectorySnapshotRecord[]): void {
    const deepestFirst = [...recoveryDirs].sort((a, b) => b.path.length - a.path.length);
    for (const dirSnap of deepestFirst) {
      if (dirSnap.existed || !fs.existsSync(dirSnap.path)) {
        continue;
      }
      try {
        if (readSortedEntries(dirSnap.path).length === 0) {
          fs.rmdirSync(dirSnap.path);
        }
      } catch {
        // Ignore rollback directory cleanup errors when aborting early
      }
    }
  }

  private releaseLock(): void {
    if (!this.lockHeld && !fs.existsSync(this.lockPath)) {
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
