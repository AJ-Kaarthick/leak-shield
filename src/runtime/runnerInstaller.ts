import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

export type RunnerArtifactName = 'hookRunner.js' | 'agentBridge.js' | 'regexWorker.js';

export interface RunnerManifestEntry {
  version: string;
  sha256: string;
  updatedAt: string;
  nodePath?: string;
  nodeVersion?: string;
}

export interface RunnerManifest {
  schemaVersion: 1;
  runners: Partial<Record<RunnerArtifactName, RunnerManifestEntry>>;
}

export interface StageRunnerResult {
  success: boolean;
  runnerPath: string;
  sha256?: string;
  updated: boolean;
  error?: string;
}

export function getGlobalBinDir(customBinDir?: string): string {
  if (customBinDir && customBinDir.trim().length > 0) {
    return path.resolve(customBinDir.trim());
  }
  const envOverride = process.env.LEAK_SHIELD_BIN_DIR;
  if (envOverride && envOverride.trim().length > 0) {
    return path.resolve(envOverride.trim());
  }
  return path.join(os.homedir(), '.leakshield', 'bin');
}

function sha256(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

export function readRunnerManifest(binDir: string): RunnerManifest {
  const manifestPath = path.join(binDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    return { schemaVersion: 1, runners: {} };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as RunnerManifest;
    if (parsed && parsed.schemaVersion === 1 && parsed.runners) {
      return parsed;
    }
  } catch {
    // Fall back to empty manifest if unreadable
  }
  return { schemaVersion: 1, runners: {} };
}

function writeAtomicFile(targetPath: string, content: string, mode: number): void {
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
 * Stages or updates a standalone compiled runner into `~/.leakshield/bin/` atomically,
 * recording SHA-256 and version metadata in `manifest.json`.
 */
export function stageGlobalRunner(
  runnerName: RunnerArtifactName,
  sourceCodeOrPath: string,
  options?: {
    binDir?: string;
    version?: string;
    nodePath?: string;
    nodeVersion?: string;
    workerSourcePath?: string;
  }
): StageRunnerResult {
  const binDir = getGlobalBinDir(options?.binDir);
  const targetRunnerPath = path.join(binDir, runnerName);

  let runnerContent: string;
  let sourceIsFile = false;
  try {
    if (fs.existsSync(sourceCodeOrPath) && fs.statSync(sourceCodeOrPath).isFile()) {
      sourceIsFile = true;
      runnerContent = fs.readFileSync(sourceCodeOrPath, 'utf8');
    } else {
      runnerContent = sourceCodeOrPath;
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      success: false,
      runnerPath: targetRunnerPath,
      updated: false,
      error: `Failed to read runner source: ${msg}`,
    };
  }

  try {
    fs.mkdirSync(binDir, { recursive: true, mode: 0o755 });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      success: false,
      runnerPath: targetRunnerPath,
      updated: false,
      error: `Failed to create global runner directory "${binDir}": ${msg}`,
    };
  }

  const nextHash = sha256(runnerContent);
  let alreadyUpToDate = false;
  if (fs.existsSync(targetRunnerPath)) {
    try {
      const existingContent = fs.readFileSync(targetRunnerPath, 'utf8');
      if (sha256(existingContent) === nextHash) {
        alreadyUpToDate = true;
      }
    } catch {
      // Re-stage cleanly if unreadable
    }
  }

  try {
    if (!alreadyUpToDate) {
      writeAtomicFile(targetRunnerPath, runnerContent, 0o755);
    }

    const manifest = readRunnerManifest(binDir);
    manifest.runners[runnerName] = {
      version: options?.version || '1.1.0',
      sha256: nextHash,
      updatedAt: new Date().toISOString(),
      nodePath: options?.nodePath,
      nodeVersion: options?.nodeVersion,
    };
    writeAtomicFile(
      path.join(binDir, 'manifest.json'),
      `${JSON.stringify(manifest, null, 2)}\n`,
      0o644
    );

    // Stage companion static regexWorker.js beside hookRunner.js / agentBridge.js if present
    if (runnerName !== 'regexWorker.js') {
      const siblingWorker =
        options?.workerSourcePath ||
        (sourceIsFile ? path.join(path.dirname(sourceCodeOrPath), 'regexWorker.js') : undefined);
      if (siblingWorker && fs.existsSync(siblingWorker) && fs.statSync(siblingWorker).isFile()) {
        const workerRes = stageGlobalRunner('regexWorker.js', siblingWorker, {
          binDir,
          version: options?.version,
          nodePath: options?.nodePath,
          nodeVersion: options?.nodeVersion,
        });
        if (!workerRes.success) {
          return {
            success: false,
            runnerPath: targetRunnerPath,
            updated: false,
            error: workerRes.error,
          };
        }
      }
    }

    return {
      success: true,
      runnerPath: targetRunnerPath,
      sha256: nextHash,
      updated: !alreadyUpToDate,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      success: false,
      runnerPath: targetRunnerPath,
      updated: false,
      error: `Failed to stage runner "${runnerName}": ${msg}`,
    };
  }
}

/**
 * Formats a filesystem path safely for POSIX `sh` / Git-for-Windows MSYS `sh` single-quoted literals.
 * Backslashes are normalized to `/` so Windows paths work seamlessly in both Git `sh.exe` and Node.js.
 */
export function formatPosixSingleQuotedPath(rawPath: string): string {
  const forwardSlashed = rawPath.replace(/\\/g, '/');
  return `'${forwardSlashed.replace(/'/g, "'\\''")}'`;
}

/**
 * Formats an external Node command line safely across Windows (`cmd /c`) and POSIX (`sh -c`),
 * properly quoting paths containing spaces.
 */
export function formatNativeCommand(
  nodePath: string,
  scriptPath: string,
  args: string[] = [],
  platform: NodeJS.Platform = process.platform
): string {
  if (platform === 'win32') {
    const quoteWin = (val: string) => `"${val.replace(/"/g, '\\"')}"`;
    return [quoteWin(nodePath), quoteWin(scriptPath), ...args.map(quoteWin)].join(' ');
  }
  const quotePosix = (val: string) => `"${val.replace(/(["\\$`])/g, '\\$1')}"`;
  return [quotePosix(nodePath), quotePosix(scriptPath), ...args.map(quotePosix)].join(' ');
}
