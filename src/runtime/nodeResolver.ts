import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

export interface NodeResolutionResult {
  found: boolean;
  nodePath?: string;
  version?: string;
  major?: number;
  reason?: string;
  checkedCandidates: string[];
}

export interface NodeResolveOptions {
  minMajor?: number;
  overridePath?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
}

export function parseNodeMajorVersion(versionOutput: string): {
  valid: boolean;
  version?: string;
  major?: number;
} {
  const trimmed = versionOutput.trim();
  const match = trimmed.match(/^v?(\d+)\.(\d+)\.(\d+)/);
  if (!match) {
    return { valid: false };
  }
  const major = Number(match[1]);
  if (!Number.isInteger(major) || major < 0) {
    return { valid: false };
  }
  return {
    valid: true,
    version: `v${match[1]}.${match[2]}.${match[3]}`,
    major,
  };
}

function collectNvmCandidates(homeDir: string, platform: NodeJS.Platform): string[] {
  const candidates: string[] = [];
  if (platform === 'win32') {
    const nvmHome = process.env.NVM_HOME || path.join(homeDir, 'AppData', 'Roaming', 'nvm');
    if (fs.existsSync(nvmHome)) {
      try {
        const dirs = fs.readdirSync(nvmHome).sort().reverse();
        for (const d of dirs) {
          candidates.push(path.join(nvmHome, d, 'node.exe'));
        }
      } catch {
        // Ignore unreadable nvm dir
      }
    }
    return candidates;
  }

  const nvmVersions = path.join(homeDir, '.nvm', 'versions', 'node');
  if (fs.existsSync(nvmVersions)) {
    try {
      const dirs = fs
        .readdirSync(nvmVersions)
        .filter((d) => /^v?\d+/.test(d))
        .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
      for (const d of dirs) {
        candidates.push(path.join(nvmVersions, d, 'bin', 'node'));
      }
    } catch {
      // Ignore unreadable nvm dir
    }
  }
  return candidates;
}

function probePathCommand(platform: NodeJS.Platform, env: NodeJS.ProcessEnv): string[] {
  const cmd = platform === 'win32' ? 'where.exe' : 'which';
  try {
    const out = execFileSync(cmd, ['node'], {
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
 * Discovers and verifies an actual external standalone Node.js runtime.
 * Never assumes VS Code's Electron `process.execPath` is standalone Node.
 * Probes PATH plus common GUI-omitted installation directories across Windows/macOS/Linux.
 */
export function resolveNodeRuntime(options?: NodeResolveOptions): NodeResolutionResult {
  const minMajor = options?.minMajor ?? 16;
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const homeDir = os.homedir();

  const rawCandidates: string[] = [];

  if (options?.overridePath && options.overridePath.trim().length > 0) {
    rawCandidates.push(options.overridePath.trim());
  }

  // Only consider current process.execPath if NOT running inside Electron/VS Code
  const versions = process.versions as Record<string, string | undefined>;
  if (!versions.electron) {
    const exeName = path.basename(process.execPath).toLowerCase();
    if (exeName === 'node' || exeName === 'node.exe') {
      rawCandidates.push(process.execPath);
    }
  }

  // Probe OS PATH
  rawCandidates.push(...probePathCommand(platform, env));

  // Probe standard OS & version-manager directories (essential for macOS/Linux GUI launches)
  if (platform === 'win32') {
    const programFiles = env.ProgramFiles || 'C:\\Program Files';
    const programFilesX86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    const localAppData = env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local');
    rawCandidates.push(
      path.join(programFiles, 'nodejs', 'node.exe'),
      path.join(programFilesX86, 'nodejs', 'node.exe'),
      path.join(localAppData, 'Programs', 'node', 'node.exe')
    );
    if (env.NVM_SYMLINK) {
      rawCandidates.push(path.join(env.NVM_SYMLINK, 'node.exe'));
    }
    rawCandidates.push(...collectNvmCandidates(homeDir, platform));
  } else {
    rawCandidates.push(
      '/opt/homebrew/bin/node',
      '/usr/local/bin/node',
      '/usr/bin/node',
      path.join(homeDir, '.volta', 'bin', 'node'),
      path.join(homeDir, '.fnm', 'aliases', 'default', 'bin', 'node'),
      path.join(homeDir, '.asdf', 'shims', 'node'),
      ...collectNvmCandidates(homeDir, platform)
    );
  }

  const seen = new Set<string>();
  const checkedCandidates: string[] = [];
  let bestTooOld: { path: string; version: string; major: number } | undefined;

  for (const candidate of rawCandidates) {
    const resolved = path.resolve(candidate);
    if (seen.has(resolved)) {
      continue;
    }
    seen.add(resolved);

    if (!fs.existsSync(resolved)) {
      continue;
    }

    try {
      const stat = fs.statSync(resolved);
      if (!stat.isFile()) {
        continue;
      }
    } catch {
      continue;
    }

    checkedCandidates.push(resolved);

    try {
      const out = execFileSync(resolved, ['-v'], {
        encoding: 'utf8',
        timeout: 3000,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const parsed = parseNodeMajorVersion(out);
      if (!parsed.valid || parsed.major === undefined || !parsed.version) {
        continue;
      }

      if (parsed.major >= minMajor) {
        return {
          found: true,
          nodePath: resolved,
          version: parsed.version,
          major: parsed.major,
          checkedCandidates,
        };
      }

      if (!bestTooOld || parsed.major > bestTooOld.major) {
        bestTooOld = { path: resolved, version: parsed.version, major: parsed.major };
      }
    } catch {
      // Binary unusable or timed out; try next candidate
    }
  }

  if (bestTooOld) {
    return {
      found: false,
      nodePath: bestTooOld.path,
      version: bestTooOld.version,
      major: bestTooOld.major,
      reason: `Found Node.js ${bestTooOld.version} at ${bestTooOld.path}, but Node.js >= ${minMajor}.0.0 is required.`,
      checkedCandidates,
    };
  }

  return {
    found: false,
    reason: `No usable external Node.js (>= ${minMajor}.0.0) runtime found on PATH or standard install locations.`,
    checkedCandidates,
  };
}
