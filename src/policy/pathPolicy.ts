import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { globToRegExp } from '../scanner/fileFilter';
import { PathPolicyConfig } from './types';

export interface PathEvaluationResult {
  allowedByPathPolicy: boolean;
  requiresContentScan: boolean;
  matchedSensitivePath: boolean;
  matchedException: boolean;
  symlinkEscape: boolean;
  brokenSymlink: boolean;
  externalPath: boolean;
  lexicalPath: string;
  realPath?: string;
  reason?: string;
}

function normalizeForGlob(p: string): string {
  return p.replace(/\\/g, '/');
}

function expandTilde(rawPath: string): string {
  if (rawPath === '~') {
    return os.homedir();
  }
  if (rawPath.startsWith('~/') || rawPath.startsWith('~\\')) {
    return path.join(os.homedir(), rawPath.slice(2));
  }
  return rawPath;
}

function isInsideRoot(targetPath: string, rootDir: string): boolean {
  const rel = path.relative(path.resolve(rootDir), path.resolve(targetPath));
  return !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Evaluates a target file read path against sensitive path rules, explicit exceptions,
 * and workspace symlink escape protections.
 *
 * Semantics:
 * - Resolves lexical and realpath (`fs.realpathSync`) independently.
 * - Evaluates sensitivePaths and sensitivePathExceptions against BOTH lexical and real paths,
 *   ensuring external home-directory files (~/.ssh/id_rsa, ~/.aws/credentials) are STILL blocked
 *   and workspace symlinks targeting sensitive or out-of-bounds files are caught.
 * - Does NOT use `!` glob negation; exceptions are evaluated separately.
 * - Matching an exception (e.g., .env.example) NEVER disables content inspection.
 */
export class PathPolicy {
  private readonly sensitiveRegexes: Array<{ pattern: string; regex: RegExp }>;
  private readonly exceptionRegexes: Array<{ pattern: string; regex: RegExp }>;

  constructor(config: PathPolicyConfig) {
    this.sensitiveRegexes = (config.sensitivePaths || [])
      .filter((p) => typeof p === 'string' && p.trim().length > 0 && !p.trim().startsWith('!'))
      .map((pattern) => ({ pattern, regex: globToRegExp(pattern) }));

    this.exceptionRegexes = (config.sensitivePathExceptions || [])
      .filter((p) => typeof p === 'string' && p.trim().length > 0 && !p.trim().startsWith('!'))
      .map((pattern) => ({ pattern, regex: globToRegExp(pattern) }));
  }

  public evaluateReadPath(
    targetPath: string,
    options?: { cwd?: string; workspaceRoots?: string[] }
  ): PathEvaluationResult {
    const expanded = expandTilde(targetPath);
    const baseDir = options?.cwd ? path.resolve(options.cwd) : process.cwd();
    const lexicalPath = path.isAbsolute(expanded)
      ? path.resolve(expanded)
      : path.resolve(baseDir, expanded);

    const workspaceRoots = (options?.workspaceRoots || []).map((r) => path.resolve(r));
    const isInsideWorkspaceLexical =
      workspaceRoots.length > 0 && workspaceRoots.some((root) => isInsideRoot(lexicalPath, root));

    // Check symlink status and resolve realpath safely
    let realPath: string | undefined;
    let brokenSymlink = false;

    try {
      const lstat = fs.lstatSync(lexicalPath);
      if (lstat.isSymbolicLink() && !fs.existsSync(lexicalPath)) {
        brokenSymlink = true;
      } else {
        realPath = fs.realpathSync(lexicalPath);
      }
    } catch {
      // Path does not exist yet on disk; realPath remains undefined, lexical evaluation still applies
    }

    if (brokenSymlink) {
      return {
        allowedByPathPolicy: false,
        requiresContentScan: false,
        matchedSensitivePath: false,
        matchedException: false,
        symlinkEscape: true,
        brokenSymlink: true,
        externalPath: !isInsideWorkspaceLexical,
        lexicalPath,
        reason: `Broken or unresolvable symlink cannot be safely verified: ${lexicalPath}`,
      };
    }

    // 1. Check sensitive paths against BOTH lexicalPath and realPath
    const lexicalSensitive = this.findMatchingPattern(lexicalPath, this.sensitiveRegexes);
    const realSensitive = realPath
      ? this.findMatchingPattern(realPath, this.sensitiveRegexes)
      : undefined;

    const matchedSensitive = lexicalSensitive || realSensitive;

    if (matchedSensitive) {
      // Only exempt if BOTH lexical and real paths match an explicit exception
      // (prevents a symlink named `.env.example` pointing to `.env` from bypassing)
      const lexicalException = this.findMatchingPattern(lexicalPath, this.exceptionRegexes);
      const realException = realPath
        ? this.findMatchingPattern(realPath, this.exceptionRegexes)
        : lexicalException;

      if (lexicalException && realException) {
        // Path exemption NEVER skips content scanning!
        // Also still verify workspace symlink containment below.
        const escapeCheck = this.checkWorkspaceEscape(
          isInsideWorkspaceLexical,
          workspaceRoots,
          realPath
        );
        if (escapeCheck) {
          return {
            allowedByPathPolicy: false,
            requiresContentScan: false,
            matchedSensitivePath: true,
            matchedException: true,
            symlinkEscape: true,
            brokenSymlink: false,
            externalPath: !isInsideWorkspaceLexical,
            lexicalPath,
            realPath,
            reason: escapeCheck,
          };
        }

        return {
          allowedByPathPolicy: true,
          requiresContentScan: true,
          matchedSensitivePath: true,
          matchedException: true,
          symlinkEscape: false,
          brokenSymlink: false,
          externalPath: !isInsideWorkspaceLexical,
          lexicalPath,
          realPath,
        };
      }

      return {
        allowedByPathPolicy: false,
        requiresContentScan: false,
        matchedSensitivePath: true,
        matchedException: false,
        symlinkEscape:
          isInsideWorkspaceLexical && !!realSensitive && !lexicalSensitive,
        brokenSymlink: false,
        externalPath: !isInsideWorkspaceLexical,
        lexicalPath,
        realPath,
        reason: `File read denied by sensitive path policy (${matchedSensitive}).`,
      };
    }

    // 2. Prevent workspace symlink escapes even for files not matching sensitivePaths
    const escapeReason = this.checkWorkspaceEscape(
      isInsideWorkspaceLexical,
      workspaceRoots,
      realPath
    );
    if (escapeReason) {
      return {
        allowedByPathPolicy: false,
        requiresContentScan: false,
        matchedSensitivePath: false,
        matchedException: false,
        symlinkEscape: true,
        brokenSymlink: false,
        externalPath: false,
        lexicalPath,
        realPath,
        reason: escapeReason,
      };
    }

    // 3. External non-sensitive paths or safe workspace paths still require content scanning
    return {
      allowedByPathPolicy: true,
      requiresContentScan: true,
      matchedSensitivePath: false,
      matchedException: false,
      symlinkEscape: false,
      brokenSymlink: false,
      externalPath: workspaceRoots.length > 0 && !isInsideWorkspaceLexical,
      lexicalPath,
      realPath,
    };
  }

  private checkWorkspaceEscape(
    isInsideWorkspaceLexical: boolean,
    workspaceRoots: string[],
    realPath?: string
  ): string | undefined {
    if (!isInsideWorkspaceLexical || !realPath || workspaceRoots.length === 0) {
      return undefined;
    }

    const realInsideSomeRoot = workspaceRoots.some((root) => {
      try {
        const realRoot = fs.existsSync(root) ? fs.realpathSync(root) : path.resolve(root);
        return isInsideRoot(realPath, realRoot);
      } catch {
        return false;
      }
    });

    if (!realInsideSomeRoot) {
      return `Symlink target resolves outside workspace boundary: ${realPath}`;
    }

    return undefined;
  }

  private findMatchingPattern(
    filePath: string,
    entries: Array<{ pattern: string; regex: RegExp }>
  ): string | undefined {
    const normalized = normalizeForGlob(filePath);
    for (const entry of entries) {
      entry.regex.lastIndex = 0;
      if (entry.regex.test(normalized)) {
        return entry.pattern;
      }
    }
    return undefined;
  }
}
