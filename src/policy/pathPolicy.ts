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

export interface PathResolutionFs {
  lstatSync: (p: string) => fs.Stats;
  realpathSync: (p: string) => string;
}

export interface LexicalAndRealPathResolution {
  lexicalPath: string;
  realPath?: string;
  brokenSymlink: boolean;
  unresolvableError?: string;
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

function normalizeExtendedWindowsPath(p: string, platform: NodeJS.Platform = process.platform): string {
  if (platform !== 'win32') {
    return p;
  }
  if (p.startsWith('\\\\?\\UNC\\')) {
    return `\\\\${p.slice('\\\\?\\UNC\\'.length)}`;
  }
  if (p.startsWith('\\\\?\\')) {
    return p.slice('\\\\?\\'.length);
  }
  return p;
}

export function normalizePathForPlatform(
  rawPath: string,
  platform: NodeJS.Platform = process.platform
): string {
  const expanded = expandTilde(rawPath);
  const pathImpl = platform === 'win32' ? path.win32 : path.posix;
  const resolved = pathImpl.resolve(normalizeExtendedWindowsPath(expanded, platform));
  return platform === 'win32' ? resolved.toLowerCase() : resolved;
}

export function isInsideRoot(
  targetPath: string,
  rootDir: string,
  platform: NodeJS.Platform = process.platform
): boolean {
  const pathImpl = platform === 'win32' ? path.win32 : path.posix;
  const normRoot = normalizePathForPlatform(rootDir, platform);
  const normTarget = normalizePathForPlatform(targetPath, platform);
  const rel = pathImpl.relative(normRoot, normTarget);
  return !rel.startsWith('..') && !pathImpl.isAbsolute(rel);
}

function splitRawSegments(rest: string, platform: NodeJS.Platform): string[] {
  const splitter = platform === 'win32' ? /[\\/]+/ : /\/+/;
  return rest.split(splitter).filter((s) => s.length > 0);
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * Resolves both lexical and real filesystem paths strictly left-to-right so
 * existing symlinks are always resolved BEFORE processing subsequent `..` segments
 * and nonexistent descendants resolve through their nearest existing ancestor.
 *
 * Broken symlinks or unresolvable existing components return `brokenSymlink: true`
 * and omit `realPath` rather than silently falling back to lexical containment.
 */
export function resolveLexicalAndRealPath(
  rawPath: string,
  baseDir?: string,
  fsOps?: PathResolutionFs
): LexicalAndRealPathResolution {
  const fsImpl: PathResolutionFs = fsOps ?? fs;
  const expanded = expandTilde(rawPath);
  const effectiveBase = baseDir ? expandTilde(baseDir) : process.cwd();
  const lexicalPath = normalizeExtendedWindowsPath(
    path.isAbsolute(expanded) ? path.resolve(expanded) : path.resolve(effectiveBase, expanded)
  );

  const absBase = path.isAbsolute(effectiveBase)
    ? effectiveBase
    : path.resolve(effectiveBase);
  const targetIsAbs = path.isAbsolute(expanded);
  const rootAnchor = path.parse(targetIsAbs ? expanded : absBase).root || path.parse(lexicalPath).root;

  const baseSegments = targetIsAbs
    ? []
    : splitRawSegments(absBase.slice(rootAnchor.length), process.platform);
  const targetSegments = targetIsAbs
    ? splitRawSegments(expanded.slice(rootAnchor.length), process.platform)
    : splitRawSegments(expanded, process.platform);
  const allSegments = [...baseSegments, ...targetSegments];

  let existingRealAncestor = normalizeExtendedWindowsPath(rootAnchor);
  if (rootAnchor !== '/') {
    try {
      existingRealAncestor = normalizeExtendedWindowsPath(fsImpl.realpathSync(rootAnchor));
    } catch (err: unknown) {
      return {
        lexicalPath,
        brokenSymlink: true,
        unresolvableError: `Cannot resolve filesystem root "${rootAnchor}": ${errorMessage(err)}`,
      };
    }
  }

  const pendingSegments: string[] = [];

  for (const seg of allSegments) {
    if (seg === '' || seg === '.') {
      continue;
    }

    if (seg === '..') {
      if (pendingSegments.length > 0) {
        pendingSegments.pop();
      } else {
        existingRealAncestor = path.dirname(existingRealAncestor);
      }
      continue;
    }

    if (pendingSegments.length > 0) {
      pendingSegments.push(seg);
      continue;
    }

    const candidate = path.join(existingRealAncestor, seg);
    let stat: fs.Stats;
    try {
      stat = fsImpl.lstatSync(candidate);
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'ENOENT') {
        pendingSegments.push(seg);
        continue;
      }
      return {
        lexicalPath,
        brokenSymlink: true,
        unresolvableError: `Cannot inspect path component "${candidate}": ${errorMessage(err)}`,
      };
    }

    try {
      existingRealAncestor = normalizeExtendedWindowsPath(fsImpl.realpathSync(candidate));
    } catch (err: unknown) {
      return {
        lexicalPath,
        brokenSymlink: true,
        unresolvableError: `Broken or unresolvable ${stat.isSymbolicLink() ? 'symlink' : 'path'} "${candidate}": ${errorMessage(err)}`,
      };
    }
  }

  const realPath =
    pendingSegments.length > 0
      ? path.join(existingRealAncestor, ...pendingSegments)
      : existingRealAncestor;

  return {
    lexicalPath,
    realPath,
    brokenSymlink: false,
  };
}

/**
 * Evaluates a target file read path against sensitive path rules, explicit exceptions,
 * and workspace symlink escape protections.
 *
 * Semantics:
 * - Resolves lexical and real paths independently via `resolveLexicalAndRealPath`.
 * - Evaluates sensitivePaths and sensitivePathExceptions against BOTH lexical and real paths,
 *   ensuring external home-directory files (~/.ssh/id_rsa, ~/.aws/credentials) are STILL blocked
 *   and workspace symlinks (including `escape/../secret` or nonexistent descendants) are caught.
 * - Never falls back silently to lexical containment when realpath resolution fails.
 * - Does NOT use `!` glob negation; exceptions are evaluated separately.
 * - Matching an exception (e.g., .env.example) NEVER disables content inspection.
 */
export class PathPolicy {
  private readonly sensitiveRegexes: Array<{ pattern: string; regex: RegExp }>;
  private readonly exceptionRegexes: Array<{ pattern: string; regex: RegExp }>;
  private readonly fsOps?: PathResolutionFs;

  constructor(config: PathPolicyConfig, fsOps?: PathResolutionFs) {
    this.fsOps = fsOps;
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
    const baseDir = options?.cwd ? expandTilde(options.cwd) : process.cwd();
    const resolution = resolveLexicalAndRealPath(targetPath, baseDir, this.fsOps);
    const lexicalPath = resolution.lexicalPath;

    const workspaceRoots = (options?.workspaceRoots || []).map((r) => path.resolve(expandTilde(r)));
    const isInsideWorkspaceLexical =
      workspaceRoots.length > 0 && workspaceRoots.some((root) => isInsideRoot(lexicalPath, root));

    if (resolution.brokenSymlink || !resolution.realPath) {
      return {
        allowedByPathPolicy: false,
        requiresContentScan: false,
        matchedSensitivePath: false,
        matchedException: false,
        symlinkEscape: true,
        brokenSymlink: true,
        externalPath: !isInsideWorkspaceLexical,
        lexicalPath,
        reason:
          resolution.unresolvableError ||
          `Broken or unresolvable symlink cannot be safely verified: ${lexicalPath}`,
      };
    }

    const realPath = resolution.realPath;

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
      const rootResolution = resolveLexicalAndRealPath(root, undefined, this.fsOps);
      if (rootResolution.brokenSymlink || !rootResolution.realPath) {
        return false;
      }
      return isInsideRoot(realPath, rootResolution.realPath);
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
