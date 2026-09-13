import * as fs from 'fs';
import * as path from 'path';

// Obvious binary file extensions to skip immediately
const BINARY_EXTENSIONS = new Set([
  // Executables & Libraries
  '.exe', '.dll', '.so', '.dylib', '.bin', '.class', '.pyc', '.pyo', '.o', '.obj', '.wasm',
  // Archives & Compressed
  '.zip', '.tar', '.gz', '.bz2', '.7z', '.rar', '.iso', '.dmg', '.tgz',
  // Images
  '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.tiff', '.webp', '.svgz',
  // Audio & Video
  '.mp3', '.mp4', '.avi', '.mov', '.mkv', '.wav', '.flac', '.ogg',
  // Documents & Fonts
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.woff', '.woff2', '.ttf', '.eot', '.otf',
  // Database & SQLite
  '.db', '.sqlite', '.sqlite3', '.parquet',
  // Lockfiles & Minified assets that cause high CPU without secrets
  '.map',
]);

/**
 * Converts a simple glob pattern into a regular expression.
 */
export function globToRegExp(pattern: string): RegExp {
  // Normalize Windows backslashes in pattern
  let normalized = pattern.replace(/\\/g, '/');

  // If pattern starts with **/, make leading path optional
  let regexStr = '';
  let i = 0;
  while (i < normalized.length) {
    const char = normalized[i];
    if (char === '*' && normalized[i + 1] === '*') {
      if (normalized[i + 2] === '/') {
        regexStr += '(?:.*/)?';
        i += 3;
        continue;
      } else {
        regexStr += '.*';
        i += 2;
        continue;
      }
    } else if (char === '*') {
      regexStr += '[^/]*';
    } else if (char === '?') {
      regexStr += '[^/]';
    } else if (['.', '(', ')', '+', '^', '$', '[', ']', '{', '}', '|'].includes(char)) {
      regexStr += '\\' + char;
    } else {
      regexStr += char;
    }
    i++;
  }

  return new RegExp(`(^|/)${regexStr}($|/)`, 'i');
}

export interface FileFilterOptions {
  maxFileSizeKB?: number;
  ignoredPatterns?: string[];
  workspaceRoot?: string;
}

export class FileFilter {
  private maxSizeBytes: number;
  private compiledIgnoreRegexes: RegExp[];
  private workspaceRoot?: string;

  constructor(options?: FileFilterOptions) {
    this.maxSizeBytes = (options?.maxFileSizeKB ?? 2048) * 1024;
    this.compiledIgnoreRegexes = (options?.ignoredPatterns ?? []).map(globToRegExp);
    this.workspaceRoot = options?.workspaceRoot ? path.resolve(options.workspaceRoot) : undefined;
  }

  public updateOptions(options: FileFilterOptions): void {
    if (options.maxFileSizeKB !== undefined) {
      this.maxSizeBytes = options.maxFileSizeKB * 1024;
    }
    if (options.ignoredPatterns !== undefined) {
      this.compiledIgnoreRegexes = options.ignoredPatterns.map(globToRegExp);
    }
    if (options.workspaceRoot !== undefined) {
      this.workspaceRoot = path.resolve(options.workspaceRoot);
    }
  }

  /**
   * Checks if an extension belongs to a known binary file.
   */
  public isBinaryExtension(filePath: string): boolean {
    const ext = path.extname(filePath).toLowerCase();
    return BINARY_EXTENSIONS.has(ext);
  }

  /**
   * Checks if a file path matches any of the ignored glob patterns.
   */
  public isIgnoredPath(filePath: string): boolean {
    const normalized = filePath.replace(/\\/g, '/');
    return this.compiledIgnoreRegexes.some((regex) => regex.test(normalized));
  }

  /**
   * Verifies that the given path is safely within the workspace boundary
   * and does not escape via parent traversal or external symlinks.
   */
  public isWithinWorkspace(targetPath: string): boolean {
    if (!this.workspaceRoot) {
      return true;
    }

    try {
      const resolvedTarget = path.resolve(targetPath);
      const relative = path.relative(this.workspaceRoot, resolvedTarget);
      if (relative.startsWith('..') || path.isAbsolute(relative)) {
        return false;
      }

      // Check realpath if it exists to guard against symlink escape
      if (fs.existsSync(resolvedTarget)) {
        const realTarget = fs.realpathSync(resolvedTarget);
        const realWorkspace = fs.realpathSync(this.workspaceRoot);
        const realRelative = path.relative(realWorkspace, realTarget);
        if (realRelative.startsWith('..') || path.isAbsolute(realRelative)) {
          return false;
        }
      }

      return true;
    } catch {
      return false;
    }
  }

  /**
   * Checks if a buffer contains null bytes in the first 1024 bytes (classic binary heuristic).
   */
  public isBinaryBuffer(buffer: Buffer): boolean {
    const checkLength = Math.min(buffer.length, 1024);
    for (let i = 0; i < checkLength; i++) {
      if (buffer[i] === 0) {
        return true;
      }
    }
    return false;
  }

  /**
   * Evaluates if a file on disk should be scanned.
   */
  public shouldScanFile(filePath: string): { scan: boolean; reason?: string } {
    if (this.workspaceRoot && !this.isWithinWorkspace(filePath)) {
      return { scan: false, reason: 'File is outside workspace boundary' };
    }

    if (this.isBinaryExtension(filePath)) {
      return { scan: false, reason: 'Binary file extension' };
    }

    if (this.isIgnoredPath(filePath)) {
      return { scan: false, reason: 'Matches ignored pattern' };
    }

    try {
      if (fs.existsSync(filePath)) {
        const stat = fs.statSync(filePath);
        if (stat.isDirectory()) {
          return { scan: false, reason: 'Is a directory' };
        }
        if (stat.size > this.maxSizeBytes) {
          return { scan: false, reason: `File size exceeds limit (${Math.round(stat.size / 1024)} KB)` };
        }

        // Check first 1024 bytes for null characters
        const fd = fs.openSync(filePath, 'r');
        const buffer = Buffer.alloc(Math.min(stat.size, 1024));
        fs.readSync(fd, buffer, 0, buffer.length, 0);
        fs.closeSync(fd);

        if (this.isBinaryBuffer(buffer)) {
          return { scan: false, reason: 'Binary content detected (null bytes)' };
        }
      }
    } catch (err) {
      return { scan: false, reason: 'Cannot access file' };
    }

    return { scan: true };
  }
}
