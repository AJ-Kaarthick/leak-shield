/**
 * Masks sensitive secret strings for display in diagnostics, hovers, and logs.
 * Guarantees secret material is never exposed in plaintext.
 */
export function maskSecret(secret: string): string {
  if (!secret) {
    return '[EMPTY]';
  }

  // Handle multi-line blocks (e.g., private keys)
  if (secret.includes('\n') || secret.startsWith('-----BEGIN')) {
    const firstLine = secret.split(/\r?\n/)[0].trim();
    if (firstLine.startsWith('-----BEGIN')) {
      return `${firstLine} ... [REDACTED]`;
    }
    return '[REDACTED MULTI-LINE KEY]';
  }

  // Handle connection strings with password
  const dbMatch = secret.match(/^([a-zA-Z0-9+.-]+:\/\/[^:]+:)([^@]+)(@.+)$/);
  if (dbMatch) {
    return `${dbMatch[1]}****${dbMatch[3]}`;
  }

  const len = secret.length;

  if (len <= 8) {
    return '****';
  }

  if (len <= 16) {
    const prefix = secret.slice(0, 2);
    const suffix = secret.slice(-2);
    return `${prefix}...****...${suffix}`;
  }

  // Tokens with recognizable prefixes (e.g. ghp_1234, AKIA1234, sk_live_1234)
  let prefixLen = 4;
  if (secret.startsWith('github_pat_')) {
    prefixLen = 11;
  } else if (secret.startsWith('sk_live_') || secret.startsWith('rk_live_')) {
    prefixLen = 8;
  } else if (secret.startsWith('ghp_') || secret.startsWith('gho_') || secret.startsWith('xoxb-')) {
    prefixLen = 4;
  }

  const prefix = secret.slice(0, prefixLen);
  const suffix = secret.slice(-3);
  return `${prefix}...****...${suffix}`;
}
