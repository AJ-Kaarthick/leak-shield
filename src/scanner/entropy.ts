/**
 * Calculates the Shannon entropy of a string (in bits per character).
 * Higher entropy indicates greater randomness/unpredictability, typical of cryptographic keys/tokens.
 */
export function calculateShannonEntropy(str: string): number {
  if (!str || str.length === 0) {
    return 0;
  }

  const freq: Record<string, number> = {};
  for (let i = 0; i < str.length; i++) {
    const char = str[i];
    freq[char] = (freq[char] || 0) + 1;
  }

  let entropy = 0;
  const len = str.length;
  for (const char in freq) {
    const p = freq[char] / len;
    entropy -= p * Math.log2(p);
  }

  return entropy;
}

/**
 * Calculates entropy specifically over alphanumeric/base64 charset.
 */
export function isLikelyHighEntropySecret(value: string, threshold = 3.2): boolean {
  if (value.length < 12) {
    return false;
  }
  const entropy = calculateShannonEntropy(value);
  return entropy >= threshold;
}
