import * as assert from 'assert';
import { calculateShannonEntropy, isLikelyHighEntropySecret } from '../../src/scanner/entropy';

describe('Shannon Entropy Calculator', () => {
  it('returns 0 for empty or null strings', () => {
    assert.strictEqual(calculateShannonEntropy(''), 0);
  });

  it('returns 0 for identical repeating characters', () => {
    assert.strictEqual(calculateShannonEntropy('aaaaaaaaaaaa'), 0);
  });

  it('returns low entropy for low-diversity strings', () => {
    const entropy = calculateShannonEntropy('abababababab');
    assert.ok(Math.abs(entropy - 1.0) < 0.05);
  });

  it('returns high entropy for pseudo-random cryptographic strings', () => {
    // 32 chars of mixed base64-like randomness
    const entropy = calculateShannonEntropy('8fK2p9LmQz5vX1wR4tY7nB0cE3jA6sD9');
    assert.ok(entropy > 4.0);
  });

  it('correctly evaluates isLikelyHighEntropySecret threshold', () => {
    assert.strictEqual(isLikelyHighEntropySecret('short', 3.2), false);
    assert.strictEqual(isLikelyHighEntropySecret('aaaaaaaaaaaaaaaaaaaa', 3.2), false);
    assert.strictEqual(isLikelyHighEntropySecret('k9LmQz5vX1wR4tY7nB0cE3jA6sD9', 3.2), true);
  });
});
