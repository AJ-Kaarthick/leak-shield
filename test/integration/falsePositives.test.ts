import * as assert from 'assert';
import { SecretScanner } from '../../src/scanner/scanner';

describe('False Positive & Placeholder Mitigation', () => {
  const scanner = new SecretScanner();

  it('does not flag standard URLs without credentials', () => {
    const code = `
      const siteUrl = "https://www.example.com/api/v1/users";
      const devHost = "http://localhost:3000/dashboard";
      const gitRemote = "https://github.com/octocat/Hello-World.git";
    `;
    const findings = scanner.scan(code);
    assert.strictEqual(findings.length, 0);
  });

  it('does not flag UUIDs or hash digests', () => {
    const code = `
      const userId = "c73bcdcc-2669-4bf6-81d3-e4ae73fb11fd";
      const sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    `;
    const findings = scanner.scan(code);
    assert.strictEqual(findings.length, 0);
  });

  it('does not flag environment variable reads or function calls', () => {
    const code = `
      const apiKey = process.env.API_KEY;
      const secret = config.getSecret('AWS_SECRET');
      const token = os.environ.get("GITHUB_TOKEN");
    `;
    const findings = scanner.scan(code);
    assert.strictEqual(findings.length, 0);
  });

  it('does not flag mock/dummy/placeholder values commonly found in tests', () => {
    const code = `
      const mockKey = "your-api-key-here";
      const testSecret = "dummy-secret-value";
      const placeholder = "YOUR_API_KEY";
      const exampleToken = "placeholder-token";
    `;
    const findings = scanner.scan(code);
    assert.strictEqual(findings.length, 0);
  });

  it('does not flag CSS, hex colors, or styling classes', () => {
    const code = `
      const color = "#1a2b3c";
      const classNames = "token-container secret-badge api-key-field";
    `;
    const findings = scanner.scan(code);
    assert.strictEqual(findings.length, 0);
  });

  it('does not flag common English sentences and docstrings containing secret keywords', () => {
    const code = `
      /**
       * This function validates the user api_key and checks that the secret token is not expired.
       */
      function validateToken(token: string) {
        return token.length > 0;
      }
    `;
    const findings = scanner.scan(code);
    assert.strictEqual(findings.length, 0);
  });
});
