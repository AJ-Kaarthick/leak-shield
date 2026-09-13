# Leak Shield 🛡️

**Leak Shield** is a local, privacy-first VS Code extension designed to detect sensitive secrets, API keys, private keys, tokens, and database credentials before they are committed or leaked.

---

## Why Leak Shield?

Accidental credential exposure remains one of the most common and costly security mistakes in software development. Many existing scanning tools either rely on remote cloud APIs (which paradoxically send your proprietary source code to external servers), require cumbersome CI/CD integrations, or flood developers with noisy false positives.

**Leak Shield was built on three core tenets:**
1. **100% Local & Private**: Absolutely no telemetry, no cloud analysis, no network calls, and no storage of secrets.
2. **Low False Positives**: Heuristics prioritize high confidence over noisy guesswork. Obvious placeholders (`your-api-key`, `changeme`, `placeholder`, `test`) and standard code tokens are suppressed.
3. **Responsive Developer Experience**: Non-intrusive diagnostics directly inside your editor with instant debounced updates as you type.

---

## Key Features

- **Native Diagnostics**: Clear warnings with masked previews (e.g. `AKIA...****...PLE`) indicating the line and character range of detected secrets.
- **Deep Code Insight & Hovers**: Hover over any highlighted secret to inspect finding metadata, confidence levels, and specific remediation advice without exposing the raw secret.
- **Quick-Fix Code Actions**:
  - `Explain finding`: View detailed categorization, Shannon entropy, and safe remediation guidance.
  - `Ignore line`: Insert an inline ignore comment (`// leak-shield-ignore` or `# leak-shield-ignore`) with one click.
- **Workspace & File Commands**: Scan your active file or entire workspace on demand.
- **Safe Filtering**: Automatically skips binary files, minified bundles, lockfiles, huge files (configurable limit), and ignored directories (`node_modules`, `.git`, `dist`, etc.).
- **Extensible**: Add custom organizational regex patterns via VS Code settings.

---

## Supported Detections

Leak Shield includes built-in deterministic detectors for high-value credentials:

| Category | Detector | Description / Formats |
| :--- | :--- | :--- |
| **Cloud Providers** | **AWS Credentials** | AWS Access Key IDs (`AKIA...`, `ASIA...`, `ABIA...`, `ACCA...`) and paired Secret Access Keys |
| | **Google Cloud** | Google Cloud API Keys (`AIza...`) |
| **Version Control** | **GitHub Tokens** | Classic Personal Access Tokens (`ghp_...`), Fine-Grained PATs (`github_pat_...`), OAuth (`gho_...`), User/Server (`ghu_...`, `ghs_...`), and Refresh tokens (`ghr_...`) |
| **Cryptography** | **Private Keys** | PEM and OpenSSH private key blocks (`RSA`, `DSA`, `EC`, `OPENSSH`, `PGP`, `ENCRYPTED`), including escaped strings in JSON |
| **SaaS & Services** | **Stripe** | Live Secret Keys (`sk_live_...`), Restricted Keys (`rk_live_...`), and Webhook Secrets (`whsec_...`) |
| | **Slack** | Bot Tokens (`xoxb-...`) and User Tokens (`xoxp-...`) |
| | **Email & SMS** | SendGrid API Keys (`SG....`) and Twilio API Keys (`SK...`) |
| | **AI Platforms** | OpenAI API Keys (`sk-...`) and Anthropic API Keys (`sk-ant-...`) |
| | **Package Registries**| NPM Access Tokens (`npm_...`) and PyPI API Tokens (`pypi-...`) |
| **Authentication** | **JSON Web Tokens (JWT)**| Valid 3-segment base64url JWTs with valid JSON headers (`eyJ...`) |
| **Databases** | **Database URLs** | URIs containing embedded passwords (`postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://`) |
| **Generic Heuristics**| **Generic Credential Assignments** | Variable assignments (`API_KEY = "..."`, `SECRET = "..."`, `token: "..."`) filtered via Shannon entropy and placeholder suppression |
| **Custom Rules** | **Custom Patterns** | User-defined regex patterns configured in settings |

---

## Supported File Types

Leak Shield is syntax-agnostic and supports scanning across standard text and source files, including:
- JavaScript / TypeScript / JSX / TSX
- Python
- Go
- Rust
- Java / Kotlin
- C / C++ / C#
- JSON / YAML / TOML / XML
- Shell scripts (Bash, Zsh, Sh)
- Markdown & Plaintext
- Configuration & template files

*Binary files (executables, images, audio, video, archives, compiled bytecode) and files exceeding the size limit are automatically bypassed.*

---

## Privacy & Security Guarantees

Leak Shield is built with strict privacy and security invariants:
- **No Network Requests**: Zero external HTTP, WebSocket, or DNS requests. Works entirely offline in air-gapped environments.
- **No Telemetry or Tracking**: No analytics, tracking pixels, or metrics collection.
- **No Secret Storage**: Detected secret values are never saved to disk, temp files, state stores, or the clipboard.
- **Always Masked in Diagnostics**: Secret values are redacted in diagnostics, logs, hovers, and inspection dialogs (e.g. `AKIA...****...PLE`).
- **Workspace Boundary Safety**: Recursive scans stay strictly within the opened workspace and will not follow symlinks outside the workspace.
- **No Arbitrary Execution**: Never invokes external shell scripts or user-supplied binaries.

---

## Commands

Access these commands via the VS Code Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`):

- `Leak Shield: Scan Current File` — Scans the active editor document and updates diagnostics.
- `Leak Shield: Scan Workspace` — Performs a full workspace scan with progress reporting and cancellation.
- `Leak Shield: Clear Diagnostics` — Clears all active Leak Shield diagnostics.
- `Leak Shield: Explain Finding` — Displays a safe inspection panel explaining the selected finding and recommended remediation steps.

---

## Configuration

Customize Leak Shield via VS Code Settings (`leakShield.*`):

| Setting | Default | Description |
| :--- | :--- | :--- |
| `leakShield.enabled` | `true` | Enable or disable all secret scanning. |
| `leakShield.scanOnSave` | `true` | Automatically scan files upon saving. |
| `leakShield.scanOnChange` | `true` | Debounced live scanning while editing active documents. |
| `leakShield.scanOnOpen` | `true` | Automatically scan files when opened in editor. |
| `leakShield.debounceDelayMs` | `350` | Milliseconds to wait after keystrokes before triggering scan. |
| `leakShield.severity` | `"warning"` | Diagnostic severity: `"warning"`, `"error"`, or `"information"`. |
| `leakShield.maxFileSizeKB` | `2048` | Maximum file size in KB to scan (default 2 MB). |
| `leakShield.minEntropy` | `3.2` | Minimum Shannon entropy required for generic secret heuristics. |
| `leakShield.ignoredPatterns` | `[...]` | Glob patterns for paths to exclude (e.g. `node_modules`, `dist`). |
| `leakShield.customPatterns` | `[]` | Array of custom regex objects for organization-specific tokens. |

### Example Custom Pattern Configuration

```json
{
  "leakShield.customPatterns": [
    {
      "id": "acme-corp-token",
      "name": "ACME Internal Service Key",
      "regex": "acme_sec_[0-9a-zA-Z]{32}",
      "confidence": "high",
      "description": "Internal ACME microservice authorization token."
    }
  ]
}
```

---

## Ignoring Findings

### Line-Level Ignore
Append `// leak-shield-ignore` or `# leak-shield-ignore` to any flagged line:
```typescript
const testKey = "AKIAIOSFODNN7EXAMPLE"; // leak-shield-ignore
```

### File-Level Ignore
Add `// leak-shield-ignore-file` or `# leak-shield-ignore-file` to the first few lines of a file to bypass scanning for that entire file:
```typescript
// leak-shield-ignore-file
```

---

## Examples (Using Synthetic Credentials)

> **Note:** All credential examples below are synthetic, invalid test strings.

### AWS Access Key ID
```typescript
// Flagged: Possible AWS Access Key ID detected [HIGH confidence]
const awsKey = "AKIAIOSFODNN7EXAMPLE";
```

### GitHub Fine-Grained Token
```python
# Flagged: Possible GitHub Fine-Grained Personal Access Token detected [HIGH confidence]
# Example: github_pat_<22 chars>_<59 chars>
GITHUB_PAT = "github_pat_11AAAA...<59 chars redacted>..."
```

### Database URL with Password
```javascript
// Flagged: Database connection string containing embedded credentials [HIGH confidence]
const dbUrl = "postgres://appuser:SecretPass123456@db.internal:5432/production";
```

### Non-Flagged Placeholders (Low False-Positive Philosophy)
```typescript
// NOT flagged: Recognized placeholder values are suppressed
const key1 = "your-api-key";
const key2 = "changeme";
const key3 = "placeholder";
const key4 = "YOUR_API_KEY";
```

---

## Limitations & Disclaimer

- **Heuristic Nature**: Leak Shield utilizes static regex patterns, Shannon entropy analysis, and semantic heuristics. It **does not guarantee** that all secrets will be found, nor does it guarantee that flagged strings are active or valid on external services.
- **Defense in Depth**: Leak Shield is designed as a developer-side safety net to catch mistakes early. It should complement—not replace—pre-commit hooks, secret rotation policies, branch protection rules, and enterprise secret scanning.

---

## License

MIT © [ajkaarthick](https://github.com/ajkaarthick)
