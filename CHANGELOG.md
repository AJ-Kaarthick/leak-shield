# Change Log

All notable changes to the "leak-shield" extension will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-09-13

### Added
- **Official Extension Icon**: Custom high-resolution shield icon featuring modern security aesthetics, subtle cyan/emerald neon accents, central lock, and code bracket motifs.
- **Marketplace Branding**: Dark theme gallery banner (`#0d1527`) for polished Visual Studio Code Marketplace presentation.

### Changed
- **Documentation**: Enhanced README visual header and presentation for Marketplace and GitHub.

## [1.0.0] - 2026-09-13

### Initial Release

#### Core Features
- **100% Local & Privacy-First**: Deterministic secret scanner that runs entirely offline with zero network calls, zero telemetry, and zero external services.
- **Automatic Background Scanning**: Debounced real-time scanning on document open, change, and save.
- **Native VS Code Diagnostics**:
  - Clear in-editor squiggly underlines and Problems panel integration.
  - Safe, masked previews for all detected secrets (e.g. `AKIA...****...PLE`, `postgres://user:****@host:5432/db`).
  - Configurable diagnostic severity level (`warning`, `error`, `information`).
- **Interactive UX**:
  - **Rich Hover Tooltips**: Inspect finding details, confidence level, Shannon entropy rating, and safe remediation advice without exposing raw secrets.
  - **Quick-Fix Code Actions**: Explain findings or insert inline ignore directives (`// leak-shield-ignore`, `# leak-shield-ignore`) with one click.
  - **Status Bar Integration**: Real-time shield indicator showing findings count in the active editor.

#### Built-in Detectors
- **AWS Credentials**: Access Key IDs (`AKIA`, `ASIA`, `ABIA`, `ACCA`) and paired Secret Access Keys.
- **GitHub Tokens**: Classic PATs (`ghp_`), Fine-Grained PATs (`github_pat_`), OAuth tokens (`gho_`), User/Server tokens (`ghu_`, `ghs_`), and Refresh tokens (`ghr_`).
- **Private Key Blocks**: PEM and OpenSSH private key blocks (`RSA`, `DSA`, `EC`, `OPENSSH`, `PGP`, `ENCRYPTED`), including JSON-escaped formats.
- **Service API Tokens**: Stripe (`sk_live_`, `rk_live_`, `whsec_`), Slack (`xoxb-`, `xoxp-`), Google Cloud (`AIza...`), SendGrid (`SG....`), Twilio (`SK...`), NPM (`npm_...`), OpenAI (`sk-...`), Anthropic (`sk-ant-...`), and PyPI (`pypi-...`).
- **JSON Web Tokens (JWT)**: Valid 3-segment base64url tokens with cryptographic algorithm header validation (`eyJ...`).
- **Database Connection Strings**: URIs with embedded passwords across PostgreSQL, MySQL, MongoDB, Redis, and AMQP.
- **Generic High-Entropy Secrets**: Variable assignments (`API_KEY`, `SECRET`, `token`, `password`) validated against Shannon entropy ($\ge 3.2$ bits/char) with false-positive suppression for placeholders (`your-api-key`, `changeme`, `placeholder`, `test`, `dummy`, etc.), URLs, and file paths.
- **Custom Patterns Engine**: Define proprietary regular expressions in VS Code settings (`leakShield.customPatterns`).

#### Commands
- `Leak Shield: Scan Current File` — Immediate on-demand scan of the active file.
- `Leak Shield: Scan Workspace` — Full recursive workspace scan with progress reporting and cancellation.
- `Leak Shield: Clear Diagnostics` — Clear all active diagnostics.
- `Leak Shield: Explain Finding` — Open a safe inspection panel summarizing finding details and remediation.

#### Smart Filtering & Boundaries
- **Binary Detection**: Automatically bypasses known binary file extensions and inspects the first 1024 bytes for null bytes.
- **Configurable File Size Limits**: Prevents editor lag by skipping files exceeding the threshold (default 2 MB).
- **Workspace Boundary Safety**: Ensures recursive scans stay strictly within the workspace root and denies out-of-bounds symlinks.
- **Default Ignores**: Excludes `node_modules`, `.git`, `dist`, `build`, `out`, `coverage`, lockfiles, and minified bundles.
