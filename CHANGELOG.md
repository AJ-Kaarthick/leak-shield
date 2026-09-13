# Change Log

All notable changes to the "leak-shield" extension will be documented in this file.

## [1.0.0] - 2026-09-12

### Initial Release
- **Privacy-First Secret Scanner**: Completely local, deterministic scanner with zero telemetry, zero network calls, and zero external services.
- **Pre-configured Detectors**:
  - AWS Access Key IDs (`AKIA...`, `ASIA...`, `ABIA...`, `ACCA...`) and Secret Access Keys
  - GitHub Tokens (Personal Access Tokens, Fine-grained PATs, OAuth, App tokens)
  - Private Key Blocks (RSA, DSA, EC, OPENSSH, PGP, Encrypted)
  - Well-Known Service Tokens (Slack, Stripe, Google API, Twilio, SendGrid, NPM)
  - JSON Web Tokens (JWT)
  - Database Connection Strings with embedded credentials (PostgreSQL, MySQL, MongoDB, Redis, AMQP)
  - Generic High-Entropy Credential Assignments with conservative Shannon entropy & placeholder suppression
- **Custom Patterns Support**: Define custom regex patterns via `leakShield.customPatterns` in VS Code settings.
- **Native VS Code Diagnostics**:
  - Masked, privacy-preserving diagnostic messages
  - Configurable severity (Warning, Error, Information)
  - Code Action quick-fixes: safe finding explanation & inline ignore comments
  - Rich hover tooltips providing remediation guidance without showing raw secret values
- **Commands**:
  - `Leak Shield: Scan Current File`
  - `Leak Shield: Scan Workspace` (with progress reporting)
  - `Leak Shield: Clear Diagnostics`
  - `Leak Shield: Explain Finding`
- **Smart Filtering**:
  - Binary file detection (extensions and null-byte header heuristic)
  - Configurable maximum file size limit (default 2 MB)
  - Common build/dependency directory ignores (`node_modules`, `.git`, `dist`, `coverage`, etc.)
  - Workspace boundary safety: traverses strictly within the workspace and ignores out-of-bounds symlinks.
