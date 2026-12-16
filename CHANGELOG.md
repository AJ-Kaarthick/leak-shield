# Change Log

All notable changes to the "leak-shield" extension will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-16

### Added
- **Canonical Portable Policy Engine (`~/.leakshield/policy.json`)**:
  - Shared VS Code-independent `PolicyEngine` (`src/policy/`) unifying VS Code scanning, Git pre-commit scanning, and AI-agent hook evaluation.
  - One-time startup migration from user-global `leakShield.*` settings (ignoring untrusted repository overrides).
  - Commands: `Leak Shield: Open Policy File` (`leak-shield.openPolicyFile`), `Leak Shield: Validate / Reload Policy` (`leak-shield.validateReloadPolicy`), and `Leak Shield: Reset / Import Legacy Settings` (`leak-shield.resetOrImportPolicy`) with atomic writes and `policy.json.bak` backups.
  - Static custom-regex ReDoS validation (`validateCustomRegexPattern`) and isolated static worker (`dist/regexWorker.js`, `eval: false`, zero dynamic `eval: true` worker evaluation).
- **Antigravity CLI Agent Protection Bridge (`PreInvocation`, `PreToolUse`, `PostToolUse`)**:
  - Standalone Node `>= 20` CLI bridge (`dist/agentBridge.js`) + `dist/regexWorker.js` supporting `--health`, stdin bounds (`4 MB`), prototype-pollution key stripping, and `--policy`.
  - Inspects `PreInvocation` prompts, `PreToolUse` (`read_file`, `write_file`, `edit_file`, `run_command` shells/env dumps, MCP tool arguments, `force_ask` confirmation support), and `PostToolUse` `overwriteResult` redaction and conservative full withholding (`> 512 KB` results, `> 4 MB` stdin payloads, or custom-regex timeouts).
- **Opt-In Global Hooks Installer, Verifier & Status Bar UI**:
  - Modal diff preview, one-time backup (`hooks.json.leakshield.bak`), atomic updates owning only `"leak-shield"` in `~/.gemini/config/hooks.json`, concurrent-edit detection, and repair/uninstall preserving unrelated hooks without touching workspace `.agents/hooks.json`.
  - Asynchronous non-blocking `agy -p "/hooks" --output-format json` verification, `leakShield.agentProtection.cliPath` setting, Status Bar Agent Protection section, and 5 commands (`enableAntigravityProtection`, `repairAntigravityProtection`, `verifyAntigravityHooks`, `openAntigravityHooksConfig`, `uninstallAntigravityProtection`).
- **Schema-Aware Plugin Discovery & Ordering Safety**:
  - Separate parsers for Native Antigravity plugin hooks and Portable Agent Plugins 1.1.0 `$schema` hooks, disabled plugin/handler exclusion, informational-only handling of legacy `<pluginRoot>/hooks/hooks.json`, and conservative `Output Redaction Ordering Unverified` status surfacing.
- **Reproducible Offline Benchmark Suite (`npm run benchmark:agent`)**:
  - Added `scripts/benchmarkAgent.ts` (excluded from VSIX via `.vscodeignore`) measuring cold/warm latency, worker startup delta, memory footprint, bounded 30-call throughput (`concurrency = 5`), and 7-detector 64 KB → 512 KB scaling against `dist/agentBridge.js` and `dist/regexWorker.js`.

### Security & Reliability
- **Git Hook Runner Parity**: Synced `dist/hookRunner.js` with `~/.leakshield/policy.json` (`customPatterns`, `ignoredPatterns`, `minEntropy`, `maxFileSizeKB`) while preserving Node `>= 16.0.0` compatibility (verified on Node `v16.20.2` and `v24.24.0` on Linux Mint 22.3).
- **Strict Ancestor `resolveLexicalAndRealPath`**: Walks path segments left-to-right before collapsing `..` (`workspace/escape/../secret.txt` blocked even for nonexistent targets), denies broken/unresolvable symlinks without silent lexical fallback, and handles Windows extended-prefix/case normalization and `%`/`!` path rejection in `quoteCommandPath`.
- **Linear Detector Fixes**: Replaced quadratic backtracking in `GenericSecretDetector` and `PrivateKeyDetector` (two-pass delimiter scan), achieving linear scaling across 64 KB–512 KB near-miss inputs.

### Known Scope & Limitations
- **Antigravity Desktop**: Remains `Configured / Independently Unverified`; CLI `/hooks` verification certifies CLI loading only.
- **Portable Agent Plugins 1.1.0**: Schema validation (`agy plugin validate --json`) succeeded, while CLI runtime loading/execution remains unverified in CLI `/hooks` output.
- **PostToolUse Ordering & Host Fail-Open**: Later matching `PostToolUse` hooks can override earlier `overwriteResult` outputs (`Output Redaction Ordering Unverified`); host hook timeouts/failures fail open per Antigravity's contract, and `overwriteResult` does not erase terminal history or external logs.
- **Platform Evidence**: Live Antigravity CLI `v1.5.31` runs, Node `v16.20.2` Git runner runs, and M3.4 benchmarks were executed on Linux Mint 22.3; macOS and Windows have unit/fixture coverage only.
- **Privacy Scope**: Leak Shield itself sends zero telemetry and makes zero network requests; Antigravity retains normal communications with configured model providers.

## [1.1.0] - 2026-09-19

### Added
- **Safe Secret → Environment Variable Remediation**:
  - Contextual Quick Fix action: "Move secret to environment variable".
  - Deterministic identifier conversion (`apiKey` → `API_KEY`, `databaseUrl` → `DATABASE_URL`).
  - Supports JavaScript/TypeScript direct assignments, camelCase declarations, and object properties.
  - Supports Python direct variable assignment (strictly requires an existing `import os` in the file; does not inject unverified imports).
  - Explicit non-remediation guards for embedded URLs, compound strings, concatenated expressions, template literals, function arguments, arrays, and existing `.env` files.
- **Bulk Secret Remediation**:
  - Scope-aware bulk actions: "Leak Shield: Remediate All Secrets in This File" (`leak-shield.remediateCurrentFile`) and "Leak Shield: Remediate All Secrets in Workspace" (`leak-shield.remediateWorkspace`).
  - Quick Fix action: "🛡️ Leak Shield: Remediate all secrets in this file (N secrets)..." offered when ≥ 2 remediable secrets are present in the active file.
  - Conservative bulk engine: safely transforms proven direct assignments while categorizing ambiguous identifiers (`x`, `temp`, generic tokens) and complex patterns into a clear "Skipped" section for manual review.
  - Automatic variable deduplication: reuses identical environment variables when the secret value matches; flags collisions when values differ.
  - Unified Reviewable Preview: native VS Code QuickPick detailing all proposed replacements, `.env` entries, `.env.example` templates, `.gitignore` status, and skipped findings with clear reasons.
  - Coordinated multi-file WorkspaceEdit with full pre-validation across workspace files.
- **Conservative / Minimal-Diff Edits**:
  - Precise string literal replacement preserving formatting, indentation, commas, semicolons, comments, and line endings.
  - Coordinated multi-file WorkspaceEdit with full pre-validation; never performs partial edits.
  - Safely appends or updates `.env` without destroying existing entries or comments; requires explicit confirmation for existing keys.
  - Creates or appends `.env.example` without ever exposing raw secrets.
  - Inspects `.gitignore` and offers minimal `.env` entry addition if `.env` is unignored.
- **Interactive Status Bar Menu & Unified Actions**:
  - Interactive status bar item (`$(shield) Leak Shield` or `$(shield) N secrets`) serving as a central control surface.
  - Clicking the status bar item or invoking `Leak Shield: Show Menu` (`leak-shield.showMenu`) opens a native QuickPick presenting contextual actions: file & workspace remediation, rescan, Git protection status & toggles, settings, and diagnostic clearing.
- **Reliable Automatic Background Scanning**:
  - Automatic activation on editor startup (`onStartupFinished`) ensuring background scanning is active immediately upon opening files without requiring manual command invocation.
  - Document version tracking deduplicates redundant scans during tab switches while immediately scanning newly opened, created, or modified documents.
- **Optional Git Pre-Commit Secret Protection**:
  - Commands: `Leak Shield: Enable Git Protection`, `Leak Shield: Disable Git Protection`, `Leak Shield: Enable Git Protection for All Workspaces`, and `Leak Shield: Disable Git Protection for All Workspaces`.
  - Contextual first-time repository detection prompt (`Enable for This Workspace`, `Enable for All Workspaces`, `Not Now`) with persistent non-nagging state.
  - Global auto-enable mode (`leakShield.gitProtection.globalAutoEnable`) to automatically provision repo-level protection whenever a Git repository is opened.
  - Actively resolves repository Git hooks path via `git rev-parse --git-path hooks` and respects `core.hooksPath`.
  - Scans staged content in the Git index (`git diff --cached --name-only -z --diff-filter=ACMR` and `git show :<file>`) rather than working-tree files.
  - Safe coexistence: inserts marked block (`# BEGIN LEAK SHIELD PRE-COMMIT HOOK ... # END LEAK SHIELD PRE-COMMIT HOOK`) and falls through cleanly when no secrets are detected, preserving third-party hooks, linters, and test suites.
  - Completely self-contained runner (`leak-shield-runner.js`) powered by the exact same scanner core, operating without VS Code dependencies.
  - Never outputs raw secrets when blocking commits.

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
- **Generic High-Entropy Secrets**: Variable assignments (`API_KEY`, `SECRET`, `token`, `password`) validated against Shannon entropy (≥ 3.2 bits/char) with false-positive suppression for placeholders (`your-api-key`, `changeme`, `placeholder`, `test`, `dummy`, etc.), URLs, and file paths.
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
