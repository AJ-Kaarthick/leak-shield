<p align="center">
  <img src="images/icon.png" alt="Leak Shield Icon" width="128" height="128" />
</p>

# Leak Shield

**Leak Shield** is a local-first VS Code extension that detects credentials, API keys, private keys, tokens, and database secrets across three developer surfaces from **one canonical local policy** (`~/.leakshield/policy.json`):

1. **VS Code Editor**: Automatic background scanning, masked diagnostics, hovers, and conservative `.env` remediation.
2. **Git Pre-Commit Hooks**: Opt-in staged-index secret protection (`git show :<file>`).
3. **Antigravity CLI Agent Hooks**: Opt-in local hook bridge (`PreInvocation`, `PreToolUse`, `PostToolUse`) enforcing the same detectors, custom patterns, and sensitive-path boundaries.

---

## Why Leak Shield?

Configuring separate detection rules, regex allowlists, and ignore patterns across editor plugins, Git hooks, and AI-agent guardrails leads to drift and inconsistent protection. Leak Shield evaluates **one local `PolicyEngine` and one canonical `~/.leakshield/policy.json` file** across your editor, Git commits, and Antigravity CLI hook invocations:

- **One Shared Policy**: Configure built-in detectors, Shannon entropy thresholds, ignored globs, custom regex rules, and sensitive file rules once in `~/.leakshield/policy.json`.
- **Zero Leak Shield Network Calls or Telemetry**: Leak Shield's scanner, remediation engine, Git runner, and hook bridge operate strictly locally without external servers or analytics. *(When using Antigravity CLI, Antigravity retains its normal communications with your configured model provider.)*
- **Conservative Automation**: Automated code remediation only rewrites proven direct assignments and validates multi-file changes before applying edits; agent and path checks fail safely rather than guessing over symlinks or oversized payloads.

---

## How It Works

### 1. Automatic VS Code Workflow

> You do **not** need to invoke the Command Palette for normal editor scanning.

```text
1. Open / Edit / Save a File
           │
           ▼
2. Automatic Background Scan (Debounced via ~/.leakshield/policy.json)
           │
           ▼
3. Native Diagnostics Appear (Squiggles & Problems Panel, masked values)
           │
           ▼
4. Hover to Inspect (Detector, confidence, entropy, remediation advice)
           │
           ▼
5. Apply Quick Fix (Move to env var, Explain Finding, or Inline Ignore)
```

- **Status Bar Control Surface**: Click `$(shield) Leak Shield` (or `$(shield) N secrets`) in the status bar (`leak-shield.showMenu`) to access file/workspace remediation, rescans, Git protection toggles, Antigravity Agent Protection status/actions, policy file controls, and extension settings.

### 2. Shared Canonical Policy (`~/.leakshield/policy.json`)

Starting in v1.2.0, scanner, path, and agent rules live in **`~/.leakshield/policy.json`**:

- **One-Time Migration**: On first startup in v1.2.0 (when `~/.leakshield/policy.json` does not yet exist), Leak Shield migrates your **user-global** `leakShield.*` settings (`enabled`, `minEntropy`, `maxFileSizeKB`, `ignoredPatterns`, `customPatterns`). Repository-level `.vscode/settings.json` overrides are intentionally ignored so untrusted repositories cannot weaken global protections.
- **Policy Management Commands**:
  - `Leak Shield: Open Policy File` (`leak-shield.openPolicyFile`)
  - `Leak Shield: Validate / Reload Policy` (`leak-shield.validateReloadPolicy`)
  - `Leak Shield: Reset / Import Legacy Settings` (`leak-shield.resetOrImportPolicy`) — writes atomically and creates `policy.json.bak`.
- **Custom Regex Safety**: User patterns in `scanner.customPatterns` (up to 100 rules, 512 chars max) are statically checked for nested quantifiers and backreferences (`\1`–`\9`) and executed inside an isolated Node worker module (`eval: false`) bounded by `agentPolicy.customRegexTimeoutMs` (default `50 ms`).

---

## Supported Detections & File Types

| Category | Detector | Recognized Formats / Patterns |
| :--- | :--- | :--- |
| **Cloud Providers** | **AWS Credentials** | Access Key IDs (`AKIA...`, `ASIA...`, `ABIA...`, `ACCA...`) and paired Secret Access Keys |
| | **Google Cloud** | Google Cloud API Keys (`AIza...`) |
| **Version Control** | **GitHub Tokens** | Classic PATs (`ghp_...`), Fine-Grained PATs (`github_pat_...`), OAuth (`gho_...`), User/Server (`ghu_...`, `ghs_...`), and Refresh (`ghr_...`) tokens |
| **Cryptography** | **Private Keys** | PEM and OpenSSH private key blocks (`RSA`, `DSA`, `EC`, `OPENSSH`, `PGP`, `ENCRYPTED`), including JSON-escaped blocks |
| **SaaS & Services** | **Stripe** | Live Secret (`sk_live_...`), Restricted (`rk_live_...`), and Webhook (`whsec_...`) keys |
| | **Slack** | Bot (`xoxb-...`) and User (`xoxp-...`) tokens |
| | **Email & SMS** | SendGrid (`SG....`) and Twilio (`SK...`) API keys |
| | **AI Platforms** | OpenAI (`sk-...`) and Anthropic (`sk-ant-...`) API keys |
| | **Package Registries** | NPM (`npm_...`) and PyPI (`pypi-...`) tokens |
| **Authentication** | **JSON Web Tokens (JWT)** | 3-segment base64url tokens with verified JSON algorithm headers |
| **Databases** | **Database URLs** | Connection URIs with embedded non-placeholder passwords (`postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://`) |
| **Generic Heuristics** | **Generic Secret Assignments** | Variable assignments (`API_KEY = "..."`, `SECRET = "..."`, `token: "..."`) validated with Shannon entropy (≥ 3.2 bits/char) and placeholder filtering |
| **Custom Rules** | **Custom Patterns** | User-defined regular expressions in `policy.json` / settings |

Leak Shield scans text and source files across standard languages and config formats (`JSON`, `YAML`, `TOML`, `XML`, `Markdown`, `.env` templates), skipping binary extensions, buffers containing null bytes, and files exceeding `maxFileSizeKB`.

---

## Safe Secret Remediation

Leak Shield offers a conservative Quick Fix (`Move secret to environment variable`) and scope-aware bulk actions (`Remediate All Secrets in This File`, `Remediate All Secrets in Workspace`) through a unified QuickPick review preview before editing any files.

- **Supported Patterns**:
  - JS/TS direct assignments (`const API_KEY = "actual-secret";` → `const API_KEY = process.env.API_KEY;`)
  - JS/TS camelCase declarations (`const apiKey = "actual-secret";` → `const apiKey = process.env.API_KEY;`)
  - JS/TS object properties (`apiKey: "actual-secret"` → `apiKey: process.env.API_KEY`)
  - Python direct assignments (`API_KEY = "actual-secret"` → `API_KEY = os.environ["API_KEY"]`, offered **only** when `import os` already exists; imports are never auto-injected)
- **Intentionally Declined Patterns**: Embedded URLs, concatenated expressions, template literals, function arguments, array literals, ambiguous names (unless user-named), and `.env` files themselves.
- **Minimal Multi-File Coordination**: Pre-validates the full plan, modifies `.env` without clobbering existing keys, appends `${KEY}=` (no raw secret) to `.env.example`, checks whether `.env` is ignored by Git (without treating `.env.*` as proof that `.env` itself is ignored), and applies edits via one coordinated `WorkspaceEdit`.

---

## Optional Git Pre-Commit Protection

Enable via the contextual repository prompt, Status Bar menu, or Command Palette (`Leak Shield: Enable Git Protection` / `Enable Git Protection for All Workspaces`).

- **Requires Node.js ≥ 16.0.0** for the standalone global runner (`~/.leakshield/bin/hookRunner.js`).
- **Staged Index Only**: Scans staged blobs (`git diff --cached --name-only -z --diff-filter=ACMR` + `git show :<file>`), allowing unstaged working-tree drafts while blocking staged credentials with masked terminal summaries.
- **Policy Parity**: Uses the exact same `~/.leakshield/policy.json` (`customPatterns`, `ignoredPatterns`, `minEntropy`, `maxFileSizeKB`) as editor scanning.
- **Hook Coexistence & Dynamic Paths**: Resolves repository hooks dynamically via `git rev-parse --git-path hooks` (respecting `core.hooksPath`) and wraps Leak Shield inside `# BEGIN LEAK SHIELD PRE-COMMIT HOOK ... # END LEAK SHIELD PRE-COMMIT HOOK` markers so existing linters and hooks continue running untouched.

---

## Antigravity CLI Agent Protection (Opt-In)

Leak Shield provides an opt-in local bridge (`dist/agentBridge.js` + `dist/regexWorker.js`) for **Antigravity CLI**. Enabling Agent Protection requires explicit modal confirmation with a configuration diff preview and Node.js **≥ 20.0.0**.

### Setup, Verification & Removal

1. **Enable**: Click `$(shield) Leak Shield` in the Status Bar → **Agent Protection** → **Enable Antigravity Protection** (or run `leak-shield.enableAntigravityProtection`).
   - Stages `agentBridge.js` and `regexWorker.js` into `~/.leakshield/bin/`.
   - Creates a one-time backup at `~/.gemini/config/hooks.json.leakshield.bak` if `~/.gemini/config/hooks.json` already existed.
   - Adds **only** the top-level `"leak-shield"` entry in `~/.gemini/config/hooks.json`, preserving every sibling hook. Never writes workspace `.agents/hooks.json`.
   - Refuses to edit malformed JSON, non-object roots, or files modified concurrently since preview.
2. **Verify Loaded Hooks**: Run **Verify Loaded Hooks** (`leak-shield.verifyAntigravityHooks`) to execute read-only `agy -p "/hooks" --output-format json` asynchronously without blocking the Status Bar.
3. **Repair**: Run **Repair Agent Protection** (`leak-shield.repairAntigravityProtection`) if staged runner files or hook commands drift.
4. **Uninstall / Remove**: Run **Uninstall Agent Protection** (`leak-shield.uninstallAntigravityProtection`) to remove only `"leak-shield"` from `~/.gemini/config/hooks.json` cleanly while leaving sibling hooks intact.

### Protected Hook Events & Safety Boundaries

- **`PreInvocation`**: Scans `lastUserInput`. Violations emit `terminationBehavior: "terminate"` with a masked diagnostic message (when configured as `ask`, conservatively terminates because Antigravity `PreInvocation` has no interactive approval prompt). Prompts exceeding `maxPayloadBytes` (`512 KB` default) or worker timeouts are blocked as `incomplete` rather than passed as clean.
- **`PreToolUse`**:
  - Inspects `read_file`, `write_file`, `edit_file`, `run_command` (including nested `sh -c "..."`, input redirection, and environment dumps), and tool/MCP arguments.
  - Evaluates paths with strict left-to-right ancestor realpath traversal (`resolveLexicalAndRealPath`) so symlinks resolve before `..` collapses (for example, `workspace/escape/../secret.txt` is blocked even if `secret.txt` does not exist yet). Broken or unresolvable symlinks are denied without falling back to lexical containment.
  - Sensitive sample exceptions (`**/.env.example`, `**/.env.template`) exempt filename blocks only — content inspection still executes up to payload/size bounds.
  - Maps configured `ask` on sensitive findings to Antigravity `force_ask` so cached "Always Allow" grants cannot bypass confirmation.
- **`PostToolUse`**:
  - Scans tool output (`result`) and replaces secret-bearing output via `overwriteResult` (`[REDACTED by Leak Shield: ...]`) before it reaches the model.
  - Outputs exceeding `maxPayloadBytes` (`512 KB`), requests whose stdin payload exceeds `4 MB`, or timed-out custom-regex worker runs withhold the entire result with an explicit `overwriteResult` notice (never forwarding partially scanned prefixes).

### Plugin-Aware Ordering Inspection

Antigravity supports global hooks (`~/.gemini/config/hooks.json`), workspace hooks (`.agents/hooks.json`), and installed plugins. Leak Shield inspects installed plugins (`agy plugin list --json`, `~/.gemini/config/import_manifest.json`, `~/.gemini/config/plugins/`, and `<workspace>/.agents/plugins/`) with separate parsers for **Native Antigravity** and **Portable Agent Plugins 1.1.0** `$schema` formats:
- Disabled plugins and disabled hook groups are excluded from active conflict checks.
- Legacy `<pluginRoot>/hooks/hooks.json` emits an informational note only (ignored by Antigravity CLI).
- If any enabled sibling `PostToolUse` hook or unverified/malformed plugin hook is present, Leak Shield surfaces **`Output Redaction Ordering Unverified`**.

---

## Security Guarantees & Limitations

### What Leak Shield Guarantees Locally
- **No Leak Shield Telemetry or Network Requests**: Detection, remediation, Git pre-commit scanning, and hook bridge evaluation run locally with zero Leak Shield network calls. *(Antigravity retains its normal communications with configured model providers.)*
- **No Raw Secret Persistence**: Masked values only appear in diagnostics, hovers, QuickPicks, terminal output, and stdout JSON; canonical policy/recovery metadata never stores raw secret values.
- **No Unrestricted `eval: true` Workers**: Custom regexes execute in static `regexWorker.js` (`eval: false`) via `workerData` only when `customPatterns` is non-empty.

### Preserved Limitations (Read Carefully)
1. **Antigravity Desktop Status (`Configured / Independently Unverified`)**: Running `agy -p "/hooks"` verifies Antigravity CLI hook loading only. Because no independent non-interactive inspection mechanism exists for Antigravity Desktop loaded hooks, CLI verification never certifies Desktop execution.
2. **Portable Agent Plugins 1.1.0 Support Boundary**: Schema validation (`agy plugin validate --json` → `agentPluginsSpec: true`) was established, but **CLI runtime loading and execution of Portable 1.1.0 plugins remain unverified** in CLI `/hooks` output. Unrecognized or unverified active plugin schemas conservatively trigger `Output Redaction Ordering Unverified`.
3. **Last-Hook-Wins `PostToolUse` Ordering**: Per Antigravity's hook contract, when multiple matching `PostToolUse` hooks emit `overwriteResult`, the **last** hook wins. A later hook can overwrite Leak Shield's redaction; always heed `Output Redaction Ordering Unverified` warnings.
4. **Host Fail-Open Execution & Output Scope**: Under Antigravity's hook contract, malformed or timed-out hook commands fail open in the host (`agentBridge --health` and Status Bar verification expose broken runners/policies explicitly). `overwriteResult` prevents tool-output secrets from reaching model context, but does **not** erase prior terminal history, UI buffers, or external host logs.
5. **Cross-Platform Evidence Boundary**: All live Antigravity CLI (`v1.5.31`) end-to-end runs, Node `v16.20.2` Git runner runs, and performance benchmarks were executed on **Linux Mint 22.3**. macOS (`darwin`) and Windows (`win32`) coverage consists of unit/quoting/path-normalization/CLI-discovery fixtures only — no live macOS or Windows host testing or benchmarks have been run.
6. **Heuristic Detection Limits**: Static regexes and Shannon entropy do not guarantee 100% detection across arbitrary encodings or confirm whether a token is live.

---

## Measured Performance Baseline (Linux Mint 22.3)

Reproducible locally with `npm run benchmark:agent` (`tsx scripts/benchmarkAgent.ts` against production-built `dist/agentBridge.js` + `dist/regexWorker.js`; excluded from the VSIX).

- **Measured Host**: Linux Mint 22.3 (`linux x64`), `Intel(R) Core(TM) i3-1005G1 CPU @ 1.20GHz` (`4 cores`), Node.js `v24.24.0`, timestamp `2026-12-16T11:31:11.793Z`.
- **Policy Config**: `maxPayloadBytes=524288`, `customRegexTimeoutMs=50`, `minEntropy=3.2`, `maxFileSizeKB=2048`.
- **Cold vs. Warm Definitions**: *Cold* = first spawned `dist/agentBridge.js` invocation for a given scenario; *Warm* = `p50` / `p95` across the next 5 invocations (`n=9` for `--health`). These figures reflect this specific hardware and should not be treated as cross-machine guarantees.

### Startup, Worker Overhead, Memory & Parallel Throughput

| Metric | Measured Result |
| :--- | :--- |
| **Baseline `--health` startup (no scan)** | Cold `50.3 ms` \| Warm `p50 = 43.4 ms` \| Warm `p95 = 45.3 ms` |
| **In-process scan only (`PostToolUse 500 KB` built-in)** | `p50 = 17.3 ms` \| `p95 = 25.6 ms` |
| **Host memory (`500 KB` scan loop)** | `RSS = 104.02 MB` (`+7.22 MB` delta) \| `HeapUsed = 17.99 MB` (`+1.74 MB` delta) |
| **Custom worker spawn overhead (`1 KB` / `64 KB` clean)** | `PreInvocation` `41.4 / 39.2 ms` \| `PreToolUse` `36.6 / 34.5 ms` \| `PostToolUse` `39.5 / 52.1 ms` |
| **Bounded parallel pool (`30` spawns, concurrency `5`)** | `30/30` in `1064.6 ms` (**`28.18 calls/sec`**) \| `p50 = 147.7 ms` \| `p95 = 261.8 ms` |

### Spawned Event Latency Summary (`dist/agentBridge.js`)

| Event | Mode | 1 KB (Cold / p50 / p95) | 64 KB (Cold / p50 / p95) | 256 KB (Cold / p50 / p95) | 500 KB (Cold / p50 / p95) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `PreInvocation` | Built-in Clean / Secret | 48.3 / 46.0 / 49.7 ms \| 47.4 / 48.8 / 51.0 ms | 53.2 / 53.1 / 57.5 ms \| 51.7 / 51.3 / 53.9 ms | 62.1 / 64.2 / 68.6 ms \| 131.3 / 61.5 / 67.8 ms | 74.6 / 69.9 / 76.4 ms \| 73.7 / 68.2 / 80.6 ms |
| `PreInvocation` | Custom Worker Clean / Secret | 85.0 / 87.4 / 90.9 ms \| 93.3 / 86.9 / 89.2 ms | 95.0 / 92.3 / 98.0 ms \| 96.0 / 92.0 / 94.4 ms | 102.8 / 98.1 / 100.8 ms \| 104.7 / 97.6 / 104.8 ms | 107.9 / 110.1 / 116.4 ms \| 116.0 / 113.9 / 126.6 ms |
| `PreToolUse` | Built-in Clean / Secret | 54.8 / 52.8 / 57.0 ms \| 57.3 / 51.4 / 53.6 ms | 61.3 / 56.8 / 57.5 ms \| 67.9 / 53.5 / 55.6 ms | 64.2 / 64.7 / 67.1 ms \| 69.3 / 63.3 / 66.7 ms | 102.6 / 113.4 / 122.2 ms \| 87.6 / 74.7 / 77.5 ms |
| `PreToolUse` | Custom Worker Clean / Secret | 93.7 / 89.4 / 92.0 ms \| 89.5 / 91.2 / 112.7 ms | 93.8 / 91.3 / 94.8 ms \| 101.4 / 96.0 / 96.9 ms | 110.7 / 104.7 / 106.9 ms \| 106.4 / 108.7 / 188.3 ms | 114.9 / 115.2 / 120.0 ms \| 117.3 / 126.7 / 131.5 ms |
| `PostToolUse` | Built-in Clean / Secret | 62.2 / 52.5 / 61.4 ms \| 60.0 / 53.6 / 56.0 ms | 88.8 / 49.9 / 86.8 ms \| 50.8 / 51.6 / 65.8 ms | 72.2 / 57.9 / 62.1 ms \| 57.0 / 57.3 / 61.0 ms | 81.7 / 79.6 / 81.9 ms \| 76.6 / 76.6 / 77.6 ms |
| `PostToolUse` | Custom Worker Clean / Secret | 99.1 / 92.0 / 96.9 ms \| 100.9 / 88.8 / 90.5 ms | 114.1 / 102.0 / 104.1 ms \| 107.7 / 103.5 / 108.2 ms | 96.7 / 97.3 / 106.8 ms \| 108.8 / 115.9 / 117.7 ms | 114.2 / 110.4 / 113.1 ms \| 118.5 / 117.1 / 119.0 ms |

### Built-In 7-Detector Near-Miss Scaling Matrix (Median of 5 Runs)

| Detector | 64 KB | 256 KB | 512 KB | 512 / 64 Ratio |
| :--- | :--- | :--- | :--- | :--- |
| `aws-credentials` | 0.6 ms | 2.1 ms | 2.8 ms | 4.9x |
| `github-token` | 0.5 ms | 2.1 ms | 4.3 ms | 8.1x |
| `private-key` | 0.3 ms | 1.0 ms | 2.1 ms | 8.3x |
| `well-known-tokens` | 0.5 ms | 2.2 ms | 4.0 ms | 7.9x |
| `jwt-token` | 0.7 ms | 2.7 ms | 6.2 ms | 8.6x |
| `database-url-credentials` | 1.0 ms | 4.0 ms | 6.6 ms | 6.5x |
| `generic-secret` | 0.7 ms | 2.7 ms | 5.8 ms | 8.5x |

---

## Commands & Settings Reference

### Commands (`19` Command Palette Commands)

- **Core Scanning & UX**:
  - `Leak Shield: Show Menu` (`leak-shield.showMenu`)
  - `Leak Shield: Scan Current File` (`leak-shield.scanCurrentFile`)
  - `Leak Shield: Scan Workspace` (`leak-shield.scanWorkspace`)
  - `Leak Shield: Clear Diagnostics` (`leak-shield.clearDiagnostics`)
  - `Leak Shield: Explain Finding` (`leak-shield.explainFinding`)
- **Remediation**:
  - `Leak Shield: Remediate All Secrets in This File` (`leak-shield.remediateCurrentFile`)
  - `Leak Shield: Remediate All Secrets in Workspace` (`leak-shield.remediateWorkspace`)
- **Git Pre-Commit Protection**:
  - `Leak Shield: Enable Git Protection` (`leak-shield.enableGitProtection`)
  - `Leak Shield: Disable Git Protection` (`leak-shield.disableGitProtection`)
  - `Leak Shield: Enable Git Protection for All Workspaces` (`leak-shield.enableGitProtectionAll`)
  - `Leak Shield: Disable Git Protection for All Workspaces` (`leak-shield.disableGitProtectionAll`)
- **Canonical Policy**:
  - `Leak Shield: Open Policy File` (`leak-shield.openPolicyFile`)
  - `Leak Shield: Validate / Reload Policy` (`leak-shield.validateReloadPolicy`)
  - `Leak Shield: Reset / Import Legacy Settings` (`leak-shield.resetOrImportPolicy`)
- **Antigravity Agent Protection**:
  - `Leak Shield: Enable Antigravity Protection` (`leak-shield.enableAntigravityProtection`)
  - `Leak Shield: Repair Agent Protection` (`leak-shield.repairAntigravityProtection`)
  - `Leak Shield: Verify Loaded Hooks` (`leak-shield.verifyAntigravityHooks`)
  - `Leak Shield: Open Hooks Configuration` (`leak-shield.openAntigravityHooksConfig`)
  - `Leak Shield: Uninstall Agent Protection` (`leak-shield.uninstallAntigravityProtection`)

### Settings (`14` VS Code `leakShield.*` Settings)

| Setting | Default | Description |
| :--- | :--- | :--- |
| `leakShield.enabled` | `true` | Enable/disable Leak Shield scanning (migrated once to `~/.leakshield/policy.json` on v1.2.0 init). |
| `leakShield.scanOnSave` | `true` | Automatically scan files on save. |
| `leakShield.scanOnChange` | `true` | Debounced automatic scan on document edits. |
| `leakShield.scanOnOpen` | `true` | Automatically scan documents when opened. |
| `leakShield.debounceDelayMs` | `350` | Debounce delay in ms before scanning active edits. |
| `leakShield.severity` | `"warning"` | Diagnostic severity (`"warning"`, `"error"`, `"information"`). |
| `leakShield.maxFileSizeKB` | `2048` | Max file size in KB to scan (64–51200; canonical runtime value lives in `policy.json`). |
| `leakShield.ignoredPatterns` | `[...]` | Glob patterns excluded from scanning (canonical runtime list lives in `policy.json`). |
| `leakShield.minEntropy` | `3.2` | Shannon entropy threshold (1.0–8.0; canonical runtime value lives in `policy.json`). |
| `leakShield.customPatterns` | `[]` | Custom regex objects `{ id, name, regex, confidence?, description? }` (canonical runtime list lives in `policy.json`). |
| `leakShield.gitProtection.enabled` | `false` | Enable Git pre-commit protection in the workspace. |
| `leakShield.gitProtection.globalAutoEnable` | `false` | Auto-provision Git pre-commit protection for opened Git repositories. |
| `leakShield.gitProtection.promptDismissed` | `false` | Suppress the first-time Git protection prompt in this workspace. |
| `leakShield.agentProtection.cliPath` | `""` | Optional explicit path to the Antigravity CLI executable (`agy`) for `/hooks` verification. |

---

## Ignoring Findings & Illustrative Examples

- **Line Ignore**: `const demo = "AKIA...DEMO_KEY"; // leak-shield-ignore` (or `# leak-shield-ignore`)
- **File Ignore**: Place `// leak-shield-ignore-file` or `# leak-shield-ignore-file` at the top of a file.

```typescript
// Flagged synthetically constructed examples:
const awsExample = "AKIA" + "...[16-char ID]";
const dbExample = "postgres://appuser:" + "...[password]@db.internal:5432/production";

// Automatically suppressed non-secret placeholders:
const p1 = "your-api-key";
const p2 = "changeme";
```

---

## Upgrading from v1.1.0 & Troubleshooting

- **Upgrading Existing Users (`1.1.0` → `1.2.0`)**:
  - User-global `leakShield.*` scanner preferences migrate automatically once into `~/.leakshield/policy.json` if absent; existing `policy.json` files are preserved.
  - Existing Git pre-commit hooks remain intact while `~/.leakshield/bin/hookRunner.js` updates atomically on VS Code startup.
  - Antigravity hooks remain **opt-in**; users who have not enabled them will not have `~/.gemini/config/hooks.json` created or altered.
- **Invalid `policy.json`**: Leak Shield retains the last known valid configuration on invalid edits and warns cleanly. Run `Validate / Reload Policy` or restore from `~/.leakshield/policy.json.bak` (`Reset / Import Legacy Settings`).
- **Missing or Outdated Node Runtime**: Git hooks require Node `>= 16.0.0`; Antigravity Agent Bridge requires Node `>= 20.0.0`. Configure `agy` path via `leakShield.agentProtection.cliPath` if `agy` is outside standard `PATH` / `~/.local/bin/agy` / `/usr/local/bin/agy`.
- **`Hook Missing / Unhealthy` or Malformed `hooks.json`**: Use `Open Hooks Configuration` to fix syntax errors or `Repair Agent Protection` to re-stage `agentBridge.js` and `regexWorker.js`.
- **`Output Redaction Ordering Unverified`**: Run `Verify Loaded Hooks` and inspect sibling `PostToolUse` hooks or enabled plugins listed in the Status Bar menu; remove/reorder conflicting third-party `PostToolUse` hooks if strict `overwriteResult` enforcement is required.

---

## Installation & Development

### Installation
- **VS Code Marketplace**: Search **Leak Shield** in the VS Code Extensions view (`Ctrl+Shift+X` / `Cmd+Shift+X`) to install the currently published Marketplace release.
- **From a Local VSIX**: If you have `leak-shield-1.2.0.vsix` directly from the project owner (or built locally via `npm run build && npm run package`), run `Extensions: Install from VSIX...` in the Command Palette and select the `.vsix` file.
- **GitHub Releases**: Download v1.2.0 from [Releases](https://github.com/AJ-Kaarthick/leak-shield/releases) only once a GitHub Release with the `.vsix` asset attached has been published.

### Development, Testing & Benchmarks

```bash
git clone https://github.com/AJ-Kaarthick/leak-shield.git
cd leak-shield
npm install
npm test                  # Run offline unit & integration suite
npm run typecheck         # Type-check with TypeScript
npm run build             # Build extension, hookRunner, agentBridge & regexWorker bundles
npm run benchmark:agent   # Run reproducible local benchmark against dist/ bundles
npm run package           # Package VSIX via vsce
```

---

## Issues & License

- **Issues & Feedback**: [github.com/AJ-Kaarthick/leak-shield/issues](https://github.com/AJ-Kaarthick/leak-shield/issues)
- **License**: [MIT](LICENSE) © [ajkaarthick](https://github.com/AJ-Kaarthick)
