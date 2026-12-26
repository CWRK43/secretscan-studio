
<div align="center">

# ◆ SecretScan Studio

<p><strong>Graphical local secret scanner in Rust (Tauri) — drag, scan, mask, clean.</strong></p>

<p><code>Rust + Tauri</code> <code>Local only · no telemetry</code> <code>Masked findings</code> <code>EN / فارسی · real RTL</code> <code>MIT</code></p>

<p>⬇️ <a href="https://github.com/CWRK43/secretscan-studio/releases"><strong>Downloads</strong></a> · <a href="https://github.com/CWRK43/secretscan">CLI version</a> · <a href="https://cwrk43.github.io/">All tools &amp; guides</a> · <a href="README.fa.md">فارسی</a></p>

</div>

---


Drop a file or folder, and SecretScan Studio checks it on your own computer for leaked API keys, tokens and credentials — AWS, GitHub, GitLab, Slack, Discord, Telegram, Stripe, OpenAI, private keys, JWTs, database connection strings and high-entropy strings.

## For everyone

1. Choose a folder (for example a project or Downloads) or drop it on the window.
2. Read the results: red means act first. The real secret is never shown, only a masked preview.
3. If a finding is real, **rotate that key at its provider first** — cleaning the file alone is not enough.
4. Press Clean: secrets are replaced with `***REDACTED***` and a backup containing the original secrets stays next to each changed file — delete or secure it after.
5. Export the report as JSON or print it.

## Privacy and safety

- Local only: no account, no telemetry, no network requests.
- Secrets are masked in the interface, the report and logs; full values never leave the Rust core.
- Symlinks are never followed; binary and oversized (>10 MB) files are skipped.
- Minimal Tauri permissions (file dialog + drag-drop events) and a strict CSP.
- Redaction re-scans the file in Rust; byte ranges are never trusted from the UI.

## Limits, honestly

- Pattern/entropy detection cannot catch every format; a clean scan is not proof nothing leaked.
- Installers are unsigned, so Windows SmartScreen / macOS Gatekeeper may warn on first launch.
- The scanning core is shared with the SecretScan CLI and unit-tested; installers are built in CI.

## Development

```sh
cargo test -p secretscan-core
node tests/ui.test.js
# desktop app (needs Tauri prerequisites for your OS):
cargo tauri dev --config src-tauri/tauri.conf.json
```

MIT licensed.
