# clipguard

[中文说明](README_ZH.md)

A **zero-dependency**, pure-Rust local CLI that reversibly redacts sensitive data from your clipboard, logs, or `.env` files before you paste them into ChatGPT, Claude, Gemini, or any cloud LLM — then restores the AI's reply back to exact original values locally in one command.

## Why clipguard?

Every developer pastes stack traces, `.env` snippets, and server logs into cloud LLMs. Hand-redacting breaks every time: you miss one token, or the AI returns broken commands because you replaced everything with `***`.

`clipguard` solves both in milliseconds with **zero external crates** (pure Rust `std` only):

- **Deterministic placeholders**: repeated IPs or secrets reuse the exact same tag (`<IP_1>`, `<SECRET_1>`), so the LLM still understands topology and relationships.
- **Structure-preserving**: keeps `127.0.0.1` / `0.0.0.0` readable by default, keeps `API_KEY=<SECRET_1>`, `postgres://<SECRET_1>@<IP_1>:5432/db`, and `<HOME_1>/projects/app` intact.
- **Reversible local `0600` vault**: stored only on your machine at `~/.clipguard/session.json` with owner-only POSIX permissions; `clipguard clear` zeroes and unlinks it.
- **Auditable in 5 minutes**: ~1,100 lines of standard-library Rust, zero network calls, zero telemetry, ~600 KB single native binary.

## What It Detects

| Category | Placeholder | Examples Caught |
| :--- | :--- | :--- |
| API Keys & Tokens | `<SECRET_N>` | OpenAI (`sk-...`, `sk-proj-...`), Anthropic (`sk-ant-...`), OpenRouter (`sk-or-v1-...`), GitHub (`ghp_`, `github_pat_`), Google/Gemini (`AIza...`), AWS (`AKIA`/`ASIA`), Stripe (`sk_live_`, `pk_live_`, `rk_live_`, `whsec_`), Slack (`xox*`), HuggingFace (`hf_`), Groq (`gsk_`), Supabase (`sbp_`), JWT (`eyJ...`), `Bearer <token>`, `KEY=value` secrets |
| DB / Broker URLs | `<SECRET_N>` | `postgres://user:pass@host`, `mysql://`, `redis://`, `mongodb+srv://`, `amqp://` credentials |
| `.env` Files (`--env`) | `<SECRET_N>` | Auto-enabled on `.env` / `.env.*` files — masks all sensitive values while preserving safe scalars (`NODE_ENV=production`, `PORT=3000`, comments) |
| IPv4 Addresses | `<IP_N>` | Public & private IPv4 (preserves `127.0.0.1` / `0.0.0.0` unless `--include-loopback`) |
| Emails | `<EMAIL_N>` | Standard email addresses |
| Home Paths | `<HOME_N>` | `/Users/<user>`, `/home/<user>`, `C:\Users\<user>` (keeps relative path readable) |
| Phone Numbers | `<PHONE_N>` | 11-digit mobile numbers |
| Custom Terms (`--extra`) | `<CUSTOM_N>` | Any client name, internal hostname, or project codename |

## Build & Install

```bash
cargo test
cargo build --release
cp target/release/clipguard ~/.local/bin/clipguard
```

## Quick Start

### 1. macOS Clipboard Round-Trip (Daily Workflow)

```bash
# 1) Copy your error log or config
# 2) Redact clipboard in-place (raw secrets are never echoed)
clipguard mask --clip

# 3) Paste safely into your cloud LLM and copy the reply
# 4) Restore exact original values in clipboard
clipguard unmask --clip

# 5) Wipe local session vault when finished
clipguard clear
```

### 2. `.env` File & Pipe Workflows

```bash
# Auto-detects .env mode and writes safe copy
clipguard mask --file .env.production --out .env.safe

# Restore AI-edited file back to real values
clipguard unmask --file .env.edited --out .env.restored

# Pipe mode with custom sensitive term
cat error.log | clipguard mask --extra InternalProdHost > safe.log

# Dry-run scan (exits 1 if secrets detected; prints masked previews only)
clipguard scan --file config.yaml
```

### 3. Bind to Global macOS Hotkeys (`⌘⌥M` / `⌘⌥U`)

Two ready-to-use scripts with native macOS Notification Center banners are included in `scripts/`:
- `scripts/clipguard-mask-clip.sh`
- `scripts/clipguard-unmask-clip.sh`

**Setup in Apple Shortcuts (30 seconds):**
1. Open **Shortcuts.app** → click **+** → add action **Run Shell Script**.
2. Paste `/Users/<you>/projects/clipguard/scripts/clipguard-mask-clip.sh` (or run via `~/.local/bin/clipguard mask --clip`).
3. Click the **(i)** panel → **Use as Quick Action** → **Add Keyboard Shortcut** (e.g. `⌘⌥M`).
4. Repeat for `clipguard-unmask-clip.sh` (e.g. `⌘⌥U`).

## License

MIT
