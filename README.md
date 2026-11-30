# privdetect

Modular, high-performance CLI security scanner for detecting leaked secrets, API credentials, and exposed internal endpoints in local codebases, Git repositories, and remote frontend JavaScript bundles.

See [CHEATSHEET.md](./CHEATSHEET.md) for a complete command and configuration reference.

## Features

- **Core Detection Engine**:
  - Shannon entropy analysis for hex, base64, and alphanumeric tokens (`--min-entropy`, default `3.8`).
  - 40+ built-in signatures covering AWS, GCP/Firebase, Azure Storage, DigitalOcean, Cloudflare, Heroku, Terraform Cloud, HashiCorp Vault, Doppler, Databricks, Supabase, OpenRouter, Groq, OpenAI, Anthropic, Hugging Face, Replicate, Perplexity, xAI, GitHub, GitLab, npm, PyPI, Stripe, Shopify, Square, SendGrid, Twilio, Mailchimp, Mailgun, Postman, Linear, Figma, Sentry, JWTs, Slack, Discord, Telegram, database URIs, HTTP Basic Auth URLs, PEM/OpenSSH/PGP private keys, Bearer/API key headers, JSON keys, and `.env` assignments.
  - Automatic LHS identifier extraction (`KEY = secret`) and semantic rule naming (`Database Password`, `JWT Signing Secret`, `Cryptographic Signing Key`, etc.).
  - Confidence scoring combining signature strength, Shannon entropy margin, and surrounding keyword context.
  - False-positive suppression for Git commit SHAs, UUIDs, base64 data URIs, SRI hashes, placeholders (`YOUR_API_KEY`, `sk-or-v1-xxxx...`), template expressions, relative asset paths, and code identifiers.
- **Local & Git Scanning (`--path`)**:
  - Honors `.gitignore` and `.privdetectignore`, skips `node_modules/`, `.git/`, `dist/`, lock files, images, archives, and binary files.
  - Supports `--staged` (pre-commit hook diff scanning) and `--git-history` (recent commit diffs with accurate hunk line numbers).
- **Remote Frontend Bundle Scanning (`--url`)**:
  - Fetches target HTML, discovers `<script src>`, `modulepreload`/`preload`/`prefetch` scripts, inline `<script>` blocks, and 1-hop dynamic JS chunks.
  - Unpacks external `.js.map`, base64 inline, and URL-encoded inline sourcemaps, and scans unminified source files for hardcoded credentials and internal/staging API paths.
  - Supports custom `-H`/`--header` and `--proxy`.
- **CI/CD & Configuration**:
  - Rich terminal tables with `--verbose` context snippets, optional `--redact` masking, `--json` and `--sarif` (v2.1.0) exports, `--min-severity`, `--fail-on-findings`, and `.privdetect.toml` custom rules/allowlists.

## Installation

```bash
# Install with pipx (recommended for global CLI usage)
pipx install git+https://github.com/<your-username>/privdetect.git

# Or clone and install locally
git clone https://github.com/<your-username>/privdetect.git
cd privdetect
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Quick Start

```bash
# Scan a local directory
privdetect --path ./my-project

# Pre-commit scan on staged Git changes
privdetect --path . --staged --fail-on-findings

# Scan a remote web application and export SARIF + redacted JSON
privdetect --url https://example.com --redact --json report.json --sarif report.sarif
```

## Pre-commit Integration

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/yahianshi/privdetect
    rev: v0.1.0
    hooks:
      - id: privdetect
```

## License

MIT — see [LICENSE](./LICENSE).
