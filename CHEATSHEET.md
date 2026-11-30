# privdetect Cheat Sheet

Quick reference for scanning local repositories, Git history/staged commits, and remote frontend JavaScript bundles.

---

## 1. Setup & Invocation

```bash
# Run from the project venv
.venv/bin/privdetect --help

# Or via Python module
.venv/bin/python -m privdetect --help

# Add to current shell PATH (or install globally via pipx)
export PATH="/home/bl33d/Desktop/privdetect/.venv/bin:$PATH"
# pipx install -e /home/bl33d/Desktop/privdetect
```

---

## 2. Local Codebase & Git Scanning (`--path`)

| Task | Command |
| :--- | :--- |
| Scan a directory (unredacted by default) | `privdetect --path ./my-repo` |
| Show surrounding context snippet column | `privdetect --path ./my-repo --verbose` |
| Mask secrets with asterisks (`****`) | `privdetect --path ./my-repo --redact` |
| Scan staged Git changes (pre-commit hook) | `privdetect --path . --staged --fail-on-findings` |
| Scan working tree + last 50 Git commits | `privdetect --path . --git-history` |
| Scan last 200 commits | `privdetect --path . --git-history --max-commits 200` |
| Ignore `.gitignore` rules | `privdetect --path . --no-gitignore` |
| Also flag staging/internal URLs locally | `privdetect --path . --include-internal-paths` |

---

## 3. Remote Web & JS Bundle Scanning (`--url`)

Discovers `<script src>`, `modulepreload`/`preload`/`prefetch` scripts, inline `<script>` tags, 1-hop dynamic JS chunks, and unpacks external `.js.map`, base64 inline, and URL-encoded inline sourcemaps.

| Task | Command |
| :--- | :--- |
| Scan a site's HTML, bundles & sourcemaps | `privdetect --url https://app.example.com` |
| Collect API endpoints, WebSockets & S3/GCS buckets | `privdetect --url https://app.example.com --recon` |
| Dump unpacked sourcemap sources to a local folder | `privdetect --url https://app.example.com --dump-sourcemaps ./dumped_src` |
| Scan a list of URLs from a file | `privdetect --urls-file targets.txt --recon --markdown audit.md` |
| Scan behind auth with custom headers | `privdetect --url https://staging.example.com -H "Cookie: session=..." -H "X-Env: staging"` |
| Scan through an HTTP/SOCKS proxy (e.g. Burp/mitmproxy) | `privdetect --url https://app.example.com --proxy http://127.0.0.1:8080` |
| Save JSON report of exposed bundle secrets | `privdetect --url https://app.example.com --json bundle-audit.json` |

---

## 4. Filtering, Thresholds & CI/CD

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--min-entropy <float>` | `3.8` | Minimum Shannon entropy for unknown token detection (`0.0–8.0`) |
| `--min-confidence <float>` | `0.45` | Minimum confidence score (`0.0–1.0`) to report |
| `--min-severity <level>` | `info` | Filter output (`info`, `low`, `medium`, `high`, `critical`) |
| `--allowlist <pattern>` | `none` | Suppress literal substring or regex (repeatable) |
| `--json <file>` | `none` | Export structured JSON report |
| `--sarif <file>` | `none` | Export SARIF v2.1.0 report (GitHub/GitLab Code Scanning) |
| `--markdown <file>` | `none` | Export shareable Markdown security audit report |
| `--write-baseline <file>` | `none` | Snapshot current findings' SHA-256 fingerprints |
| `--baseline <file>` | `none` | Suppress pre-existing baseline findings |
| `--fail-on-findings` | `false` | Exit with code `1` when findings exist |
| `--config <file>` | auto | Explicit path to `.privdetect.toml` |

```bash
# CI pipeline example (fail on high/critical leaks, output SARIF + redacted JSON)
privdetect --path . \
  --min-severity high \
  --redact \
  --json privdetect.json \
  --sarif privdetect.sarif \
  --fail-on-findings
```

---

## 5. Pre-Commit Hook Snippet

Add to `.git/hooks/pre-commit` (and `chmod +x .git/hooks/pre-commit`):

```bash
#!/usr/bin/env bash
exec /home/bl33d/Desktop/privdetect/.venv/bin/privdetect \
  --path . --staged --redact --fail-on-findings
```

---

## 6. Project Config (`.privdetect.toml`) & `.privdetectignore`

### `.privdetect.toml` (placed in repo root or passed via `--config`)

```toml
[privdetect]
min_entropy = 3.8
min_confidence = 0.50
min_severity = "medium"
redact = false
include_internal_paths = false
allowlist = [
  "DEV_ONLY_FIXTURE_",
  "^test_dummy_token_.*$",
]
ignore_paths = [
  "tests/fixtures/",
  "docs/**/*.md",
]

[[privdetect.rules]]
id = "INTERNAL_PARTNER_KEY"
name = "Partner API Key"
category = "custom_credential"
pattern = '\b(ptn_live_[A-Za-z0-9]{24,})\b'
severity = "critical"
base_weight = 0.94
secret_group = 1
```

### `.privdetectignore` (gitignore syntax, always respected)

```gitignore
fixtures/
*.mock.json
```

### Inline Line Suppression

```python
TEST_KEY = "ghp_example_token_for_local_testing_only"  # privdetect:ignore
```

---

## 7. Built-In Signature Coverage

When a secret is assigned (`KEY = value` or `"key": "value"`), `privdetect` automatically extracts the LHS key/variable name, renders `KEY = secret` in the table (and `"identifier"` in JSON / SARIF), and refines generic rules into specific types (e.g., `Database Password`, `JWT Signing Secret`, `Cryptographic Signing Key`).

- **Cloud & Infra**: AWS Access Key IDs (`AKIA...`/`ASIA...`) & Secret Access Keys, GCP / Firebase API keys (`AIza...`), Azure Storage connection strings, DigitalOcean (`dop_v1_` / `doo_v1_` / `dor_v1_`), Cloudflare API tokens, Heroku API keys, Terraform Cloud (`*.atlasv1.*`), HashiCorp Vault (`hvs.`), Doppler (`dp.*`), Databricks (`dapi...`), Supabase (`sb_secret_...`), Database URIs (`postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqps://`), HTTP Basic Auth URLs
- **AI & ML Providers**: OpenRouter (`sk-or-v1-...`), Groq (`gsk_...`), OpenAI (`sk-proj-...` / legacy), Anthropic (`sk-ant-...`), Hugging Face (`hf_...`), Replicate (`r8_...`), Perplexity (`pplx-...`), xAI (`xai-...`)
- **VCS, CI & Package Registries**: GitHub classic (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) & fine-grained (`github_pat_`) PATs, GitLab (`glpat-...`), npm (`npm_...`), PyPI (`pypi-...`)
- **Payments & SaaS**: Stripe (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `whsec_`), Shopify (`shpat_`, `shpca_`, `shppa_`), Square (`sq0atp-`, `sq0csp-`), SendGrid (`SG....`), Twilio (`SK...`), Mailchimp (`*-usXX`), Mailgun (`key-...`), Postman (`PMAK-...`), Linear (`lin_api_...`), Figma (`figd_...`), Sentry (`sntrys_...`)
- **Auth, Messaging & Keys**: JWTs (`eyJ...`), Slack webhooks & tokens (`xox[baprs]-...`), Discord webhooks & bot tokens, Telegram bot tokens (`123456789:AA...`), PEM/OpenSSH/PGP private key blocks, HTTP `Authorization: Bearer` headers, `X-API-Key` / JSON / `.env` secret assignments
- **Frontend Bundle Recon (`--url`)**: Internal/staging URLs and `/api/.../(internal|admin|private|debug|staff|metrics|system)/...` routes
