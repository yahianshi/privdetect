"""Rule-based regex signatures for credentials, tokens, keys, and internal API paths."""

from __future__ import annotations

import re
from dataclasses import dataclass

from privdetect.models import Severity


@dataclass(frozen=True, slots=True)
class SecretRule:
    """Definition of a signature-based secret or sensitive endpoint rule."""

    rule_id: str
    name: str
    category: str
    pattern: re.Pattern[str]
    severity: Severity
    base_weight: float
    secret_group: int = 0
    multiline: bool = False
    description: str = ""


BUILTIN_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="AWS_ACCESS_KEY_ID",
        name="AWS Access Key ID",
        category="cloud_credential",
        pattern=re.compile(
            r"\b((?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})\b"
        ),
        severity=Severity.CRITICAL,
        base_weight=0.92,
        secret_group=1,
        description="Amazon Web Services Access Key ID.",
    ),
    SecretRule(
        rule_id="AWS_SECRET_ACCESS_KEY",
        name="AWS Secret Access Key",
        category="cloud_credential",
        pattern=re.compile(
            r"""(?i)(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|aws[_-]?secret)["']?"""
            r"""\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"""
        ),
        severity=Severity.CRITICAL,
        base_weight=0.88,
        secret_group=1,
        description="Amazon Web Services Secret Access Key assignment.",
    ),
    SecretRule(
        rule_id="GITHUB_CLASSIC_TOKEN",
        name="GitHub Personal Access Token (Classic)",
        category="vcs_token",
        pattern=re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,251})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="GitHub classic personal access, OAuth, user-to-server, or refresh token.",
    ),
    SecretRule(
        rule_id="GITHUB_FINE_GRAINED_PAT",
        name="GitHub Fine-Grained Personal Access Token",
        category="vcs_token",
        pattern=re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,255})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="GitHub fine-grained personal access token.",
    ),
    SecretRule(
        rule_id="STRIPE_LIVE_KEY",
        name="Stripe Live API Key",
        category="payment_credential",
        pattern=re.compile(r"\b([sr]k_live_[0-9a-zA-Z]{24,99})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="Stripe live secret or restricted API key.",
    ),
    SecretRule(
        rule_id="STRIPE_TEST_KEY",
        name="Stripe Test API Key",
        category="payment_credential",
        pattern=re.compile(r"\b([sr]k_test_[0-9a-zA-Z]{24,99})\b"),
        severity=Severity.MEDIUM,
        base_weight=0.82,
        secret_group=1,
        description="Stripe test secret or restricted API key.",
    ),
    SecretRule(
        rule_id="STRIPE_WEBHOOK_SECRET",
        name="Stripe Webhook Signing Secret",
        category="payment_credential",
        pattern=re.compile(r"\b(whsec_[0-9a-zA-Z]{24,99})\b"),
        severity=Severity.HIGH,
        base_weight=0.88,
        secret_group=1,
        description="Stripe webhook endpoint signing secret.",
    ),
    SecretRule(
        rule_id="JWT_TOKEN",
        name="JSON Web Token (JWT)",
        category="auth_token",
        pattern=re.compile(
            r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
        ),
        severity=Severity.HIGH,
        base_weight=0.84,
        secret_group=1,
        description="Hardcoded JSON Web Token with header, payload, and signature.",
    ),
    SecretRule(
        rule_id="SLACK_WEBHOOK",
        name="Slack Incoming Webhook URL",
        category="webhook",
        pattern=re.compile(
            r"(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,})"
        ),
        severity=Severity.HIGH,
        base_weight=0.92,
        secret_group=1,
        description="Slack incoming webhook endpoint URL.",
    ),
    SecretRule(
        rule_id="SLACK_TOKEN",
        name="Slack API Token",
        category="messaging_token",
        pattern=re.compile(r"\b(xox[baprs]-[0-9]{8,}-[0-9A-Za-z-]{16,})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.92,
        secret_group=1,
        description="Slack bot, user, or app API token.",
    ),
    SecretRule(
        rule_id="DISCORD_WEBHOOK",
        name="Discord Webhook URL",
        category="webhook",
        pattern=re.compile(
            r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{16,22}/[A-Za-z0-9_-]{32,128})"
        ),
        severity=Severity.HIGH,
        base_weight=0.92,
        secret_group=1,
        description="Discord channel webhook URL.",
    ),
    SecretRule(
        rule_id="PRIVATE_KEY_BLOCK",
        name="Private Key Block (SSH/RSA/EC/PGP)",
        category="private_key",
        pattern=re.compile(
            r"(-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
            r"[\s\S]{20,}?"
            r"-----END (?:RSA |OPENSSH |EC |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"
        ),
        severity=Severity.CRITICAL,
        base_weight=0.98,
        secret_group=1,
        multiline=True,
        description="PEM/PGP/OpenSSH private key material block.",
    ),
    SecretRule(
        rule_id="OPENROUTER_API_KEY",
        name="OpenRouter API Key",
        category="ai_credential",
        pattern=re.compile(r"\b(sk-or-v1-[0-9a-fA-F]{32,128})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="OpenRouter API key.",
    ),
    SecretRule(
        rule_id="GROQ_API_KEY",
        name="Groq API Key",
        category="ai_credential",
        pattern=re.compile(r"\b(gsk_[A-Za-z0-9]{40,80})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="GroqCloud inference API key.",
    ),
    SecretRule(
        rule_id="OPENAI_API_KEY",
        name="OpenAI API Key",
        category="ai_credential",
        pattern=re.compile(
            r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,200}|"
            r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b"
        ),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="OpenAI project, service-account, or legacy secret key.",
    ),
    SecretRule(
        rule_id="ANTHROPIC_API_KEY",
        name="Anthropic API Key",
        category="ai_credential",
        pattern=re.compile(r"\b(sk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{40,160})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.96,
        secret_group=1,
        description="Anthropic Claude API key.",
    ),
    SecretRule(
        rule_id="HUGGINGFACE_TOKEN",
        name="Hugging Face Access Token",
        category="ai_credential",
        pattern=re.compile(r"\b(hf_[A-Za-z0-9]{30,60})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="Hugging Face user or organization access token.",
    ),
    SecretRule(
        rule_id="REPLICATE_API_TOKEN",
        name="Replicate API Token",
        category="ai_credential",
        pattern=re.compile(r"\b(r8_[A-Za-z0-9]{36,50})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="Replicate API authentication token.",
    ),
    SecretRule(
        rule_id="PERPLEXITY_API_KEY",
        name="Perplexity API Key",
        category="ai_credential",
        pattern=re.compile(r"\b(pplx-[0-9a-fA-F]{40,64})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="Perplexity AI API key.",
    ),
    SecretRule(
        rule_id="XAI_API_KEY",
        name="xAI (Grok) API Key",
        category="ai_credential",
        pattern=re.compile(r"\b(xai-[A-Za-z0-9_-]{40,100})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="xAI API key.",
    ),
    SecretRule(
        rule_id="GITLAB_PAT",
        name="GitLab Personal Access Token",
        category="vcs_token",
        pattern=re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,64})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="GitLab personal, project, or group access token.",
    ),
    SecretRule(
        rule_id="DIGITALOCEAN_TOKEN",
        name="DigitalOcean Access Token",
        category="cloud_credential",
        pattern=re.compile(r"\b(do[pro]_v1_[0-9a-f]{64})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.96,
        secret_group=1,
        description="DigitalOcean personal, OAuth, or refresh token.",
    ),
    SecretRule(
        rule_id="CLOUDFLARE_API_TOKEN",
        name="Cloudflare API Token",
        category="cloud_credential",
        pattern=re.compile(
            r"(?i)(?:cloudflare|cf)[_-]?(?:api[_-]?)?token[\"']?"
            r"""\s*[:=]\s*["']?([A-Za-z0-9_-]{40})["']?"""
        ),
        severity=Severity.HIGH,
        base_weight=0.88,
        secret_group=1,
        description="Cloudflare API token assignment.",
    ),
    SecretRule(
        rule_id="AZURE_STORAGE_CONNECTION_STRING",
        name="Azure Storage Connection String",
        category="cloud_credential",
        pattern=re.compile(
            r"(DefaultEndpointsProtocol=https?;AccountName=[^;\s\"']+;"
            r"AccountKey=[A-Za-z0-9+/=]{40,100})"
        ),
        severity=Severity.CRITICAL,
        base_weight=0.96,
        secret_group=1,
        description="Microsoft Azure Storage account connection string with AccountKey.",
    ),
    SecretRule(
        rule_id="HEROKU_API_KEY",
        name="Heroku API Key",
        category="cloud_credential",
        pattern=re.compile(
            r"(?i)heroku[_-]?(?:api[_-]?)?(?:key|token)[\"']?"
            r"""\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']?"""
        ),
        severity=Severity.HIGH,
        base_weight=0.88,
        secret_group=1,
        description="Heroku platform API key.",
    ),
    SecretRule(
        rule_id="TERRAFORM_CLOUD_TOKEN",
        name="Terraform Cloud / Enterprise Token",
        category="infra_credential",
        pattern=re.compile(r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.96,
        secret_group=1,
        description="HashiCorp Terraform Cloud API token.",
    ),
    SecretRule(
        rule_id="HASHICORP_VAULT_TOKEN",
        name="HashiCorp Vault Service Token",
        category="infra_credential",
        pattern=re.compile(r"\b(hvs\.[A-Za-z0-9_-]{24,120})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="HashiCorp Vault service token.",
    ),
    SecretRule(
        rule_id="DOPPLER_TOKEN",
        name="Doppler Secret Manager Token",
        category="infra_credential",
        pattern=re.compile(r"\b(dp\.(?:st\.[a-z0-9_-]+\.|(?:pt|ct|sa)\.)[A-Za-z0-9_-]{30,})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.96,
        secret_group=1,
        description="Doppler service, personal, CLI, or service-account token.",
    ),
    SecretRule(
        rule_id="DATABRICKS_TOKEN",
        name="Databricks Personal Access Token",
        category="cloud_credential",
        pattern=re.compile(r"\b(dapi[0-9a-f]{32}(?:-\d)?)\b"),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="Databricks workspace API token.",
    ),
    SecretRule(
        rule_id="SUPABASE_SECRET_KEY",
        name="Supabase Secret API Key",
        category="database_credential",
        pattern=re.compile(r"\b(sb_secret_[A-Za-z0-9_-]{20,})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="Supabase service/secret API key.",
    ),
    SecretRule(
        rule_id="POSTMAN_API_KEY",
        name="Postman API Key",
        category="saas_credential",
        pattern=re.compile(r"\b(PMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{34})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="Postman API key.",
    ),
    SecretRule(
        rule_id="LINEAR_API_KEY",
        name="Linear API Key",
        category="saas_credential",
        pattern=re.compile(r"\b(lin_api_[A-Za-z0-9]{36,64})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="Linear workspace personal API key.",
    ),
    SecretRule(
        rule_id="FIGMA_PAT",
        name="Figma Personal Access Token",
        category="saas_credential",
        pattern=re.compile(r"\b(figd_[A-Za-z0-9_-]{36,64})\b"),
        severity=Severity.HIGH,
        base_weight=0.93,
        secret_group=1,
        description="Figma personal access token.",
    ),
    SecretRule(
        rule_id="SHOPIFY_ACCESS_TOKEN",
        name="Shopify Access Token",
        category="payment_credential",
        pattern=re.compile(
            r"\b(shpat_[0-9a-fA-F]{32}|shpca_[0-9a-fA-F]{32}|shppa_[0-9a-fA-F]{32})\b"
        ),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="Shopify Admin, Custom App, or Partner access token.",
    ),
    SecretRule(
        rule_id="SQUARE_ACCESS_TOKEN",
        name="Square OAuth / Access Token",
        category="payment_credential",
        pattern=re.compile(r"\b(sq0(?:atp|csp)-[A-Za-z0-9_-]{22,64})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="Square access token or OAuth application secret.",
    ),
    SecretRule(
        rule_id="TELEGRAM_BOT_TOKEN",
        name="Telegram Bot API Token",
        category="messaging_token",
        pattern=re.compile(r"\b(\d{8,12}:AA[A-Za-z0-9_-]{33})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="Telegram Bot API token.",
    ),
    SecretRule(
        rule_id="DISCORD_BOT_TOKEN",
        name="Discord Bot Token",
        category="messaging_token",
        pattern=re.compile(
            r"(?i)discord[_-]?(?:bot[_-]?)?token[\"']?\s*[:=]\s*[\"']?"
            r"([MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})[\"']?"
        ),
        severity=Severity.CRITICAL,
        base_weight=0.94,
        secret_group=1,
        description="Discord bot authentication token.",
    ),
    SecretRule(
        rule_id="SENTRY_AUTH_TOKEN",
        name="Sentry Auth Token",
        category="saas_credential",
        pattern=re.compile(r"\b(sntrys_[A-Za-z0-9_=]{40,200})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="Sentry API authentication token.",
    ),
    SecretRule(
        rule_id="MAILCHIMP_API_KEY",
        name="Mailchimp API Key",
        category="saas_credential",
        pattern=re.compile(r"\b([0-9a-f]{32}-us\d{1,2})\b"),
        severity=Severity.HIGH,
        base_weight=0.90,
        secret_group=1,
        description="Mailchimp Marketing API key.",
    ),
    SecretRule(
        rule_id="MAILGUN_API_KEY",
        name="Mailgun API Key",
        category="saas_credential",
        pattern=re.compile(
            r"(?i)(?:mailgun|mg)[_-]?(?:api[_-]?)?key[\"']?"
            r"""\s*[:=]\s*["']?(key-[0-9a-f]{32})["']?"""
        ),
        severity=Severity.HIGH,
        base_weight=0.88,
        secret_group=1,
        description="Mailgun private API key.",
    ),
    SecretRule(
        rule_id="SENDGRID_API_KEY",
        name="SendGrid API Key",
        category="saas_credential",
        pattern=re.compile(r"\b(SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="Twilio SendGrid API key.",
    ),
    SecretRule(
        rule_id="TWILIO_API_KEY",
        name="Twilio API Key SID",
        category="saas_credential",
        pattern=re.compile(r"\b(SK[0-9a-fA-F]{32})\b"),
        severity=Severity.HIGH,
        base_weight=0.72,
        secret_group=1,
        description="Twilio API key SID.",
    ),
    SecretRule(
        rule_id="NPM_TOKEN",
        name="npm Access Token",
        category="package_registry_token",
        pattern=re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.95,
        secret_group=1,
        description="npm registry authentication token.",
    ),
    SecretRule(
        rule_id="PYPI_TOKEN",
        name="PyPI API Token",
        category="package_registry_token",
        pattern=re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,250})\b"),
        severity=Severity.CRITICAL,
        base_weight=0.96,
        secret_group=1,
        description="Python Package Index (PyPI) upload API token.",
    ),
    SecretRule(
        rule_id="GCP_API_KEY",
        name="Google Cloud / Firebase API Key",
        category="cloud_credential",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        severity=Severity.HIGH,
        base_weight=0.90,
        secret_group=1,
        description="Google Cloud Platform or Firebase API key.",
    ),
    SecretRule(
        rule_id="DATABASE_URL_CREDENTIALS",
        name="Database Connection URI with Credentials",
        category="database_credential",
        pattern=re.compile(
            r"""((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?)://"""
            r"""[^:\s/'"`]+:[^@\s/'"`]{4,}@[^\s'"`<>]+)"""
        ),
        severity=Severity.CRITICAL,
        base_weight=0.88,
        secret_group=1,
        description="Database connection string containing an embedded username and password.",
    ),
    SecretRule(
        rule_id="HTTP_BASIC_AUTH_URL",
        name="HTTP URL with Embedded Credentials",
        category="credential",
        pattern=re.compile(
            r"""(https?://[^:\s/'"`@]+:[^@\s/'"`]{4,}@[^\s'"`<>]+)"""
        ),
        severity=Severity.HIGH,
        base_weight=0.84,
        secret_group=1,
        description="HTTP/HTTPS URL containing embedded username and password.",
    ),
    SecretRule(
        rule_id="BEARER_AUTH_HEADER",
        name="Bearer Authorization Header",
        category="auth_header",
        pattern=re.compile(
            r"(?i)(?:authorization|auth)[\"']?\s*[:=]\s*[\"']?"
            r"Bearer\s+([A-Za-z0-9._~+/=-]{16,})[\"']?"
        ),
        severity=Severity.HIGH,
        base_weight=0.72,
        secret_group=1,
        description="Hardcoded HTTP Bearer authorization token.",
    ),
    SecretRule(
        rule_id="GENERIC_API_KEY_HEADER",
        name="API Key / Auth Header Assignment",
        category="api_key",
        pattern=re.compile(
            r"(?i)(?:x-api-key|api[-_]?key|x-auth-token|x-access-token|"
            r"""client[-_]?secret|app[-_]?secret)["']?"""
            r"""\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{12,})["']?"""
        ),
        severity=Severity.MEDIUM,
        base_weight=0.62,
        secret_group=1,
        description="Hardcoded API key or client secret header/assignment.",
    ),
    SecretRule(
        rule_id="CLIENT_EXPOSED_SECRET_ENV",
        name="Client-Bundled Secret Env Variable",
        category="client_leak",
        pattern=re.compile(
            r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]*"
            r"(?:SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|API_KEY|AUTH_KEY)"
            r"""[A-Z0-9_]*["']?\s*[:=]\s*["']([^\s"']{10,})["']"""
        ),
        severity=Severity.HIGH,
        base_weight=0.86,
        secret_group=1,
        description=(
            "Sensitive credential exposed via public client-side framework env prefix "
            "(NEXT_PUBLIC_, VITE_, REACT_APP_, NUXT_PUBLIC_)."
        ),
    ),
    SecretRule(
        rule_id="GENERIC_SECRET_ASSIGNMENT",
        name="Hardcoded Secret Assignment",
        category="credential",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api_secret|access_token|auth_token|"
            r"private_token|secret_key|signing_key|hmac_key|encryption_key|jwt_secret|"
            r"""webhook_secret|db_password)\b["']?\s*[:=]\s*["']([^\s"']{10,})["']"""
        ),
        severity=Severity.MEDIUM,
        base_weight=0.56,
        secret_group=1,
        description="Hardcoded password, token, or secret variable assignment.",
    ),
    SecretRule(
        rule_id="ENV_SECRET_ASSIGNMENT",
        name="Unquoted Environment Secret Assignment",
        category="credential",
        pattern=re.compile(
            r"^(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|API_KEY|"
            r"ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_TOKEN|SIGNING_KEY|ENCRYPTION_KEY)"
            r"""[A-Z0-9_]*\s*=\s*([^\s"'()[\]{}#]{10,})\s*(?:#.*)?$"""
        ),
        severity=Severity.MEDIUM,
        base_weight=0.56,
        secret_group=1,
        description="Unquoted secret assignment in an environment or config file.",
    ),
)


INTERNAL_PATH_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="INTERNAL_OR_STAGING_URL",
        name="Internal / Staging Endpoint URL",
        category="internal_api_path",
        pattern=re.compile(
            r"""(https?://(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"""
            r"""172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"""
            r"""[a-z0-9.-]*(?:staging|internal|intranet|uat|corp)[a-z0-9.-]*\.[a-z]{2,})"""
            r"""(?::\d+)?(?:/[^\s"'`<>)]*)?)""",
            re.IGNORECASE,
        ),
        severity=Severity.MEDIUM,
        base_weight=0.65,
        secret_group=1,
        description="Exposed staging, internal, or private network URL.",
    ),
    SecretRule(
        rule_id="INTERNAL_API_PATH",
        name="Internal / Admin API Route",
        category="internal_api_path",
        pattern=re.compile(
            r"""["'](/api/(?:v\d+/)?(?:internal|admin|private|debug|"""
            r"""staff|metrics|system)/[a-zA-Z0-9/_:-]+)["']"""
        ),
        severity=Severity.LOW,
        base_weight=0.55,
        secret_group=1,
        description="Exposed internal or administrative API route path.",
    ),
)

_GENERIC_RULE_IDS: frozenset[str] = frozenset(
    {
        "GENERIC_API_KEY_HEADER",
        "GENERIC_SECRET_ASSIGNMENT",
        "ENV_SECRET_ASSIGNMENT",
        "HIGH_ENTROPY",
    }
)

_IDENTIFIER_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)(?:db|database|postgres|pg|mysql|mongo|redis)[_-]?(?:pass|password|pwd)"),
        "Database Password",
    ),
    (re.compile(r"(?i)jwt[_-]?(?:secret|key|signing)"), "JWT Signing Secret"),
    (re.compile(r"(?i)webhook[_-]?(?:secret|key|signing)"), "Webhook Signing Secret"),
    (re.compile(r"(?i)(?:signing|hmac)[_-]?(?:key|secret)"), "Cryptographic Signing Key"),
    (
        re.compile(r"(?i)(?:encrypt(?:ion)?|aes|cipher|master)[_-]?(?:key|secret)"),
        "Encryption / Master Key",
    ),
    (re.compile(r"(?i)(?:client|oauth|app)[_-]?secret"), "OAuth / Client Secret"),
    (re.compile(r"(?i)(?:session|cookie)[_-]?(?:secret|key)"), "Session Secret"),
    (re.compile(r"(?i)refresh[_-]?token"), "OAuth Refresh Token"),
    (re.compile(r"(?i)(?:access|auth|bearer)[_-]?token"), "Auth / Access Token"),
    (re.compile(r"(?i)private[_-]?(?:key|token)"), "Private Key / Token"),
    (re.compile(r"(?i)(?:x[-_]?api[-_]?key|api[-_]?key|apikey)"), "API Key"),
    (re.compile(r"(?i)(?:password|passwd|pwd)"), "Hardcoded Password"),
)


def infer_descriptive_rule_name(
    rule_id: str,
    default_name: str,
    identifier: str | None,
) -> str:
    """Refine generic or entropy rule names using the LHS key/variable name."""
    if not identifier or rule_id not in _GENERIC_RULE_IDS:
        return default_name
    for pattern, label in _IDENTIFIER_HINTS:
        if pattern.search(identifier):
            return label
    return default_name
