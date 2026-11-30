"""Tests for signature-based regex rules (positive and negative cases)."""

from __future__ import annotations

import base64
import json

import pytest

from privdetect.detector import DetectionEngine
from privdetect.models import ScanConfig, SourceType


def _make_jwt(
    header: dict[str, str],
    payload: dict[str, str],
    sig: str = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
) -> str:
    def b64(obj: dict[str, str]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{b64(header)}.{b64(payload)}.{sig}"


@pytest.mark.parametrize(
    ("rule_id", "sample_line"),
    [
        ("AWS_ACCESS_KEY_ID", 'AWS_ACCESS_KEY_ID = "' + "AKIA" + '9X7K2M4P6Q8R1S3T"'),
        (
            "AWS_SECRET_ACCESS_KEY",
            'aws_secret_access_key = "' + "wJalrXUtnFEMI" + '/K7MDENG/bPxRfiCYz987654321"',
        ),
        (
            "GITHUB_CLASSIC_TOKEN",
            'const token = "' + "ghp_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R";',
        ),
        (
            "GITHUB_FINE_GRAINED_PAT",
            'GITHUB_TOKEN = "' + "github_pat_" + '11ABCDEFG0123456789xyz_'
            'abcdefghijklmnopqrstuvwxyz0123456789"',
        ),
        (
            "STRIPE_LIVE_KEY",
            'STRIPE_KEY = "' + "sk_live_" + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf"',
        ),
        (
            "STRIPE_TEST_KEY",
            'STRIPE_TEST = "' + "sk_test_" + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf"',
        ),
        (
            "SLACK_WEBHOOK",
            'SLACK_HOOK = "' + "https://hooks.slack.com/services/"
            + 'T12345678/B87654321/a1B2c3D4e5F6g7H8i9J0k1L2"',
        ),
        (
            "DISCORD_WEBHOOK",
            'DISCORD_HOOK = "' + "https://discord.com/api/webhooks/"
            + '123456789012345678/aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789-_aBcDeFg"',
        ),
        (
            "BEARER_AUTH_HEADER",
            'Authorization: "Bearer ' + "mF_9.B5f-4." + '1JqM8xKz92LpQwErTyUi"',
        ),
        (
            "GENERIC_API_KEY_HEADER",
            'X-API-Key: "live_api_key_' + '9f8e7d6c5b4a3210fedcba"',
        ),
        (
            "GCP_API_KEY",
            'FIREBASE_KEY = "' + "AIza" + 'SyD-9xK2mP4qR6sT8uW0yZ2aB4cD6eF8gH0"',
        ),
        (
            "DATABASE_URL_CREDENTIALS",
            'DATABASE_URL = "postgresql://' + 'prod_admin:S3cr3tP@ssw0rd99@db.internal:5432/app"',
        ),
        (
            "AWS_SECRET_ACCESS_KEY",
            '{"aws_secret_access_key": "' + "wJalrXUtnFEMI" + '/K7MDENG/bPxRfiCYz987654321"}',
        ),
        (
            "BEARER_AUTH_HEADER",
            '{"Authorization": "Bearer ' + "mF_9.B5f-4." + '1JqM8xKz92LpQwErTyUi"}',
        ),
        (
            "GENERIC_API_KEY_HEADER",
            '{"x-api-key": "live_api_key_' + '9f8e7d6c5b4a3210fedcba"}',
        ),
        (
            "GENERIC_SECRET_ASSIGNMENT",
            '{"password": "' + 'SuperSecretPass1234!"}',
        ),
        (
            "ENV_SECRET_ASSIGNMENT",
            "DB_PASSWORD=" + "SuperSecretPass1234!",
        ),
        (
            "OPENROUTER_API_KEY",
            'OPENROUTER_API_KEY = "' + "sk-or-v1-" + 'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344"',
        ),
        (
            "GROQ_API_KEY",
            'GROQ_API_KEY = "' + "gsk_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V"',
        ),
        (
            "OPENAI_API_KEY",
            'OPENAI_API_KEY = "' + "sk-proj-" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T"',
        ),
        (
            "ANTHROPIC_API_KEY",
            'ANTHROPIC_API_KEY = "' + "sk-ant-api03-"
            + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V"',
        ),
        (
            "SENDGRID_API_KEY",
            'SENDGRID_KEY = "' + "SG."
            + '1a2B3c4D5e6F7g8H9i0J.1k2L3m4N5o6P7q8R9s0T1u2V3w4X5y6Z7a8B9c0D"',
        ),
        (
            "TWILIO_API_KEY",
            'TWILIO_KEY = "' + "SK" + '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d"',
        ),
        (
            "NPM_TOKEN",
            'NPM_TOKEN = "' + "npm_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"',
        ),
        (
            "PYPI_TOKEN",
            'PYPI_TOKEN = "' + "pypi-AgEIcHlwaS5vcmc"
            + 'CJDEyMzQ1Njc4LTkwYWItY2RlZi0xMjM0LTU2Nzg5MGFiY2RlZg"',
        ),
        (
            "HUGGINGFACE_TOKEN",
            'HF_TOKEN = "' + "hf_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"',
        ),
        (
            "REPLICATE_API_TOKEN",
            'REPLICATE = "' + "r8_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T"',
        ),
        (
            "PERPLEXITY_API_KEY",
            'PPLX_KEY = "' + "pplx-" + '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f"',
        ),
        (
            "XAI_API_KEY",
            'XAI_KEY = "' + "xai-" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V"',
        ),
        (
            "GITLAB_PAT",
            'GITLAB_TOKEN = "' + "glpat-" + '1a2B3c4D5e6F7g8H9i0J"',
        ),
        (
            "DIGITALOCEAN_TOKEN",
            'DO_TOKEN = "' + "dop_v1_"
            + '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"',
        ),
        (
            "CLOUDFLARE_API_TOKEN",
            'CLOUDFLARE_API_TOKEN = "' + "1a2B3c4D5e6F" + '7g8H9i0J1k2L3m4N5o6P7q8R9s0T"',
        ),
        (
            "AZURE_STORAGE_CONNECTION_STRING",
            'AZURE_CONN = "' + "DefaultEndpointsProtocol=https;AccountName=prodacct;"
            + 'AccountKey=' + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V=="',
        ),
        (
            "HEROKU_API_KEY",
            'HEROKU_API_KEY = "550e8400-' + 'e29b-41d4-a716-446655440000"',
        ),
        (
            "TERRAFORM_CLOUD_TOKEN",
            'TF_TOKEN = "1a2B3c4D5e6F7g.' + "atlasv1."
            + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V3w4X5y6Z7a8B9c0D"',
        ),
        (
            "HASHICORP_VAULT_TOKEN",
            'VAULT_TOKEN = "' + "hvs." + 'CAESIJ1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P"',
        ),
        (
            "DOPPLER_TOKEN",
            'DOPPLER_TOKEN = "' + "dp.st.prod." + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T"',
        ),
        (
            "DATABRICKS_TOKEN",
            'DATABRICKS_TOKEN = "' + "dapi" + '0123456789abcdef0123456789abcdef-2"',
        ),
        (
            "SUPABASE_SECRET_KEY",
            'SUPABASE_KEY = "' + "sb_secret_" + '1a2B3c4D5e6F7g8H9i0J1k2L"',
        ),
        (
            "POSTMAN_API_KEY",
            'POSTMAN_KEY = "' + "PMAK-"
            + '0123456789abcdef01234567-0123456789abcdef0123456789abcdef01"',
        ),
        (
            "LINEAR_API_KEY",
            'LINEAR_KEY = "' + "lin_api_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"',
        ),
        (
            "FIGMA_PAT",
            'FIGMA_TOKEN = "' + "figd_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"',
        ),
        (
            "SHOPIFY_ACCESS_TOKEN",
            'SHOPIFY_TOKEN = "' + "shpat_" + '0123456789abcdef0123456789abcdef"',
        ),
        (
            "SQUARE_ACCESS_TOKEN",
            'SQUARE_TOKEN = "' + "sq0atp-" + '1a2B3c4D5e6F7g8H9i0J1k2L"',
        ),
        (
            "TELEGRAM_BOT_TOKEN",
            'TG_BOT = "123456789:' + "AA" + 'H1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P"',
        ),
        (
            "DISCORD_BOT_TOKEN",
            'DISCORD_BOT_TOKEN = "MTIzNDU2Nzg5MDEyMzQ1Njc4.' + "GaBcDe."
            + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P"',
        ),
        (
            "SENTRY_AUTH_TOKEN",
            'SENTRY_AUTH_TOKEN = "' + "sntrys_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V"',
        ),
        (
            "MAILCHIMP_API_KEY",
            'MAILCHIMP_KEY = "0123456789abcdef' + '0123456789abcdef-us14"',
        ),
        (
            "MAILGUN_API_KEY",
            'MAILGUN_API_KEY = "' + "key-" + '0123456789abcdef0123456789abcdef"',
        ),
        (
            "HTTP_BASIC_AUTH_URL",
            'PROXY_URL = "https://' + 'deploy_user:SuperSecret99@proxy.example.com:8443/api"',
        ),
        (
            "CLIENT_EXPOSED_SECRET_ENV",
            'NEXT_PUBLIC_STRIPE_SECRET = "' + 'client_leaked_secret_987654321"',
        ),
    ],
)
def test_positive_secret_signatures(rule_id: str, sample_line: str) -> None:
    engine = DetectionEngine(ScanConfig(min_entropy=3.8))
    findings = engine.scan_text(sample_line, file_path="sample.py")
    matched_rules = {f.rule_id for f in findings}
    assert rule_id in matched_rules


def test_jwt_positive_and_negative() -> None:
    engine = DetectionEngine(ScanConfig(min_entropy=3.8))
    valid_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "123456", "role": "admin"})
    findings = engine.scan_text(f'const jwt = "{valid_jwt}";', file_path="auth.ts")
    assert any(f.rule_id == "JWT_TOKEN" for f in findings)

    # Invalid base64 JSON payload starting with eyJ should be suppressed
    fake_jwt = "eyJnot_valid_json.eyJalso_not_valid_json.signature123456"
    neg_findings = engine.scan_text(f'const notJwt = "{fake_jwt}";', file_path="auth.ts")
    assert not any(f.rule_id == "JWT_TOKEN" for f in neg_findings)


def test_private_key_block_multiline() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA7V5x8L3k2m9P4qR6sT8uW0yZ2aB4cD6eF8gH0iJ2kL4mN6oP\n"
        "8qR0sT2uW4yZ6aB8cD0eF2gH4iJ6kL8mN0oP2qR4sT6uW8yZ0aB2cD4eF6gH8iJ0\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    engine = DetectionEngine()
    findings = engine.scan_text(pem, file_path="id_rsa")
    assert len(findings) == 1
    assert findings[0].rule_id == "PRIVATE_KEY_BLOCK"
    assert "[REDACTED]" in findings[0].redacted_value


def test_negative_clean_code() -> None:
    clean_code = """
    def calculate_total(items: list[float], tax_rate: float = 0.08) -> float:
        subtotal = sum(items)
        return round(subtotal * (1.0 + tax_rate), 2)

    const endpoint = "https://api.example.com/v1/public/status";
    """
    engine = DetectionEngine()
    findings = engine.scan_text(clean_code, file_path="billing.py")
    assert findings == []


def test_internal_api_path_detection_in_bundle() -> None:
    js_code = """
    const STAGING_HOST = "https://staging-api.internal.acme.com/v2/users";
    const ADMIN_ROUTE = "/api/v1/internal/feature-flags";
    """
    engine = DetectionEngine()
    findings = engine.scan_text(
        js_code,
        file_path="app.js",
        source_type=SourceType.SOURCEMAP_SOURCE,
        include_internal_paths=True,
    )
    rule_ids = {f.rule_id for f in findings}
    assert "INTERNAL_OR_STAGING_URL" in rule_ids
    assert "INTERNAL_API_PATH" in rule_ids
    # Internal API paths/URLs remain readable even when redact=True
    for finding in findings:
        assert finding.display_value(redact=True) == finding.secret_value
        assert finding.to_dict(redact=True)["redacted"] is False


def test_env_assignment_with_prefixed_token_no_duplicate_entropy() -> None:
    engine = DetectionEngine()
    findings = engine.scan_text(
        "GITHUB_ACCESS_TOKEN=" + "ghp_" + "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R\n",
        file_path=".env",
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "GITHUB_CLASSIC_TOKEN"
    assert findings[0].identifier == "GITHUB_ACCESS_TOKEN"


def test_identifier_extraction_and_descriptive_rule_names() -> None:
    sample = (
        'DB_PASSWORD = "ProdDbPassword99!"\n'
        'jwt_secret = "JwtSigningSecretValue1234"\n'
        'self.webhook_secret = "WhSecret9988776655"\n'
        '{"hmac_key": "HmacSigningKeyValue9911"}\n'
    )
    engine = DetectionEngine()
    findings = engine.scan_text(sample, file_path="settings.py")
    by_ident = {f.identifier: f for f in findings}

    assert by_ident["DB_PASSWORD"].rule_name == "Database Password"
    assert by_ident["jwt_secret"].rule_name == "JWT Signing Secret"
    assert by_ident["self.webhook_secret"].rule_name == "Webhook Signing Secret"
    assert by_ident["hmac_key"].rule_name == "Cryptographic Signing Key"
    assert by_ident["DB_PASSWORD"].to_dict()["identifier"] == "DB_PASSWORD"
