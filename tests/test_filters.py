"""Tests for allowlist and false-positive suppression."""

from __future__ import annotations

import pytest

from privdetect.detector import DetectionEngine
from privdetect.filters import is_false_positive
from privdetect.models import ScanConfig


@pytest.mark.parametrize(
    ("value", "line", "expected_reason"),
    [
        (
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
            'commit_sha = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"',
            "git_commit_sha",
        ),
        (
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
            'const rev = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";',
            "git_commit_sha",
        ),
        (
            "550e8400-e29b-41d4-a716-446655440000",
            'request_id = "550e8400-e29b-41d4-a716-446655440000"',
            "uuid",
        ),
        (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk",
            'const icon = "data:image/png;base64,'
            'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk";',
            "base64_data_uri",
        ),
        (
            "YOUR_API_KEY",
            'API_KEY = "YOUR_API_KEY"',
            "placeholder",
        ),
        (
            "YOUR_STRIPE_SECRET_KEY_HERE",
            'STRIPE_KEY = "YOUR_STRIPE_SECRET_KEY_HERE"',
            "placeholder",
        ),
        (
            "AKIAIOSFODNN7EXAMPLE",
            'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
            "placeholder",
        ),
        (
            "${MY_SECRET_TOKEN}",
            'AUTH_TOKEN = "${MY_SECRET_TOKEN}"',
            "template_expression",
        ),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaa",
            'SECRET = "aaaaaaaaaaaaaaaaaaaaaaaa"',
            "low_diversity",
        ),
        (
            "GITHUB_CLASSIC_TOKEN",
            'rule_id="GITHUB_CLASSIC_TOKEN"',
            "code_identifier",
        ),
        (
            "sourcemap_findings",
            "for f in sourcemap_findings:",
            "code_identifier",
        ),
        (
            "sk-or-v1-xxxxxxxxxxxxxxxxxxxxxxxxx",
            "OPENROUTER_API_KEY=sk-or-v1-xxxxxxxxxxxxxxxxxxxxxxxxx",
            "placeholder",
        ),
        (
            "gsk_xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "GROQ_API_KEY=gsk_xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "placeholder",
        ),
        (
            "your_openrouter_api_key",
            'OPENROUTER_API_KEY="your_openrouter_api_key"',
            "placeholder",
        ),
        (
            "Config.GOOGLE_CLIENT_SECRET",
            "client_secret=Config.GOOGLE_CLIENT_SECRET,",
            "code_identifier",
        ),
        (
            "secrets/calendar-bot-512217-7d6917888104-cal-api",
            '"secrets/calendar-bot-512217-7d6917888104-cal-api.json"',
            "non_secret_asset_or_url",
        ),
        (
            "auCogWYBSS45qvj-_t-GnJHpExqbnRtmvHRMe6QxZJE",
            '<link rel="preload" href="/Images/HibpLogo.svg?'
            'v=auCogWYBSS45qvj-_t-GnJHpExqbnRtmvHRMe6QxZJE">',
            "asset_cache_buster",
        ),
        (
            "MXg/RYJtpyex6rHizzzKnMvpfOn/NclFlkM8AIgKtYHT8CLQEJx6xyDFEpr",
            'integrity="sha384-3244&#x2B;MXg/RYJtpyex6rHizzzKnMvpfOn/NclFlkM8AIgKtYHT8CLQEJx6xyDFEpr"',
            "sri_hash",
        ),
        (
            "p6qO0v/BEaE9X9T7th2GCU1NQUBCZzvh",
            '<script src="/app.js" defer nonce="p6qO0v/BEaE9X9T7th2GCU1NQUBCZzvh"></script>',
            "csp_nonce",
        ),
        (
            "application/x-www-form-urlencoded",
            '"Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"',
            "non_secret_asset_or_url",
        ),
        (
            "/Subscription/VerifyChangeEmail/",
            "const result = await fetch(`/Subscription/VerifyChangeEmail/${token}`, {",
            "non_secret_asset_or_url",
        ),
        (
            "Hibp-Domain-Search-Receipt",
            'const h = "Hibp-Domain-Search-Receipt";',
            "code_identifier",
        ),
    ],
)
def test_false_positive_suppression(value: str, line: str, expected_reason: str) -> None:
    suppressed, reason = is_false_positive(value, line)
    assert suppressed is True
    assert reason == expected_reason


def test_detector_ignores_false_positives_end_to_end() -> None:
    content = (
        'const COMMIT = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4";\n'
        'const TRACE_ID = "f47ac10b-58cc-4372-a567-0e02b2c3d479";\n'
        'const LOGO = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABQAAAAUCAYAAACNiR0NAAAA";\n'
        'const API_KEY = "YOUR_API_KEY_HERE";\n'
        f'const SECRET_KEY = "{"ghp_"}1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"; // privdetect:ignore\n'
    )
    engine = DetectionEngine(ScanConfig(min_entropy=3.8))
    findings = engine.scan_text(content, file_path="fixtures.js")
    assert findings == []


def test_custom_allowlist() -> None:
    config = ScanConfig(custom_allowlist=("SAFE_TEST_TOKEN_XYZ",))
    engine = DetectionEngine(config)
    findings = engine.scan_text(
        'api_key = "SAFE_TEST_TOKEN_XYZ_1234567890"',
        file_path="test.py",
    )
    assert findings == []
