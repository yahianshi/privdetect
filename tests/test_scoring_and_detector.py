"""Tests for confidence scoring, redaction, and DetectionEngine behavior."""

from __future__ import annotations

from privdetect.detector import DetectionEngine
from privdetect.models import ConfidenceLevel, ScanConfig
from privdetect.scoring import redact_secret, score_confidence


def test_confidence_scoring_combines_entropy_and_context() -> None:
    low_ctx_score, low_level, low_kws = score_confidence(
        base_weight=0.45,
        entropy=3.8,
        min_entropy=3.8,
        context_text='val = "AbCdEfGh12345678"',
    )
    high_ctx_score, high_level, high_kws = score_confidence(
        base_weight=0.56,
        entropy=4.8,
        min_entropy=3.8,
        context_text='production_api_key_secret = "AbCdEfGh12345678"',
    )
    assert low_kws == []
    assert "secret" in high_kws or "production" in high_kws
    assert high_ctx_score > low_ctx_score
    assert high_level == ConfidenceLevel.HIGH
    assert low_level == ConfidenceLevel.LOW


def test_redact_secret_masks_middle() -> None:
    secret = "ghp_" + "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"
    redacted = redact_secret(secret)
    assert redacted.startswith("ghp_")
    assert redacted.endswith("7q8R")
    assert "*" in redacted
    assert "1a2B3c4D5e6F" not in redacted

    assert redact_secret("abcd1234") == "********"


def test_high_entropy_threshold_flag_controls_detection() -> None:
    # Alphanumeric string with entropy ~4.1
    sample = 'api_secret_val = "aB1cD2eF3gH4iJ5kL6mN7oP8"'
    strict_engine = DetectionEngine(ScanConfig(min_entropy=4.8, min_confidence=0.45))
    lenient_engine = DetectionEngine(ScanConfig(min_entropy=3.5, min_confidence=0.45))

    # Even if rule matches, check entropy-only candidate behavior
    entropy_only = 'const x = "a1B2c3D4e5F6g7H8i9J0k1L2m3";'
    assert strict_engine.scan_text(entropy_only, "a.js") == []
    assert len(lenient_engine.scan_text(entropy_only, "a.js")) == 1
    assert len(lenient_engine.scan_text(sample, "a.js")) >= 1


def test_hex_entropy_calibration_with_keyword_context() -> None:
    # 32-char hex string with ~3.62 bits/char entropy paired with 'hmac_token'
    hex_line = 'hmac_token = "e4d909c290d0fb1ca068ffaddf22cbd0"'
    engine = DetectionEngine(ScanConfig(min_entropy=3.8))
    findings = engine.scan_text(hex_line, "crypto.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "HIGH_ENTROPY"
    assert findings[0].identifier == "hmac_token"
