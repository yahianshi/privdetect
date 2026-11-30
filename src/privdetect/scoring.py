"""Confidence scoring and secret redaction utilities."""

from __future__ import annotations

import re

from privdetect.models import ConfidenceLevel

CONTEXT_KEYWORDS: tuple[str, ...] = (
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "bearer",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "secret_key",
    "private_key",
    "credential",
    "credentials",
    "client_secret",
    "signing_key",
    "webhook",
    "jwt",
    "aws_secret",
    "staging",
    "production",
    "prod",
)

_KEYWORD_PATTERN = re.compile(
    r"(?i)(?<![a-z0-9])(" + "|".join(re.escape(kw) for kw in CONTEXT_KEYWORDS) + r")(?![a-z0-9])"
)


def extract_context_keywords(text: str) -> list[str]:
    """Return unique security-relevant keywords present in a line or context window."""
    seen: dict[str, None] = {}
    for match in _KEYWORD_PATTERN.finditer(text):
        seen.setdefault(match.group(1).lower(), None)
    return list(seen.keys())


def score_confidence(
    base_weight: float,
    entropy: float,
    min_entropy: float,
    context_text: str,
    category: str = "credential",
) -> tuple[float, ConfidenceLevel, list[str]]:
    """Compute a normalized confidence score combining pattern, entropy, and context.

    Args:
        base_weight: Base score from the matched rule (or entropy heuristic).
        entropy: Shannon entropy of the matched secret value.
        min_entropy: Configured minimum entropy threshold.
        context_text: Surrounding source line / variable assignment text.
        category: Finding category (e.g., ``credential``, ``internal_api_path``).

    Returns:
        Tuple of ``(score, confidence_level, matched_keywords)``.
    """
    keywords = extract_context_keywords(context_text)

    if category == "internal_api_path":
        keyword_bonus = min(0.15, 0.08 * len(keywords))
        score = max(0.0, min(1.0, base_weight + keyword_bonus))
    else:
        entropy_delta = entropy - min_entropy
        if entropy_delta >= 0:
            # Up to +0.18 when entropy exceeds threshold comfortably
            entropy_bonus = min(0.18, 0.06 + entropy_delta * 0.10)
        else:
            # Slight penalty when structured match has unusually low entropy
            entropy_bonus = max(-0.15, entropy_delta * 0.08)

        keyword_bonus = 0.0
        if len(keywords) == 1:
            keyword_bonus = 0.14
        elif len(keywords) >= 2:
            keyword_bonus = 0.22

        score = max(0.0, min(1.0, base_weight + entropy_bonus + keyword_bonus))

    if score >= 0.80:
        level = ConfidenceLevel.HIGH
    elif score >= 0.55:
        level = ConfidenceLevel.MEDIUM
    else:
        level = ConfidenceLevel.LOW

    return score, level, keywords


def redact_secret(value: str) -> str:
    """Mask a secret string with asterisks while keeping minimal identifiable prefix/suffix."""
    if not value:
        return ""
    if "-----BEGIN " in value and "PRIVATE KEY" in value:
        first_line = value.splitlines()[0].strip()
        last_line = value.splitlines()[-1].strip() if len(value.splitlines()) > 1 else ""
        if last_line.startswith("-----END"):
            return f"{first_line} [REDACTED] {last_line}"
        return f"{first_line} [REDACTED]"

    length = len(value)
    if length <= 8:
        return "*" * length
    if length <= 14:
        return f"{value[:2]}{'*' * (length - 4)}{value[-2:]}"
    return f"{value[:4]}{'*' * min(24, length - 8)}{value[-4:]}"
