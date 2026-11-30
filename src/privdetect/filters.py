"""Allowlist and false-positive suppression filters."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Sequence

# Standard UUID (v1-v5, including UUIDv4)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# 40-char (SHA-1) or 64-char (SHA-256) hex digest / git commit SHA
_HEX_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9A-F]{40}|[0-9a-f]{64}|[0-9A-F]{64})$")
_HEX_40_OR_64_ONLY_RE = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")

# Base64 data URIs (images, fonts, etc.)
_DATA_URI_RE = re.compile(
    r"data:[a-zA-Z0-9.+_-]+/[a-zA-Z0-9.+_-]+(?:;[a-zA-Z0-9=_-]+)*;base64,",
    re.I,
)

# Subresource Integrity hashes
_SRI_HASH_RE = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]{20,}$")

# Template / environment variable references rather than hardcoded literals
_TEMPLATE_EXPR_RE = re.compile(
    r"^\$\{[^}]+\}$|^\{\{[^}]+\}\}$|^<[A-Za-z0-9_.-]+>$|^process\.env\.|^os\.environ|^os\.getenv"
)

# Git / hash context terms
_HASH_CONTEXT_RE = re.compile(
    r"(?i)\b(?:commit|git|sha|sha1|sha256|sha512|checksum|digest|integrity|etag|md5|revision|rev)\b"
)

# Secret context terms (used to avoid suppressing real hex secrets when explicitly labeled)
_SECRET_CONTEXT_RE = re.compile(
    r"(?i)\b(?:secret|token|password|passwd|pwd|api[_-]?key|apikey|auth|credential|bearer|private[_-]?key)\b"
)

# Common placeholder / example tokens
_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(?:^|[_-])your[_-](?:[a-z0-9_-]+[_-])?"
        r"(?:key|token|secret|id|password|passwd|pwd|uri|url|host)\b"
    ),
    re.compile(r"(?i)your[_-]?(?:api|secret|access|auth|private|client|stripe|github|aws)?[_-]?(?:key|token|secret|id|password)"),
    re.compile(r"(?i)^(?:replace|insert|put|enter)[_-]?(?:me|here|your|key|token|secret)"),
    re.compile(r"(?i)^(?:changeme|change[_-]?me|placeholder|todo|fixme|redacted|masked|undefined|null|none)$"),
    re.compile(r"(?i)^(?:example|sample|dummy|fake|mock|test)[_-]?(?:api)?[_-]?(?:key|token|secret|password)[_-]?(?:here|value|123)?$"),
    re.compile(r"(?:[xX*]{5,}|0{8,}|1{8,})"),
    re.compile(r"^(?:[xX*#._-]){8,}$"),
    re.compile(r"^(?:1234567890{1,}|abcdefghij.*)$", re.I),
    re.compile(r"(?i)^sk_(?:test|live)_(?:your|example|dummy|placeholder|0{6,}|x{6,})"),
    re.compile(r"(?i)^AKIA(?:IOSFODNN7EXAMPLE|0{8,}|X{8,})$"),
)

# Non-secret identifier / asset patterns for entropy-only detections
_NON_SECRET_ENTROPY_RE = re.compile(
    r"(?:"
    r"\.(?:js|mjs|cjs|ts|tsx|jsx|css|scss|less|png|jpg|jpeg|gif|svg|webp|woff2?|ttf|eot|map|json)$"
    r"|^https?://(?:www\.w3\.org|schemas\.|fonts\.googleapis\.com|cdn\.jsdelivr\.net)"
    r")",
    re.I,
)
_SNAKE_IDENT_RE = re.compile(r"^(?:[A-Z]+(?:_[A-Z0-9]+)+|[a-z]+(?:_[a-z0-9]+)+)$")
_KEBAB_IDENT_RE = re.compile(r"^[A-Za-z]+(?:-[A-Za-z]+)+$")
_PURE_WORD_SNAKE_RE = re.compile(r"^(?:[A-Z]+(?:_[A-Z]+)+|[a-z]+(?:_[a-z]+)+)$")
_DOTTED_CODE_REF_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$"
)
_SRI_CONTEXT_RE = re.compile(r"""integrity\s*=\s*["']?sha(?:256|384|512)-""", re.I)
_CSP_NONCE_RE = re.compile(r"""\bnonce\s*[:=]\s*["']""", re.I)
_CLOUDFLARE_TELEMETRY_RE = re.compile(r"(?:__CF\$cv\$params|data-cf-beacon)", re.I)
_MIME_TYPE_RE = re.compile(
    r"^(?:application|text|image|audio|video|font|multipart)/[a-z0-9.+_-]+$", re.I
)
_ROUTE_PATH_RE = re.compile(r"^/[A-Za-z_-]+(?:/[A-Za-z_-]+)+/?$")


def _is_valid_jwt_structure(token: str) -> bool:
    """Verify that a JWT-like string actually decodes to JSON header and payload."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    for segment in parts[:2]:
        padded = segment + "=" * (-len(segment) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            obj = json.loads(decoded.decode("utf-8"))
            if not isinstance(obj, dict):
                return False
        except Exception:
            return False
    return True


def _is_low_diversity(value: str) -> bool:
    """Detect strings made of repeated characters or trivial cyclic patterns."""
    if len(set(value)) <= 3:
        return True
    # Check short repeating unit (e.g. 'abababababababab')
    for unit_len in (1, 2, 3, 4):
        if len(value) >= unit_len * 4:
            unit = value[:unit_len]
            if unit * (len(value) // unit_len) == value[: len(value) - (len(value) % unit_len)]:
                return True
    return False


def is_false_positive(
    value: str,
    line: str,
    rule_id: str | None = None,
    custom_allowlist: Sequence[str] = (),
) -> tuple[bool, str | None]:
    """Check whether a candidate finding should be suppressed as a false positive.

    Args:
        value: Matched candidate secret string.
        line: Full source line containing the match.
        rule_id: Rule identifier that produced the match, if any.
        custom_allowlist: Optional user-provided regexes or literal substrings.

    Returns:
        Tuple of ``(is_suppressed, reason)``.
    """
    stripped = value.strip()
    if len(stripped) < 8:
        return True, "too_short"

    # Custom user allowlist entries (matched as regex or literal substring)
    for pattern in custom_allowlist:
        if not pattern:
            continue
        if pattern in stripped or pattern in line:
            return True, "custom_allowlist"
        try:
            if re.search(pattern, stripped) or re.search(pattern, line):
                return True, "custom_allowlist"
        except re.error:
            continue

    # Allow inline suppression comment `# privdetect:ignore` / `// privdetect:ignore`
    if "privdetect:ignore" in line or "noqa: privdetect" in line:
        return True, "inline_ignore_comment"

    # Base64 data URIs (embedded images/fonts/assets)
    if (_DATA_URI_RE.search(stripped) or _DATA_URI_RE.search(line)) and rule_id in (
        None,
        "HIGH_ENTROPY",
        "GENERIC_SECRET_ASSIGNMENT",
        "GENERIC_API_KEY_HEADER",
    ):
        return True, "base64_data_uri"

    # UUIDv4 and general UUIDs (allow explicit Heroku API key assignments)
    if _UUID_RE.match(stripped) and rule_id != "HEROKU_API_KEY":
        return True, "uuid"

    # Subresource integrity hashes (including HTML-entity-encoded variants in <link>/<script>)
    if _SRI_HASH_RE.match(stripped) or (
        rule_id in (None, "HIGH_ENTROPY") and _SRI_CONTEXT_RE.search(line)
    ):
        return True, "sri_hash"

    # Template / env variable placeholders
    if _TEMPLATE_EXPR_RE.match(stripped):
        return True, "template_expression"

    # Placeholder patterns (YOUR_API_KEY, REPLACE_ME, example AWS key, etc.)
    for placeholder_re in _PLACEHOLDER_PATTERNS:
        if placeholder_re.search(stripped):
            return True, "placeholder"

    # Low diversity / repeated characters
    if rule_id != "PRIVATE_KEY_BLOCK" and _is_low_diversity(stripped):
        return True, "low_diversity"

    # Git commit SHAs (40 or 64 char hex strings)
    if _HEX_40_OR_64_ONLY_RE.match(stripped):
        if _HASH_CONTEXT_RE.search(line):
            return True, "git_commit_sha"
        if rule_id in (None, "HIGH_ENTROPY") and not _SECRET_CONTEXT_RE.search(line):
            return True, "git_commit_sha"

    # Validate JWT header and payload JSON structure
    if rule_id == "JWT_TOKEN" and not _is_valid_jwt_structure(stripped):
        return True, "invalid_jwt_structure"

    # Suppress code variable / attribute references matched by generic assignment rules
    if rule_id in (
        None,
        "HIGH_ENTROPY",
        "GENERIC_API_KEY_HEADER",
        "GENERIC_SECRET_ASSIGNMENT",
        "ENV_SECRET_ASSIGNMENT",
    ):
        clean_ident = stripped.rstrip("=")
        if _PURE_WORD_SNAKE_RE.match(clean_ident) or _DOTTED_CODE_REF_RE.match(clean_ident):
            return True, "code_identifier"

    # Extra filtering for entropy-only candidates
    if rule_id in (None, "HIGH_ENTROPY"):
        if _NON_SECRET_ENTROPY_RE.search(stripped) or _MIME_TYPE_RE.match(stripped):
            return True, "non_secret_asset_or_url"
        if _ROUTE_PATH_RE.match(stripped):
            return True, "non_secret_asset_or_url"
        if _CSP_NONCE_RE.search(line) and re.search(
            rf"""\bnonce\s*[:=]\s*["']?{re.escape(stripped)}""", line, re.I
        ):
            return True, "csp_nonce"
        if re.search(rf"[?&](?:v|ver|version|hash|cb)=[_-]?{re.escape(stripped)}", line, re.I):
            return True, "asset_cache_buster"
        if _CLOUDFLARE_TELEMETRY_RE.search(line):
            return True, "vendor_telemetry"
        if _SNAKE_IDENT_RE.match(stripped.rstrip("=")) or _KEBAB_IDENT_RE.match(stripped):
            return True, "code_identifier"
        # Relative file paths whose extension sits right after the token (e.g. secrets/foo-bar.json)
        if "/" in stripped and re.search(rf"{re.escape(stripped)}\.[a-z0-9]{{2,5}}\b", line, re.I):
            return True, "non_secret_asset_or_url"
        # Pure alphabetic camelCase/PascalCase identifiers (no digits, no symbols)
        if stripped.isalpha() and not any(c.isdigit() for c in stripped):
            return True, "alphabetic_identifier"

    return False, None
