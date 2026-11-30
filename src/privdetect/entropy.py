"""Shannon entropy calculation and high-entropy token extraction."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

# Linear-time token pattern: contiguous token-like substrings (base64/urlsafe/hex/alnum),
# allowing '=' only as trailing base64 padding so KEY=VALUE assignments split cleanly.
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")


@dataclass(frozen=True, slots=True)
class EntropyCandidate:
    """A candidate token extracted from text along with its Shannon entropy."""

    token: str
    start: int
    end: int
    entropy: float
    charset: str


def calculate_shannon_entropy(data: str) -> float:
    """Calculate the Shannon entropy (in bits per character) of a string.

    Args:
        data: Input string to evaluate.

    Returns:
        Shannon entropy in bits/char. Returns 0.0 for empty strings or
        single-character-alphabet strings.
    """
    if not data or len(data) < 2:
        return 0.0

    length = len(data)
    counts = Counter(data)
    if len(counts) <= 1:
        return 0.0

    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def classify_charset(token: str) -> str:
    """Classify the character set of a candidate secret token."""
    if _HEX_RE.match(token):
        return "hex"
    if _BASE64_CHARS_RE.match(token) and (
        any(c in token for c in "+/=_")
        or (any(c.islower() for c in token) and any(c.isupper() for c in token))
    ):
        return "base64"
    if token.isalnum():
        return "alphanumeric"
    return "generic"


def extract_candidate_tokens(
    line: str,
    min_length: int = 16,
    max_length: int = 512,
) -> list[EntropyCandidate]:
    """Extract candidate token substrings from a single line of text.

    Args:
        line: Line of text to inspect.
        min_length: Minimum token length to consider.
        max_length: Maximum token length to compute entropy on directly.

    Returns:
        List of EntropyCandidate objects in left-to-right order.
    """
    candidates: list[EntropyCandidate] = []
    for match in _TOKEN_RE.finditer(line):
        token = match.group(0)
        if len(token) < min_length or len(token) > max_length:
            continue
        # Strip leading/trailing separators often attached to variable names or delimiters
        stripped = token.strip("_-")
        # If '=' is followed immediately by token chars (e.g. KEY=value), it is an assignment,
        # not base64 padding.
        if stripped.endswith("=") and match.end() < len(line) and (
            line[match.end()].isalnum() or line[match.end()] in "\"'/"
        ):
            stripped = stripped.rstrip("=")
        if len(stripped) < min_length:
            continue
        lead_offset = len(token) - len(token.lstrip("_-"))
        start = match.start() + lead_offset
        end = start + len(stripped)
        entropy = calculate_shannon_entropy(stripped)
        charset = classify_charset(stripped)
        candidates.append(
            EntropyCandidate(
                token=stripped,
                start=start,
                end=end,
                entropy=entropy,
                charset=charset,
            )
        )
    return candidates


def find_high_entropy_strings(
    line: str,
    min_entropy: float = 3.8,
    min_length: int = 16,
) -> list[EntropyCandidate]:
    """Find candidate tokens on a line whose Shannon entropy meets min_entropy."""
    return [
        candidate
        for candidate in extract_candidate_tokens(line, min_length=min_length)
        if candidate.entropy >= min_entropy
    ]
