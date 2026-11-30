"""Tests for Shannon entropy calculation and candidate extraction."""

from __future__ import annotations

import math

from privdetect.entropy import (
    calculate_shannon_entropy,
    classify_charset,
    extract_candidate_tokens,
    find_high_entropy_strings,
)


def test_entropy_empty_and_uniform_strings() -> None:
    assert calculate_shannon_entropy("") == 0.0
    assert calculate_shannon_entropy("a") == 0.0
    assert calculate_shannon_entropy("aaaaaaaaaaaa") == 0.0


def test_entropy_known_distributions() -> None:
    # Equal binary distribution -> exactly 1.0 bit/char
    assert math.isclose(calculate_shannon_entropy("01010101"), 1.0, rel_tol=1e-6)
    # 16 unique hex chars -> log2(16) == 4.0 bits/char
    assert math.isclose(calculate_shannon_entropy("0123456789abcdef"), 4.0, rel_tol=1e-6)


def test_entropy_high_for_random_tokens() -> None:
    token = "xK9mP2vQ8rL4nW7zB3yF6cJ1hN5dG0sA"
    entropy = calculate_shannon_entropy(token)
    assert entropy > 4.5


def test_classify_charset() -> None:
    assert classify_charset("0123456789abcdefABCDEF") == "hex"
    assert classify_charset("AbCdEfGhIjKlMnOp+/==") == "base64"
    assert classify_charset("abc123def456ghij") == "alphanumeric"


def test_extract_and_filter_high_entropy_tokens() -> None:
    line = (
        'const low = "aaaaaaaaaaaaaaaaaaaa"; '
        'const secret = "q9W3eR7tY2uI5oP8aS1dF4gH6jK0lZ3x";'
    )
    candidates = extract_candidate_tokens(line, min_length=16)
    tokens = {c.token for c in candidates}
    assert "aaaaaaaaaaaaaaaaaaaa" in tokens
    assert "q9W3eR7tY2uI5oP8aS1dF4gH6jK0lZ3x" in tokens

    high = find_high_entropy_strings(line, min_entropy=3.8, min_length=16)
    high_tokens = {c.token for c in high}
    assert "q9W3eR7tY2uI5oP8aS1dF4gH6jK0lZ3x" in high_tokens
    assert "aaaaaaaaaaaaaaaaaaaa" not in high_tokens
