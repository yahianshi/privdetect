"""Core DetectionEngine coordinating rules, Shannon entropy, filtering, and scoring."""

from __future__ import annotations

import re
from collections.abc import Sequence

from privdetect.entropy import calculate_shannon_entropy, find_high_entropy_strings
from privdetect.filters import is_false_positive
from privdetect.models import Finding, ScanConfig, Severity, SourceType
from privdetect.patterns import (
    BUILTIN_RULES,
    INTERNAL_PATH_RULES,
    SecretRule,
    infer_descriptive_rule_name,
)
from privdetect.scoring import redact_secret, score_confidence

_MAX_SNIPPET_LENGTH = 160
_LHS_IDENTIFIER_RE = re.compile(
    r"""([A-Za-z_][A-Za-z0-9_.-]*)["']?\s*[:=]\s*["']?(?:Bearer\s+)?$""",
    re.IGNORECASE,
)


def extract_assignment_identifier(line: str, col_start: int) -> str | None:
    """Extract the LHS variable or key name when a secret appears in an assignment."""
    prefix = line[max(0, col_start - 120) : col_start]
    match = _LHS_IDENTIFIER_RE.search(prefix)
    if not match:
        return None
    ident = match.group(1).strip(".")
    return ident or None


def _build_snippet(line: str, col_start: int, col_end: int) -> str:
    """Create a bounded snippet centered around the match for safe display."""
    clean = line.rstrip("\r\n")
    if len(clean) <= _MAX_SNIPPET_LENGTH:
        return clean.strip()

    half_window = (_MAX_SNIPPET_LENGTH - (col_end - col_start)) // 2
    half_window = max(24, half_window)
    window_start = max(0, col_start - half_window)
    window_end = min(len(clean), col_end + half_window)
    prefix = "..." if window_start > 0 else ""
    suffix = "..." if window_end < len(clean) else ""
    return f"{prefix}{clean[window_start:window_end].strip()}{suffix}"


def _extract_context_window(line: str, col_start: int, col_end: int, radius: int = 240) -> str:
    """Extract a bounded context window around a match (safe on huge minified lines)."""
    start = max(0, col_start - radius)
    end = min(len(line), col_end + radius)
    return line[start:end]


class DetectionEngine:
    """Combines signature rules, Shannon entropy, allowlists, and confidence scoring."""

    def __init__(
        self,
        config: ScanConfig | None = None,
        extra_rules: Sequence[SecretRule] = (),
    ) -> None:
        self.config = config or ScanConfig()
        all_rules = (*extra_rules, *BUILTIN_RULES)
        self._single_line_rules: tuple[SecretRule, ...] = tuple(
            r for r in all_rules if not r.multiline
        )
        self._multiline_rules: tuple[SecretRule, ...] = tuple(
            r for r in all_rules if r.multiline
        )
        self._internal_path_rules: tuple[SecretRule, ...] = INTERNAL_PATH_RULES

    def scan_text(
        self,
        content: str,
        file_path: str,
        source_type: SourceType = SourceType.LOCAL_FILE,
        include_internal_paths: bool | None = None,
        metadata: dict[str, str] | None = None,
    ) -> list[Finding]:
        """Scan text content for leaked secrets, credentials, and optionally internal API paths."""
        if not content:
            return []

        findings: list[Finding] = []
        seen_keys: set[tuple[int, str, str]] = set()
        extra_meta = dict(metadata) if metadata else {}

        # 1. Multiline rules (e.g., PEM / SSH / PGP private key blocks)
        multiline_spans: list[tuple[int, int]] = []
        for rule in self._multiline_rules:
            for match in rule.pattern.finditer(content):
                secret = match.group(rule.secret_group)
                suppressed, _ = is_false_positive(
                    secret,
                    secret,
                    rule_id=rule.rule_id,
                    custom_allowlist=self.config.custom_allowlist,
                )
                if suppressed:
                    continue

                start_idx = match.start(rule.secret_group)
                end_idx = match.end(rule.secret_group)
                line_number = content.count("\n", 0, start_idx) + 1
                line_start = content.rfind("\n", 0, start_idx) + 1
                col_start = start_idx - line_start
                first_line = secret.splitlines()[0]
                entropy = calculate_shannon_entropy(secret)
                score, conf_level, keywords = score_confidence(
                    base_weight=rule.base_weight,
                    entropy=entropy,
                    min_entropy=self.config.min_entropy,
                    context_text=first_line,
                    category=rule.category,
                )
                if score < self.config.min_confidence:
                    continue

                dedupe_key = (line_number, rule.rule_id, secret)
                if dedupe_key in seen_keys:
                    continue
                seen_keys.add(dedupe_key)
                multiline_spans.append((start_idx, end_idx))

                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        confidence=score,
                        confidence_level=conf_level,
                        entropy=entropy,
                        file_path=file_path,
                        line_number=line_number,
                        column_start=col_start,
                        column_end=col_start + len(first_line),
                        secret_value=secret,
                        redacted_value=redact_secret(secret),
                        line_snippet=_build_snippet(first_line, 0, len(first_line)),
                        matched_keywords=keywords,
                        source_type=source_type,
                        metadata=dict(extra_meta),
                    )
                )

        # Build active line rules
        active_rules: list[SecretRule] = list(self._single_line_rules)
        use_internal = (
            self.config.include_internal_paths
            if include_internal_paths is None
            else include_internal_paths
        )
        if use_internal:
            active_rules.extend(self._internal_path_rules)

        # Track character offset per line to skip lines inside multiline key blocks
        char_offset = 0
        for line_number, line in enumerate(content.splitlines(keepends=True), start=1):
            line_len = len(line)
            line_end_offset = char_offset + line_len
            inside_multiline = any(
                span_start <= char_offset < span_end for span_start, span_end in multiline_spans
            )
            char_offset = line_end_offset
            if inside_multiline:
                continue

            stripped_line = line.rstrip("\r\n")
            if not stripped_line.strip():
                continue

            matched_spans_on_line: list[tuple[int, int]] = []

            # 2. Single-line regex signature rules
            for rule in active_rules:
                for match in rule.pattern.finditer(stripped_line):
                    secret = match.group(rule.secret_group)
                    col_start = match.start(rule.secret_group)
                    col_end = match.end(rule.secret_group)
                    context_window = _extract_context_window(stripped_line, col_start, col_end)

                    suppressed, _ = is_false_positive(
                        secret,
                        context_window,
                        rule_id=rule.rule_id,
                        custom_allowlist=self.config.custom_allowlist,
                    )
                    if suppressed:
                        continue

                    entropy = calculate_shannon_entropy(secret)
                    score, conf_level, keywords = score_confidence(
                        base_weight=rule.base_weight,
                        entropy=entropy,
                        min_entropy=self.config.min_entropy,
                        context_text=context_window,
                        category=rule.category,
                    )
                    if score < self.config.min_confidence:
                        continue

                    dedupe_key = (line_number, rule.rule_id, secret)
                    if dedupe_key in seen_keys:
                        continue
                    # Avoid double-reporting a secret under a generic rule when a
                    # specific credential rule already matched the same span.
                    if rule.rule_id in (
                        "BEARER_AUTH_HEADER",
                        "GENERIC_API_KEY_HEADER",
                        "GENERIC_SECRET_ASSIGNMENT",
                        "ENV_SECRET_ASSIGNMENT",
                    ) and any(
                        not (col_end <= m_start or col_start >= m_end)
                        for m_start, m_end in matched_spans_on_line
                    ):
                        continue
                    seen_keys.add(dedupe_key)
                    matched_spans_on_line.append((col_start, col_end))

                    identifier = extract_assignment_identifier(stripped_line, col_start)
                    display_rule_name = infer_descriptive_rule_name(
                        rule.rule_id, rule.name, identifier
                    )

                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=display_rule_name,
                            category=rule.category,
                            severity=rule.severity,
                            confidence=score,
                            confidence_level=conf_level,
                            entropy=entropy,
                            file_path=file_path,
                            line_number=line_number,
                            column_start=col_start,
                            column_end=col_end,
                            secret_value=secret,
                            redacted_value=redact_secret(secret),
                            line_snippet=_build_snippet(stripped_line, col_start, col_end),
                            matched_keywords=keywords,
                            identifier=identifier,
                            source_type=source_type,
                            metadata=dict(extra_meta),
                        )
                    )

            # 3. High-entropy heuristic scan (catches unknown token formats)
            if self.config.scan_entropy:
                # Hex strings have theoretical max entropy 4.0 bits/char; allow slightly
                # lower threshold when paired with security keyword context.
                hex_floor = min(self.config.min_entropy, 3.45)
                for candidate in find_high_entropy_strings(
                    stripped_line,
                    min_entropy=hex_floor,
                    min_length=16,
                ):
                    # Skip tokens already covered by a signature rule on this line
                    if any(
                        not (candidate.end <= m_start or candidate.start >= m_end)
                        for m_start, m_end in matched_spans_on_line
                    ):
                        continue

                    context_window = _extract_context_window(
                        stripped_line, candidate.start, candidate.end
                    )
                    suppressed, _ = is_false_positive(
                        candidate.token,
                        context_window,
                        rule_id="HIGH_ENTROPY",
                        custom_allowlist=self.config.custom_allowlist,
                    )
                    if suppressed:
                        continue

                    # Require either strong entropy margin or keyword context to curb noise
                    base_weight = 0.40 if candidate.charset == "base64" else 0.36
                    score, conf_level, keywords = score_confidence(
                        base_weight=base_weight,
                        entropy=candidate.entropy,
                        min_entropy=self.config.min_entropy,
                        context_text=context_window,
                        category="high_entropy",
                    )
                    if candidate.charset != "hex" and candidate.entropy < self.config.min_entropy:
                        continue
                    if (
                        candidate.charset == "hex"
                        and not keywords
                        and candidate.entropy < self.config.min_entropy
                    ):
                        continue
                    if not keywords and candidate.entropy < (self.config.min_entropy + 0.5):
                        continue
                    if score < self.config.min_confidence:
                        continue

                    dedupe_key = (line_number, "HIGH_ENTROPY", candidate.token)
                    if dedupe_key in seen_keys:
                        continue
                    seen_keys.add(dedupe_key)

                    severity = (
                        Severity.HIGH
                        if keywords and candidate.entropy >= 4.2
                        else Severity.MEDIUM
                    )
                    identifier = extract_assignment_identifier(stripped_line, candidate.start)
                    default_name = f"High-Entropy {candidate.charset.capitalize()} String"
                    display_rule_name = infer_descriptive_rule_name(
                        "HIGH_ENTROPY", default_name, identifier
                    )
                    findings.append(
                        Finding(
                            rule_id="HIGH_ENTROPY",
                            rule_name=display_rule_name,
                            category="high_entropy",
                            severity=severity,
                            confidence=score,
                            confidence_level=conf_level,
                            entropy=candidate.entropy,
                            file_path=file_path,
                            line_number=line_number,
                            column_start=candidate.start,
                            column_end=candidate.end,
                            secret_value=candidate.token,
                            redacted_value=redact_secret(candidate.token),
                            line_snippet=_build_snippet(
                                stripped_line, candidate.start, candidate.end
                            ),
                            matched_keywords=keywords,
                            identifier=identifier,
                            source_type=source_type,
                            metadata={"charset": candidate.charset, **extra_meta},
                        )
                    )

        return findings
