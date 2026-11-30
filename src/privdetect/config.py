"""Project configuration loader for `.privdetect.toml`."""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from privdetect.models import Severity
from privdetect.patterns import SecretRule

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None


@dataclass(slots=True)
class ProjectConfig:
    """Settings loaded from a `.privdetect.toml` configuration file."""

    min_entropy: float | None = None
    min_confidence: float | None = None
    min_severity: Severity | None = None
    redact: bool | None = None
    include_internal_paths: bool | None = None
    allowlist: list[str] = field(default_factory=list)
    ignore_paths: list[str] = field(default_factory=list)
    custom_rules: list[SecretRule] = field(default_factory=list)
    config_path: Path | None = None


def _parse_severity(raw: Any) -> Severity | None:
    if not isinstance(raw, str):
        return None
    try:
        return Severity(raw.strip().lower())
    except ValueError:
        return None


def _parse_custom_rules(raw_rules: Any) -> list[SecretRule]:
    if not isinstance(raw_rules, list):
        return []
    parsed: list[SecretRule] = []
    for idx, entry in enumerate(raw_rules, start=1):
        if not isinstance(entry, dict):
            continue
        regex_str = entry.get("pattern")
        if not isinstance(regex_str, str) or not regex_str:
            continue
        try:
            compiled = re.compile(regex_str)
        except re.error:
            continue

        rule_id = str(entry.get("id") or f"CUSTOM_RULE_{idx}").strip()
        name = str(entry.get("name") or rule_id).strip()
        category = str(entry.get("category") or "custom").strip()
        severity = _parse_severity(entry.get("severity")) or Severity.HIGH
        base_weight = float(entry.get("base_weight", 0.80))
        secret_group = int(entry.get("secret_group", 0))
        multiline = bool(entry.get("multiline", False))
        description = str(entry.get("description") or "")

        parsed.append(
            SecretRule(
                rule_id=rule_id,
                name=name,
                category=category,
                pattern=compiled,
                severity=severity,
                base_weight=max(0.0, min(1.0, base_weight)),
                secret_group=secret_group,
                multiline=multiline,
                description=description,
            )
        )
    return parsed


def load_project_config(
    target_path: Path | None = None,
    explicit_config: Path | None = None,
) -> ProjectConfig:
    """Discover and parse `.privdetect.toml` if present.

    Search order:
    1. ``explicit_config`` if provided.
    2. ``<target_path>/.privdetect.toml`` (or parent dir if ``target_path`` is a file).
    3. ``Path.cwd()/.privdetect.toml``.
    """
    if tomllib is None:  # pragma: no cover
        return ProjectConfig()

    candidates: list[Path] = []
    if explicit_config is not None:
        candidates.append(explicit_config)
    else:
        if target_path is not None:
            base = target_path if target_path.is_dir() else target_path.parent
            candidates.append(base / ".privdetect.toml")
        candidates.append(Path.cwd() / ".privdetect.toml")

    chosen: Path | None = None
    for cand in candidates:
        if cand.is_file():
            chosen = cand.resolve()
            break

    if chosen is None:
        return ProjectConfig()

    try:
        raw_data = tomllib.loads(chosen.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ProjectConfig()

    section: dict[str, Any] = (
        raw_data["privdetect"]
        if isinstance(raw_data.get("privdetect"), dict)
        else raw_data
    )

    allowlist = [
        str(item) for item in section.get("allowlist", []) if isinstance(item, str) and item
    ]
    ignore_paths = [
        str(item) for item in section.get("ignore_paths", []) if isinstance(item, str) and item
    ]
    custom_rules = _parse_custom_rules(
        section.get("rules") or raw_data.get("rules")
    )

    min_entropy_raw = section.get("min_entropy")
    min_conf_raw = section.get("min_confidence")
    redact_raw = section.get("redact")
    internal_raw = section.get("include_internal_paths")

    return ProjectConfig(
        min_entropy=float(min_entropy_raw) if isinstance(min_entropy_raw, (int, float)) else None,
        min_confidence=(
            float(min_conf_raw) if isinstance(min_conf_raw, (int, float)) else None
        ),
        min_severity=_parse_severity(section.get("min_severity")),
        redact=bool(redact_raw) if isinstance(redact_raw, bool) else None,
        include_internal_paths=(
            bool(internal_raw) if isinstance(internal_raw, bool) else None
        ),
        allowlist=allowlist,
        ignore_paths=ignore_paths,
        custom_rules=custom_rules,
        config_path=chosen,
    )
