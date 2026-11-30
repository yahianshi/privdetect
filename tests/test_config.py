"""Tests for `.privdetect.toml` configuration loading and custom rules."""

from __future__ import annotations

from pathlib import Path

from privdetect.config import load_project_config
from privdetect.detector import DetectionEngine
from privdetect.models import ScanConfig, Severity


def test_load_project_config_and_custom_rule(tmp_path: Path) -> None:
    cfg_file = tmp_path / ".privdetect.toml"
    cfg_file.write_text(
        """
[privdetect]
min_entropy = 4.1
min_confidence = 0.6
min_severity = "high"
redact = true
include_internal_paths = true
allowlist = ["SAFE_PATTERN_123"]
ignore_paths = ["docs/", "*.fixture.py"]

[[privdetect.rules]]
id = "ACME_INTERNAL_TOKEN"
name = "Acme Internal Service Token"
category = "custom_credential"
pattern = "\\\\b(acme_live_[A-Za-z0-9]{16,})\\\\b"
severity = "critical"
base_weight = 0.92
secret_group = 1
""",
        encoding="utf-8",
    )

    loaded = load_project_config(target_path=tmp_path)
    assert loaded.config_path == cfg_file.resolve()
    assert loaded.min_entropy == 4.1
    assert loaded.min_confidence == 0.6
    assert loaded.min_severity == Severity.HIGH
    assert loaded.redact is True
    assert loaded.include_internal_paths is True
    assert loaded.allowlist == ["SAFE_PATTERN_123"]
    assert loaded.ignore_paths == ["docs/", "*.fixture.py"]
    assert len(loaded.custom_rules) == 1

    engine = DetectionEngine(
        config=ScanConfig(
            min_entropy=loaded.min_entropy or 3.8,
            custom_allowlist=tuple(loaded.allowlist),
        ),
        extra_rules=loaded.custom_rules,
    )
    findings = engine.scan_text(
        'TOKEN = "acme_live_1234567890abcdef"\nIGNORED = "SAFE_PATTERN_123_456789"\n',
        file_path="app.py",
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "ACME_INTERNAL_TOKEN"
    assert findings[0].severity == Severity.CRITICAL
