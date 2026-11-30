"""Tests for baseline fingerprinting and suppression."""

from __future__ import annotations

import json
from pathlib import Path

from privdetect.baseline import (
    filter_baseline_findings,
    load_baseline,
    write_baseline,
)
from privdetect.detector import DetectionEngine


def test_baseline_write_load_and_filter_survives_line_shift(tmp_path: Path) -> None:
    engine = DetectionEngine()
    v1_findings = engine.scan_text(
        'DB_PASSWORD = "LegacyProdPassword99!"\n',
        file_path="app.py",
    )
    assert len(v1_findings) == 1

    baseline_file = tmp_path / ".privdetect-baseline.json"
    write_baseline(v1_findings, baseline_file)

    raw_doc = json.loads(baseline_file.read_text(encoding="utf-8"))
    assert "LegacyProdPassword99!" not in json.dumps(raw_doc)
    assert raw_doc["total"] == 1

    # Simulate line shift + a newly added secret
    v2_findings = engine.scan_text(
        "\n\n# added comment\n"
        'DB_PASSWORD = "LegacyProdPassword99!"\n'
        'NEW_KEY = "' + "sk_live_" + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf"\n',
        file_path="app.py",
    )
    fps = load_baseline(baseline_file)
    remaining, suppressed_count = filter_baseline_findings(v2_findings, fps)
    assert suppressed_count == 1
    assert len(remaining) == 1
    assert remaining[0].rule_id == "STRIPE_LIVE_KEY"
