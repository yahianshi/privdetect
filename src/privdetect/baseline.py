"""Baseline fingerprinting for ignoring pre-existing findings across CI runs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from privdetect.models import Finding


def finding_fingerprint(finding: Finding) -> str:
    """Compute a deterministic SHA-256 fingerprint independent of line shifts."""
    payload = "\x00".join(
        [
            finding.rule_id,
            finding.file_path,
            finding.identifier or "",
            finding.secret_value,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_baseline(baseline_path: Path) -> set[str]:
    """Load finding fingerprints from a baseline JSON file."""
    if not baseline_path.is_file():
        return set()
    try:
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()

    entries = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return set()
    return {
        str(item["fingerprint"])
        for item in entries
        if isinstance(item, dict) and isinstance(item.get("fingerprint"), str)
    }


def filter_baseline_findings(
    findings: list[Finding],
    baseline_fingerprints: set[str],
) -> tuple[list[Finding], int]:
    """Filter out findings already recorded in the baseline."""
    if not baseline_fingerprints:
        return findings, 0
    kept: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if finding_fingerprint(finding) in baseline_fingerprints:
            suppressed += 1
        else:
            kept.append(finding)
    return kept, suppressed


def write_baseline(findings: list[Finding], output_path: Path) -> Path:
    """Write a baseline JSON file containing SHA-256 fingerprints (no raw secrets)."""
    resolved = output_path.expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    records: list[dict[str, str | None]] = []
    for finding in findings:
        fp = finding_fingerprint(finding)
        if fp in seen:
            continue
        seen.add(fp)
        records.append(
            {
                "fingerprint": fp,
                "rule_id": finding.rule_id,
                "file_path": finding.file_path,
                "identifier": finding.identifier,
            }
        )
    doc = {"version": 1, "total": len(records), "findings": records}
    resolved.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return resolved
