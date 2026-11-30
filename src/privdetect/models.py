"""Data models for privdetect findings, configuration, and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity classification for detected findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ConfidenceLevel(str, Enum):
    """Qualitative confidence tier derived from numeric confidence score."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class SourceType(str, Enum):
    """Origin type of the scanned artifact."""

    LOCAL_FILE = "local_file"
    GIT_COMMIT = "git_commit"
    REMOTE_HTML = "remote_html"
    REMOTE_JS_BUNDLE = "remote_js_bundle"
    SOURCEMAP_SOURCE = "sourcemap_source"


@dataclass(slots=True)
class ScanConfig:
    """Configuration controlling secret detection and scanner behavior."""

    min_entropy: float = 3.8
    min_confidence: float = 0.45
    redact: bool = False
    max_file_size_bytes: int = 5 * 1024 * 1024
    max_workers: int = 8
    timeout_seconds: float = 15.0
    include_internal_paths: bool = True
    scan_entropy: bool = True
    custom_allowlist: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()
    headers: dict[str, str] = field(default_factory=dict)
    proxy: str | None = None
    dump_sourcemaps_dir: str | None = None
    collect_recon: bool = False
    include_third_party: bool = False


@dataclass(slots=True)
class ReconInventory:
    """Discovered API endpoints, WebSockets, and cloud storage assets from frontend targets."""

    api_endpoints: list[str] = field(default_factory=list)
    websocket_urls: list[str] = field(default_factory=list)
    cloud_buckets: list[str] = field(default_factory=list)

    def is_empty(self) -> bool:
        """Return True when no recon artifacts were collected."""
        return not (self.api_endpoints or self.websocket_urls or self.cloud_buckets)

    def to_dict(self) -> dict[str, list[str]]:
        """Serialize recon inventory to JSON-compatible dictionary."""
        return {
            "api_endpoints": list(self.api_endpoints),
            "websocket_urls": list(self.websocket_urls),
            "cloud_buckets": list(self.cloud_buckets),
        }


@dataclass(slots=True)
class Finding:
    """Represents a single secret, credential, or sensitive endpoint finding."""

    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    confidence: float
    confidence_level: ConfidenceLevel
    entropy: float
    file_path: str
    line_number: int
    column_start: int
    column_end: int
    secret_value: str
    redacted_value: str
    line_snippet: str
    matched_keywords: list[str] = field(default_factory=list)
    identifier: str | None = None
    source_type: SourceType = SourceType.LOCAL_FILE
    metadata: dict[str, Any] = field(default_factory=dict)

    def _should_redact(self, redact: bool) -> bool:
        """Return whether this finding's value should be masked."""
        return redact and self.category != "internal_api_path"

    def display_value(self, redact: bool = True) -> str:
        """Return either the redacted or raw secret value."""
        return self.redacted_value if self._should_redact(redact) else self.secret_value

    def display_snippet(self, redact: bool = True) -> str:
        """Return the line snippet with the secret redacted when requested."""
        if (
            self._should_redact(redact)
            and self.secret_value
            and self.secret_value in self.line_snippet
        ):
            return self.line_snippet.replace(self.secret_value, self.redacted_value)
        return self.line_snippet

    def to_dict(self, redact: bool = True) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        is_redacted = self._should_redact(redact)
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 4),
            "confidence_level": self.confidence_level.value,
            "entropy": round(self.entropy, 4),
            "file_path": self.file_path,
            "line_number": self.line_number,
            "column_start": self.column_start,
            "column_end": self.column_end,
            "secret": self.display_value(redact=redact),
            "redacted": is_redacted,
            "line_snippet": self.display_snippet(redact=redact),
            "identifier": self.identifier,
            "matched_keywords": list(self.matched_keywords),
            "source_type": self.source_type.value,
            "metadata": dict(self.metadata),
        }


@dataclass(slots=True)
class ScanResult:
    """Aggregated output of a local or remote scan execution."""

    target: str
    target_type: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    bundles_discovered: int = 0
    sourcemaps_unpacked: int = 0
    sourcemaps_dumped: int = 0
    duration_seconds: float = 0.0
    recon: ReconInventory = field(default_factory=ReconInventory)
    errors: list[str] = field(default_factory=list)

    def severity_counts(self) -> dict[str, int]:
        """Count findings grouped by severity level."""
        counts: dict[str, int] = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self, redact: bool = True) -> dict[str, Any]:
        """Serialize full scan result into a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            "target": self.target,
            "target_type": self.target_type,
            "summary": {
                "total_findings": len(self.findings),
                "severity_counts": self.severity_counts(),
                "files_scanned": self.files_scanned,
                "files_skipped": self.files_skipped,
                "bundles_discovered": self.bundles_discovered,
                "sourcemaps_unpacked": self.sourcemaps_unpacked,
                "sourcemaps_dumped": self.sourcemaps_dumped,
                "duration_seconds": round(self.duration_seconds, 3),
                "errors_count": len(self.errors),
            },
            "findings": [f.to_dict(redact=redact) for f in self.findings],
            "errors": list(self.errors),
        }
        if not self.recon.is_empty():
            data["recon"] = self.recon.to_dict()
        return data
