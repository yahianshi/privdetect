"""Rich terminal rendering and JSON export for privdetect scan results."""

from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from privdetect import __version__
from privdetect.models import ScanResult, Severity

_SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim white",
}


def render_scan_result(
    result: ScanResult,
    console: Console,
    redact: bool = False,
    verbose: bool = False,
) -> None:
    """Render scan summary and findings table using Rich."""
    counts = result.severity_counts()
    summary_parts = [
        f"[bold]Target:[/bold] {result.target} ({result.target_type})",
        f"[bold]Files scanned:[/bold] {result.files_scanned}  "
        f"[bold]Skipped:[/bold] {result.files_skipped}",
    ]
    if result.target_type == "remote":
        smap_info = (
            f"[bold]JS bundles:[/bold] {result.bundles_discovered}  "
            f"[bold]Sourcemaps unpacked:[/bold] {result.sourcemaps_unpacked}"
        )
        if result.sourcemaps_dumped:
            smap_info += f"  [bold]Sources dumped:[/bold] {result.sourcemaps_dumped}"
        summary_parts.append(smap_info)
    summary_parts.append(
        f"[bold]Findings:[/bold] {len(result.findings)} "
        f"(critical: [bold red]{counts['critical']}[/bold red], "
        f"high: [red]{counts['high']}[/red], "
        f"medium: [yellow]{counts['medium']}[/yellow], "
        f"low: [cyan]{counts['low']}[/cyan])  "
        f"[bold]Time:[/bold] {result.duration_seconds:.2f}s"
    )

    border_style = "red" if result.findings else "green"
    console.print(
        Panel(
            "\n".join(summary_parts),
            title="[bold]privdetect Scan Summary[/bold]",
            border_style=border_style,
        )
    )

    if result.errors:
        for err in result.errors:
            console.print(f"[bold yellow]Warning:[/bold yellow] {err}")

    if not result.findings:
        console.print("[bold green]No leaked secrets or exposed credentials detected.[/bold green]")
        return

    table = Table(
        title="Detected Findings",
        show_lines=True,
        header_style="bold magenta",
        expand=True,
    )
    table.add_column("Severity", width=8, no_wrap=True)
    table.add_column("Rule", style="bold", ratio=2)
    table.add_column("Location", overflow="fold", ratio=2)
    table.add_column("Conf", width=11, no_wrap=True)
    table.add_column("Ent", justify="right", width=5, no_wrap=True)
    table.add_column("Secret / Match", overflow="fold", ratio=3)
    if verbose:
        table.add_column("Context", overflow="fold", ratio=3)

    for finding in result.findings:
        sev_style = _SEVERITY_STYLES.get(finding.severity, "white")
        sev_text = Text(finding.severity.value.upper(), style=sev_style)
        location = f"{finding.file_path}:{finding.line_number}"
        conf_text = f"{finding.confidence:.2f} ({finding.confidence_level.value})"
        secret_display = finding.display_value(redact=redact)
        if finding.identifier:
            match_cell: str | Text = Text.assemble(
                (finding.identifier, "bold cyan"),
                (" = ", "dim"),
                secret_display,
            )
        else:
            match_cell = Text(secret_display)

        row_values: list[str | Text] = [
            sev_text,
            finding.rule_name,
            location,
            conf_text,
            f"{finding.entropy:.2f}",
            match_cell,
        ]
        if verbose:
            row_values.append(Text(finding.display_snippet(redact=redact)))

        table.add_row(*row_values)

    console.print(table)

    if not result.recon.is_empty():
        recon_lines: list[str] = []
        if result.recon.api_endpoints:
            recon_lines.append(
                f"[bold cyan]API Endpoints ({len(result.recon.api_endpoints)}):[/bold cyan] "
                + ", ".join(result.recon.api_endpoints[:15])
                + (" ..." if len(result.recon.api_endpoints) > 15 else "")
            )
        if result.recon.websocket_urls:
            recon_lines.append(
                f"[bold cyan]WebSockets ({len(result.recon.websocket_urls)}):[/bold cyan] "
                + ", ".join(result.recon.websocket_urls[:10])
            )
        if result.recon.cloud_buckets:
            recon_lines.append(
                f"[bold cyan]Cloud Buckets ({len(result.recon.cloud_buckets)}):[/bold cyan] "
                + ", ".join(result.recon.cloud_buckets[:10])
            )
        console.print(
            Panel(
                "\n".join(recon_lines),
                title="[bold]Frontend Recon Inventory[/bold]",
                border_style="cyan",
            )
        )


def write_json_report(
    result: ScanResult,
    output_path: Path,
    redact: bool = False,
) -> Path:
    """Write scan results to a JSON file for CI/CD integration."""
    resolved = output_path.expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    payload = result.to_dict(redact=redact)
    resolved.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return resolved


def write_sarif_report(
    result: ScanResult,
    output_path: Path,
    redact: bool = False,
) -> Path:
    """Write scan results in SARIF v2.1.0 format for code scanning platforms."""
    resolved = output_path.expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)

    rules_index: dict[str, int] = {}
    rules_payload: list[dict[str, object]] = []
    results_payload: list[dict[str, object]] = []

    for finding in result.findings:
        if finding.rule_id not in rules_index:
            rules_index[finding.rule_id] = len(rules_payload)
            rules_payload.append(
                {
                    "id": finding.rule_id,
                    "name": finding.rule_name,
                    "shortDescription": {"text": finding.rule_name},
                    "defaultConfiguration": {
                        "level": _SARIF_LEVEL_MAP.get(finding.severity, "warning")
                    },
                    "properties": {"category": finding.category},
                }
            )

        secret_val = finding.display_value(redact=redact)
        ident_part = f" for '{finding.identifier}'" if finding.identifier else ""
        display_secret = (
            f"{finding.identifier} = {secret_val}" if finding.identifier else secret_val
        )
        results_payload.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rules_index[finding.rule_id],
                "level": _SARIF_LEVEL_MAP.get(finding.severity, "warning"),
                "message": {
                    "text": (
                        f"{finding.rule_name} detected{ident_part} "
                        f"(confidence: {finding.confidence:.2f}, "
                        f"entropy: {finding.entropy:.2f}): {display_secret}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {
                                "startLine": max(1, finding.line_number),
                                "startColumn": max(1, finding.column_start + 1),
                                "endColumn": max(1, finding.column_end + 1),
                            },
                        }
                    }
                ],
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "privdetect",
                        "version": __version__,
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }

    resolved.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
    return resolved


def write_markdown_report(
    result: ScanResult,
    output_path: Path,
    redact: bool = False,
) -> Path:
    """Write a shareable Markdown audit report."""
    resolved = output_path.expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    counts = result.severity_counts()

    lines: list[str] = [
        "# privdetect Security Audit Report",
        "",
        f"- **Target:** `{result.target}` ({result.target_type})",
        f"- **Files scanned:** {result.files_scanned} (skipped: {result.files_skipped})",
        f"- **Duration:** {result.duration_seconds:.2f}s",
        (
            f"- **Findings:** {len(result.findings)} "
            f"(critical: {counts['critical']}, high: {counts['high']}, "
            f"medium: {counts['medium']}, low: {counts['low']})"
        ),
        "",
    ]

    if not result.findings:
        lines.append("No leaked secrets or exposed credentials detected.")
    else:
        lines.extend(
            [
                "## Findings",
                "",
                "| Severity | Rule | Location | Confidence | Entropy | Match |",
                "| :--- | :--- | :--- | :--- | ---: | :--- |",
            ]
        )
        for finding in result.findings:
            secret_val = finding.display_value(redact=redact).replace("|", "\\|").replace("\n", " ")
            match_str = f"{finding.identifier} = {secret_val}" if finding.identifier else secret_val
            loc = f"`{finding.file_path}:{finding.line_number}`"
            conf = f"{finding.confidence:.2f} ({finding.confidence_level.value})"
            lines.append(
                f"| **{finding.severity.value.upper()}** | {finding.rule_name} | "
                f"{loc} | {conf} | {finding.entropy:.2f} | `{match_str}` |"
            )

    if not result.recon.is_empty():
        lines.extend(["", "## Frontend Recon Inventory", ""])
        if result.recon.api_endpoints:
            lines.append(f"### API Endpoints ({len(result.recon.api_endpoints)})")
            lines.extend(f"- `{ep}`" for ep in result.recon.api_endpoints)
            lines.append("")
        if result.recon.websocket_urls:
            lines.append(f"### WebSocket URLs ({len(result.recon.websocket_urls)})")
            lines.extend(f"- `{ws}`" for ws in result.recon.websocket_urls)
            lines.append("")
        if result.recon.cloud_buckets:
            lines.append(f"### Cloud Storage Buckets ({len(result.recon.cloud_buckets)})")
            lines.extend(f"- `{b}`" for b in result.recon.cloud_buckets)
            lines.append("")

    resolved.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return resolved
