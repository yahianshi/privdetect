"""Typer CLI entrypoint for privdetect."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from privdetect import __version__
from privdetect.baseline import filter_baseline_findings, load_baseline, write_baseline
from privdetect.config import load_project_config
from privdetect.detector import DetectionEngine
from privdetect.models import ReconInventory, ScanConfig, ScanResult, Severity
from privdetect.output import (
    render_scan_result,
    write_json_report,
    write_markdown_report,
    write_sarif_report,
)
from privdetect.scanners.local import LocalScanner
from privdetect.scanners.remote import RemoteScanner

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

app = typer.Typer(
    name="privdetect",
    help="Scan local codebases, Git repositories, and remote JS bundles for leaked secrets.",
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"privdetect {__version__}")
        raise typer.Exit()


def _parse_headers(raw_headers: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_headers or []:
        if ":" not in item:
            typer.secho(
                f"Error: Invalid --header '{item}'. Expected 'Name: Value'.",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(code=2)
        key, value = item.split(":", 1)
        parsed[key.strip()] = value.strip()
    return parsed


def _load_urls_file(urls_file: Path) -> list[str]:
    if not urls_file.is_file():
        typer.secho(
            f"Error: URLs file does not exist: {urls_file}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)
    urls: list[str] = []
    for raw in urls_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            urls.append(stripped)
    return urls


@app.command()
def scan_command(
    path: Annotated[
        Path | None,
        typer.Option(
            "--path",
            "-p",
            help="Local directory or file path to scan.",
        ),
    ] = None,
    url: Annotated[
        str | None,
        typer.Option(
            "--url",
            "-u",
            help="Remote web URL to scan HTML, linked JS bundles, and sourcemaps.",
        ),
    ] = None,
    urls_file: Annotated[
        Path | None,
        typer.Option(
            "--urls-file",
            help="File containing multiple remote URLs (one per line) to scan.",
        ),
    ] = None,
    config_file: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Path to a .privdetect.toml configuration file.",
        ),
    ] = None,
    min_entropy: Annotated[
        float | None,
        typer.Option(
            "--min-entropy",
            min=0.0,
            max=8.0,
            help="Minimum Shannon entropy threshold (default: 3.8).",
        ),
    ] = None,
    min_confidence: Annotated[
        float | None,
        typer.Option(
            "--min-confidence",
            min=0.0,
            max=1.0,
            help="Minimum confidence score 0.0-1.0 (default: 0.45).",
        ),
    ] = None,
    min_severity: Annotated[
        Severity | None,
        typer.Option(
            "--min-severity",
            case_sensitive=False,
            help="Minimum finding severity (info, low, medium, high, critical).",
        ),
    ] = None,
    json_output: Annotated[
        Path | None,
        typer.Option(
            "--json",
            help="Write scan report as JSON to the specified file path.",
        ),
    ] = None,
    sarif_output: Annotated[
        Path | None,
        typer.Option(
            "--sarif",
            help="Write scan report in SARIF v2.1.0 format for CI code scanning.",
        ),
    ] = None,
    markdown_output: Annotated[
        Path | None,
        typer.Option(
            "--markdown",
            help="Write a shareable Markdown security audit report.",
        ),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help="Suppress pre-existing findings matching a baseline JSON file.",
        ),
    ] = None,
    write_baseline_path: Annotated[
        Path | None,
        typer.Option(
            "--write-baseline",
            help="Write current findings' fingerprints to a baseline JSON file.",
        ),
    ] = None,
    redact: Annotated[
        bool | None,
        typer.Option(
            "--redact/--no-redact",
            help="Mask secret values with asterisks in output (default: no-redact).",
        ),
    ] = None,
    show_secrets: Annotated[
        bool,
        typer.Option(
            "--show-secrets",
            help="Reveal full unredacted secret values in output.",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-V",
            help="Include surrounding line context snippets in terminal output.",
        ),
    ] = False,
    staged: Annotated[
        bool,
        typer.Option(
            "--staged",
            help="Scan only staged Git changes (ideal for pre-commit hooks).",
        ),
    ] = False,
    git_history: Annotated[
        bool,
        typer.Option(
            "--git-history",
            help="Also scan recent Git commit diffs when scanning a local repository.",
        ),
    ] = False,
    max_commits: Annotated[
        int,
        typer.Option(
            "--max-commits",
            min=1,
            help="Maximum recent commits to inspect when --git-history is enabled.",
        ),
    ] = 50,
    no_gitignore: Annotated[
        bool,
        typer.Option(
            "--no-gitignore",
            help="Do not skip files ignored by .gitignore during local scans.",
        ),
    ] = False,
    include_internal_paths: Annotated[
        bool | None,
        typer.Option(
            "--include-internal-paths/--no-internal-paths",
            help="Flag internal/staging URLs and API routes during local scans.",
        ),
    ] = None,
    dump_sourcemaps: Annotated[
        Path | None,
        typer.Option(
            "--dump-sourcemaps",
            help="Write unpacked sourcemap source files to a local directory (--url/--urls-file).",
        ),
    ] = None,
    recon: Annotated[
        bool,
        typer.Option(
            "--recon",
            help="Collect API endpoints, WebSocket URLs, and cloud storage buckets (--url).",
        ),
    ] = False,
    include_third_party: Annotated[
        bool,
        typer.Option(
            "--include-third-party",
            help="Also scan third-party widget/CDN scripts (Turnstile, GTM, etc.) on --url.",
        ),
    ] = False,
    allowlist: Annotated[
        list[str] | None,
        typer.Option(
            "--allowlist",
            help="Regex or literal pattern to suppress false positives (repeatable).",
        ),
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            help="Custom HTTP header for --url scans, e.g. 'Authorization: Bearer ...'.",
        ),
    ] = None,
    proxy: Annotated[
        str | None,
        typer.Option(
            "--proxy",
            help="HTTP/HTTPS proxy URL for --url scans.",
        ),
    ] = None,
    fail_on_findings: Annotated[
        bool,
        typer.Option(
            "--fail-on-findings",
            help="Exit with code 1 if any findings are detected (useful for CI/CD).",
        ),
    ] = False,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            callback=_version_callback,
            is_eager=True,
            help="Show privdetect version and exit.",
        ),
    ] = False,
) -> None:
    """Run a secret scan against a local codebase (--path) or remote web app (--url/--urls-file)."""
    targets_provided = sum(x is not None for x in (path, url, urls_file))
    if targets_provided != 1:
        typer.secho(
            "Error: Provide exactly one target using --path, --url, or --urls-file.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    proj_cfg = load_project_config(target_path=path, explicit_config=config_file)
    effective_entropy = (
        min_entropy
        if min_entropy is not None
        else (proj_cfg.min_entropy if proj_cfg.min_entropy is not None else 3.8)
    )
    effective_confidence = (
        min_confidence
        if min_confidence is not None
        else (proj_cfg.min_confidence if proj_cfg.min_confidence is not None else 0.45)
    )
    effective_severity = (
        min_severity
        if min_severity is not None
        else (proj_cfg.min_severity if proj_cfg.min_severity is not None else Severity.INFO)
    )
    if show_secrets:
        effective_redact = False
    elif redact is not None:
        effective_redact = redact
    elif proj_cfg.redact is not None:
        effective_redact = proj_cfg.redact
    else:
        effective_redact = False

    effective_internal_local = (
        include_internal_paths
        if include_internal_paths is not None
        else (
            proj_cfg.include_internal_paths
            if proj_cfg.include_internal_paths is not None
            else False
        )
    )

    merged_allowlist = tuple([*proj_cfg.allowlist, *(allowlist or [])])
    parsed_headers = _parse_headers(header)

    config = ScanConfig(
        min_entropy=effective_entropy,
        min_confidence=effective_confidence,
        redact=effective_redact,
        custom_allowlist=merged_allowlist,
        ignore_paths=tuple(proj_cfg.ignore_paths),
        headers=parsed_headers,
        proxy=proxy,
        dump_sourcemaps_dir=str(dump_sourcemaps) if dump_sourcemaps is not None else None,
        collect_recon=recon,
        include_third_party=include_third_party,
    )
    engine = DetectionEngine(config=config, extra_rules=proj_cfg.custom_rules)
    console = Console()

    result: ScanResult
    spinner_msg = "[bold cyan]Initializing privdetect scan...[/bold cyan]"
    with console.status(spinner_msg, spinner="dots") as status:
        def update_status(message: str) -> None:
            status.update(f"[bold cyan]{message}[/bold cyan]")

        if path is not None:
            local_scanner = LocalScanner(engine=engine, config=config)
            result = local_scanner.scan(
                target_path=path,
                respect_gitignore=not no_gitignore,
                include_git_history=git_history,
                max_commits=max_commits,
                staged_only=staged,
                include_internal_paths=effective_internal_local,
                progress_callback=update_status,
            )
        elif url is not None:
            remote_scanner = RemoteScanner(engine=engine, config=config)
            result = remote_scanner.scan(
                target_url=url,
                progress_callback=update_status,
            )
        else:
            assert urls_file is not None
            target_urls = _load_urls_file(urls_file)
            remote_scanner = RemoteScanner(engine=engine, config=config)
            result = ScanResult(target=str(urls_file), target_type="remote")
            api_set: set[str] = set()
            ws_set: set[str] = set()
            bucket_set: set[str] = set()
            for idx, target_u in enumerate(target_urls, start=1):
                update_status(f"Scanning URL {idx}/{len(target_urls)}: {target_u}")
                sub = remote_scanner.scan(target_url=target_u)
                result.findings.extend(sub.findings)
                result.files_scanned += sub.files_scanned
                result.files_skipped += sub.files_skipped
                result.bundles_discovered += sub.bundles_discovered
                result.sourcemaps_unpacked += sub.sourcemaps_unpacked
                result.sourcemaps_dumped += sub.sourcemaps_dumped
                result.duration_seconds += sub.duration_seconds
                result.errors.extend(sub.errors)
                api_set.update(sub.recon.api_endpoints)
                ws_set.update(sub.recon.websocket_urls)
                bucket_set.update(sub.recon.cloud_buckets)
            result.recon = ReconInventory(
                api_endpoints=sorted(api_set),
                websocket_urls=sorted(ws_set),
                cloud_buckets=sorted(bucket_set),
            )

    min_rank = _SEVERITY_RANK[effective_severity]
    if min_rank > 0:
        result.findings = [
            f for f in result.findings if _SEVERITY_RANK.get(f.severity, 0) >= min_rank
        ]

    baseline_suppressed = 0
    if baseline is not None:
        baseline_fps = load_baseline(baseline)
        result.findings, baseline_suppressed = filter_baseline_findings(
            result.findings, baseline_fps
        )

    render_scan_result(result, console=console, redact=effective_redact, verbose=verbose)
    if baseline_suppressed:
        console.print(
            f"[dim]Suppressed {baseline_suppressed} pre-existing finding(s) via baseline.[/dim]"
        )

    if write_baseline_path is not None:
        written_bl = write_baseline(result.findings, write_baseline_path)
        console.print(f"[bold green]Baseline written to:[/bold green] {written_bl}")

    if json_output is not None:
        written = write_json_report(result, json_output, redact=effective_redact)
        console.print(f"[bold green]JSON report written to:[/bold green] {written}")

    if sarif_output is not None:
        written_sarif = write_sarif_report(result, sarif_output, redact=effective_redact)
        console.print(f"[bold green]SARIF report written to:[/bold green] {written_sarif}")

    if markdown_output is not None:
        written_md = write_markdown_report(result, markdown_output, redact=effective_redact)
        console.print(f"[bold green]Markdown report written to:[/bold green] {written_md}")

    if result.errors and result.files_scanned == 0:
        raise typer.Exit(code=1)

    if fail_on_findings and result.findings:
        raise typer.Exit(code=1)


def main() -> None:
    """Console script entry point."""
    app()


if __name__ == "__main__":
    main()
