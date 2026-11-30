"""Tests for Typer CLI interface, flags, redaction, and JSON output."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from privdetect.cli import app
from privdetect.models import ScanResult

runner = CliRunner()


def test_cli_local_scan_shows_unredacted_by_default_and_redacts_with_flag(
    tmp_path: Path,
) -> None:
    target_dir = tmp_path / "repo"
    target_dir.mkdir()
    raw_secret = "ghp_" + "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"
    (target_dir / "settings.py").write_text(f'TOKEN = "{raw_secret}"\n', encoding="utf-8")

    default_json = tmp_path / "out" / "default.json"
    res_default = runner.invoke(
        app,
        ["--path", str(target_dir), "--min-entropy", "3.8", "--json", str(default_json)],
    )
    assert res_default.exit_code == 0, res_default.output
    assert "*" not in res_default.output
    default_payload = json.loads(default_json.read_text(encoding="utf-8"))
    assert default_payload["summary"]["total_findings"] == 1
    assert default_payload["findings"][0]["redacted"] is False
    assert default_payload["findings"][0]["secret"] == raw_secret

    redacted_json = tmp_path / "out" / "redacted.json"
    res_redacted = runner.invoke(
        app,
        [
            "--path",
            str(target_dir),
            "--min-entropy",
            "3.8",
            "--redact",
            "--json",
            str(redacted_json),
        ],
    )
    assert res_redacted.exit_code == 0, res_redacted.output
    assert raw_secret not in res_redacted.output
    assert "*" in res_redacted.output
    redacted_payload = json.loads(redacted_json.read_text(encoding="utf-8"))
    assert redacted_payload["findings"][0]["redacted"] is True
    assert redacted_payload["findings"][0]["secret"] != raw_secret


def test_cli_show_secrets_reveals_raw_secret(tmp_path: Path) -> None:
    target_dir = tmp_path / "repo"
    target_dir.mkdir()
    raw_secret = "sk_live_" + "51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf"
    (target_dir / "pay.py").write_text(f'STRIPE = "{raw_secret}"\n', encoding="utf-8")

    json_file = tmp_path / "unredacted.json"
    res = runner.invoke(
        app,
        ["--path", str(target_dir), "--show-secrets", "--json", str(json_file)],
    )

    assert res.exit_code == 0, res.output
    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["findings"][0]["redacted"] is False
    assert payload["findings"][0]["secret"] == raw_secret


def test_cli_fail_on_findings_exits_nonzero(tmp_path: Path) -> None:
    target_dir = tmp_path / "repo"
    target_dir.mkdir()
    (target_dir / "keys.env").write_text(
        "AWS_ACCESS_KEY_ID=" + "AKIA" + "9X7K2M4P6Q8R1S3T\n", encoding="utf-8"
    )

    res = runner.invoke(app, ["--path", str(target_dir), "--fail-on-findings"])
    assert res.exit_code == 1


def test_cli_requires_exactly_one_target(tmp_path: Path) -> None:
    res_none = runner.invoke(app, [])
    assert res_none.exit_code == 2

    res_both = runner.invoke(app, ["--path", str(tmp_path), "--url", "https://example.com"])
    assert res_both.exit_code == 2


def test_cli_url_mode_invokes_remote_scanner() -> None:
    fake_result = ScanResult(target="https://example.com", target_type="remote", files_scanned=2)
    with patch("privdetect.cli.RemoteScanner.scan", return_value=fake_result) as mock_scan:
        res = runner.invoke(app, ["--url", "https://example.com", "--redact"])
    assert res.exit_code == 0
    mock_scan.assert_called_once()


def test_cli_allowlist_and_min_severity(tmp_path: Path) -> None:
    target_dir = tmp_path / "repo"
    target_dir.mkdir()
    (target_dir / "app.py").write_text(
        'AWS_KEY = "' + "AKIA" + '9X7K2M4P6Q8R1S3T"\n'
        'STRIPE_TEST = "' + "sk_test_" + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf"\n',
        encoding="utf-8",
    )

    json_file = tmp_path / "filtered.json"
    res = runner.invoke(
        app,
        [
            "--path",
            str(target_dir),
            "--min-severity",
            "critical",
            "--allowlist",
            "AKIA" + "9X7K2M4P6Q8R1S3T",
            "--json",
            str(json_file),
        ],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(json_file.read_text(encoding="utf-8"))
    # AKIA suppressed by --allowlist, sk_test_ (MEDIUM) filtered out by --min-severity critical
    assert payload["summary"]["total_findings"] == 0


def test_cli_sarif_verbose_and_config_file(tmp_path: Path) -> None:
    target_dir = tmp_path / "repo"
    target_dir.mkdir()
    (target_dir / ".privdetect.toml").write_text(
        '[privdetect]\nallowlist = ["IGNORED_TOKEN_123"]\n',
        encoding="utf-8",
    )
    (target_dir / "app.py").write_text(
        'A = "IGNORED_TOKEN_123_45678"\n'
        'B = "' + "ghp_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"\n',
        encoding="utf-8",
    )

    sarif_file = tmp_path / "out" / "privdetect.sarif"
    res = runner.invoke(
        app,
        ["--path", str(target_dir), "--verbose", "--sarif", str(sarif_file)],
    )
    assert res.exit_code == 0, res.output
    assert "Context" in res.output

    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "GITHUB_CLASSIC_TOKEN"
    assert "for 'B'" in results[0]["message"]["text"]
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app.py"
    assert "B =" in res.output


def test_cli_rejects_invalid_header(tmp_path: Path) -> None:
    res = runner.invoke(app, ["--path", str(tmp_path), "--header", "MalformedHeader"])
    assert res.exit_code == 2


def test_cli_baseline_markdown_and_urls_file(tmp_path: Path) -> None:
    target_dir = tmp_path / "repo"
    target_dir.mkdir()
    (target_dir / "app.py").write_text(
        'DB_PASSWORD = "LegacyProdPassword99!"\n', encoding="utf-8"
    )

    baseline_file = tmp_path / "baseline.json"
    res1 = runner.invoke(
        app,
        ["--path", str(target_dir), "--write-baseline", str(baseline_file)],
    )
    assert res1.exit_code == 0, res1.output
    assert baseline_file.is_file()

    md_file = tmp_path / "audit.md"
    res2 = runner.invoke(
        app,
        [
            "--path",
            str(target_dir),
            "--baseline",
            str(baseline_file),
            "--markdown",
            str(md_file),
            "--fail-on-findings",
        ],
    )
    assert res2.exit_code == 0, res2.output
    assert "Suppressed 1 pre-existing finding(s)" in res2.output
    assert "No leaked secrets" in md_file.read_text(encoding="utf-8")

    # Test --urls-file aggregation
    urls_txt = tmp_path / "urls.txt"
    urls_txt.write_text(
        "# comment\nhttps://a.example.com\nhttps://b.example.com\n", encoding="utf-8"
    )
    fake_sub = ScanResult(target="https://a.example.com", target_type="remote", files_scanned=1)
    with patch("privdetect.cli.RemoteScanner.scan", return_value=fake_sub) as mock_scan:
        res3 = runner.invoke(app, ["--urls-file", str(urls_txt), "--recon"])
    assert res3.exit_code == 0, res3.output
    assert mock_scan.call_count == 2
