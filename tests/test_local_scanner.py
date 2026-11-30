"""Tests for LocalScanner (.gitignore handling, binary/lock skipping, Git history)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from privdetect.scanners.local import LocalScanner


def test_local_scanner_respects_gitignore_and_skips_ignored_dirs_and_binaries(
    tmp_path: Path,
) -> None:
    (tmp_path / ".gitignore").write_text("ignored_dir/\n*.secret.txt\n", encoding="utf-8")

    # Ignored by .gitignore
    ignored_dir = tmp_path / "ignored_dir"
    ignored_dir.mkdir()
    (ignored_dir / "leak.py").write_text(
        'AWS_KEY = "' + "AKIA" + '9X7K2M4P6Q8R1S3T"\n', encoding="utf-8"
    )
    (tmp_path / "dev.secret.txt").write_text(
        'GITHUB = "' + "ghp_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"\n', encoding="utf-8"
    )

    # Skipped built-in directories and lock/image/archive files
    for skip_dir in ("node_modules", ".git", "dist"):
        d = tmp_path / skip_dir
        d.mkdir()
        (d / "bundle.js").write_text(
            'KEY = "' + "AKIA" + '9X7K2M4P6Q8R1S3T"\n', encoding="utf-8"
        )

    (tmp_path / "yarn.lock").write_text(
        'token = "' + "AKIA" + '9X7K2M4P6Q8R1S3T"\n', encoding="utf-8"
    )
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00" + b"AKIA" + b"9X7K2M4P6Q8R1S3T")
    (tmp_path / "archive.zip").write_bytes(b"PK\x03\x04\x00" + b"AKIA" + b"9X7K2M4P6Q8R1S3T")
    (tmp_path / "binary.dat").write_bytes(b"abc\x00def" + b"AKIA" + b"9X7K2M4P6Q8R1S3T")

    # Eligible source file with a real secret
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "config.py").write_text(
        'STRIPE_KEY = "' + "sk_live_" + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf"\n',
        encoding="utf-8",
    )

    scanner = LocalScanner()
    result = scanner.scan(tmp_path)

    # Only .gitignore and src/config.py are eligible text files
    assert result.files_scanned == 2
    assert len(result.findings) == 1
    assert result.findings[0].file_path == "src/config.py"
    assert result.findings[0].rule_id == "STRIPE_LIVE_KEY"


def test_local_scanner_respects_privdetectignore(tmp_path: Path) -> None:
    (tmp_path / ".privdetectignore").write_text("fixtures/\n", encoding="utf-8")
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "fake_leaks.py").write_text(
        'AWS_KEY = "' + "AKIA" + '9X7K2M4P6Q8R1S3T"\n', encoding="utf-8"
    )
    (tmp_path / "real.py").write_text(
        'STRIPE_KEY = "' + "sk_live_" + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf"\n',
        encoding="utf-8",
    )

    result = LocalScanner().scan(tmp_path)
    assert len(result.findings) == 1
    assert result.findings[0].file_path == "real.py"


def test_local_scanner_git_history(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    secret_file = tmp_path / "app.py"
    secret_file.write_text(
        "import os\n\n# Temp token\n"
        'TOKEN = "' + "ghp_" + '1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "Add token"], cwd=tmp_path, check=True, capture_output=True
    )

    # Remove secret from working tree in second commit
    secret_file.write_text('import os\n\n# Clean\nTOKEN = os.environ["TOKEN"]\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "Remove token"], cwd=tmp_path, check=True, capture_output=True
    )

    scanner = LocalScanner()
    without_history = scanner.scan(tmp_path, include_git_history=False)
    assert without_history.findings == []

    with_history = scanner.scan(tmp_path, include_git_history=True)
    assert len(with_history.findings) == 1
    assert with_history.findings[0].rule_id == "GITHUB_CLASSIC_TOKEN"
    assert with_history.findings[0].line_number == 4
    assert "git:" in with_history.findings[0].file_path


def test_local_scanner_staged_only(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    staged_file = tmp_path / "service.py"
    staged_file.write_text(
        'import os\nKEY = "' + "sk_live_" + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "service.py"], cwd=tmp_path, check=True, capture_output=True)

    # Unstaged file should be ignored by --staged
    (tmp_path / "unstaged.py").write_text(
        'UNSTAGED = "' + "AKIA" + '9X7K2M4P6Q8R1S3T"\n', encoding="utf-8"
    )

    result = LocalScanner().scan(tmp_path, staged_only=True)
    assert result.files_scanned == 1
    assert len(result.findings) == 1
    assert result.findings[0].file_path == "service.py"
    assert result.findings[0].line_number == 2
    assert result.findings[0].rule_id == "STRIPE_LIVE_KEY"
