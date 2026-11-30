"""Local filesystem and Git repository scanner."""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pathspec

from privdetect.detector import DetectionEngine
from privdetect.models import Finding, ScanConfig, ScanResult, SourceType

DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".output",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        "coverage",
        "target",
        "vendor",
    }
)

DEFAULT_SKIP_FILENAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pipfile.lock",
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
        "bun.lockb",
        "uv.lock",
        ".ds_store",
    }
)

DEFAULT_SKIP_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".lock",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".tiff",
        ".tif",
        ".avif",
        ".svg",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".jar",
        ".war",
        ".ear",
        ".whl",
        ".egg",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".o",
        ".a",
        ".pyc",
        ".pyo",
        ".class",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mov",
        ".mkv",
        ".webm",
        ".sqlite",
        ".db",
    }
)


def _is_binary_file(path: Path, sample_size: int = 8192) -> bool:
    """Heuristically detect binary files by checking for NUL bytes."""
    try:
        with path.open("rb") as fh:
            chunk = fh.read(sample_size)
        return b"\x00" in chunk
    except OSError:
        return True


def _load_ignore_file(directory: Path, filename: str) -> pathspec.PathSpec | None:
    """Load a .gitignore-style file from a directory if present."""
    ignore_path = directory / filename
    if not ignore_path.is_file():
        return None
    try:
        lines = ignore_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        return pathspec.PathSpec.from_lines("gitignore", lines)
    except OSError:
        return None


def _should_skip_file(path: Path, max_size_bytes: int) -> bool:
    """Check filename, extension, size, and binary content rules."""
    lower_name = path.name.lower()
    if lower_name in DEFAULT_SKIP_FILENAMES:
        return True
    if path.suffix.lower() in DEFAULT_SKIP_EXTENSIONS:
        return True
    try:
        size = path.stat().st_size
    except OSError:
        return True
    if size == 0 or size > max_size_bytes:
        return True
    return _is_binary_file(path)


class LocalScanner:
    """Walks local directories and Git repositories to detect leaked secrets."""

    def __init__(
        self,
        engine: DetectionEngine | None = None,
        config: ScanConfig | None = None,
    ) -> None:
        self.config = config or (engine.config if engine else ScanConfig())
        self.engine = engine or DetectionEngine(self.config)

    def _collect_files(
        self,
        root: Path,
        respect_gitignore: bool = True,
    ) -> tuple[list[Path], int]:
        """Collect eligible text files under root while respecting .gitignore."""
        if root.is_file():
            if _should_skip_file(root, self.config.max_file_size_bytes):
                return [], 1
            return [root], 0

        files_to_scan: list[Path] = []
        skipped_count = 0
        # Map directory -> list of (base_dir, PathSpec) inherited down the tree
        dir_specs: dict[Path, list[tuple[Path, pathspec.PathSpec]]] = {}

        root_specs: list[tuple[Path, pathspec.PathSpec]] = []
        if respect_gitignore:
            root_gitignore = _load_ignore_file(root, ".gitignore")
            if root_gitignore is not None:
                root_specs.append((root, root_gitignore))
        privdetect_ignore = _load_ignore_file(root, ".privdetectignore")
        if privdetect_ignore is not None:
            root_specs.append((root, privdetect_ignore))
        if self.config.ignore_paths:
            cfg_spec = pathspec.PathSpec.from_lines("gitignore", self.config.ignore_paths)
            root_specs.append((root, cfg_spec))
        dir_specs[root] = root_specs

        for current_root, dirs, filenames in os.walk(root, topdown=True, followlinks=False):
            current_path = Path(current_root)
            inherited_specs = list(dir_specs.get(current_path, []))

            if current_path != root:
                if respect_gitignore:
                    local_spec = _load_ignore_file(current_path, ".gitignore")
                    if local_spec is not None:
                        inherited_specs.append((current_path, local_spec))
                local_priv_spec = _load_ignore_file(current_path, ".privdetectignore")
                if local_priv_spec is not None:
                    inherited_specs.append((current_path, local_priv_spec))

            # Filter subdirectories in-place so os.walk skips ignored trees
            kept_dirs: list[str] = []
            for d_name in sorted(dirs):
                if d_name in DEFAULT_SKIP_DIRS:
                    skipped_count += 1
                    continue
                d_path = current_path / d_name
                if inherited_specs and self._is_ignored(d_path, inherited_specs, is_dir=True):
                    skipped_count += 1
                    continue
                dir_specs[d_path] = inherited_specs
                kept_dirs.append(d_name)
            dirs[:] = kept_dirs

            for fname in sorted(filenames):
                f_path = current_path / fname
                if inherited_specs and self._is_ignored(f_path, inherited_specs, is_dir=False):
                    skipped_count += 1
                    continue
                if _should_skip_file(f_path, self.config.max_file_size_bytes):
                    skipped_count += 1
                    continue
                files_to_scan.append(f_path)

        return files_to_scan, skipped_count

    @staticmethod
    def _is_ignored(
        path: Path,
        specs: list[tuple[Path, pathspec.PathSpec]],
        is_dir: bool,
    ) -> bool:
        """Evaluate path against inherited .gitignore specs."""
        for base_dir, spec in specs:
            try:
                rel = path.relative_to(base_dir).as_posix()
            except ValueError:
                continue
            target = f"{rel}/" if is_dir else rel
            if spec.match_file(target):
                return True
        return False

    def _scan_single_file(
        self,
        file_path: Path,
        display_root: Path,
        include_internal_paths: bool = False,
    ) -> list[Finding]:
        """Read and scan one file, returning findings with relative display path."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        try:
            rel_path = (
                file_path.name
                if display_root.is_file()
                else file_path.relative_to(display_root).as_posix()
            )
        except ValueError:
            rel_path = str(file_path)

        return self.engine.scan_text(
            content=content,
            file_path=rel_path,
            source_type=SourceType.LOCAL_FILE,
            include_internal_paths=include_internal_paths,
        )

    def scan(
        self,
        target_path: str | Path,
        respect_gitignore: bool = True,
        include_git_history: bool = False,
        max_commits: int = 50,
        staged_only: bool = False,
        include_internal_paths: bool = False,
        progress_callback: Callable[[str], None] | None = None,
    ) -> ScanResult:
        """Scan a local directory, file, or Git staged diff for secrets.

        Args:
            target_path: Directory or file path to scan.
            respect_gitignore: Whether to honor .gitignore rules.
            include_git_history: Also scan recent Git commit diffs if target is a Git repo.
            max_commits: Maximum recent commits to inspect when ``include_git_history`` is True.
            staged_only: Scan only currently staged Git changes (useful as a pre-commit hook).
            include_internal_paths: Whether to flag internal/staging URLs and API routes locally.
            progress_callback: Optional callback invoked with status messages.

        Returns:
            Populated ScanResult.
        """
        start_time = time.monotonic()
        root = Path(target_path).resolve()
        result = ScanResult(target=str(root), target_type="local")

        if not root.exists():
            result.errors.append(f"Target path does not exist: {target_path}")
            result.duration_seconds = time.monotonic() - start_time
            return result

        findings: list[Finding] = []
        if staged_only:
            if progress_callback:
                progress_callback("Scanning staged git changes...")
            staged_findings, staged_files, staged_errors = self.scan_staged(
                root, include_internal_paths=include_internal_paths
            )
            findings.extend(staged_findings)
            result.files_scanned = staged_files
            result.errors.extend(staged_errors)
            findings.sort(
                key=lambda f: (f.file_path, f.line_number, f.column_start, f.rule_id)
            )
            result.findings = findings
            result.duration_seconds = time.monotonic() - start_time
            return result

        if progress_callback:
            progress_callback("Discovering files...")

        files_to_scan, skipped_count = self._collect_files(
            root, respect_gitignore=respect_gitignore
        )
        result.files_skipped = skipped_count
        result.files_scanned = len(files_to_scan)

        if files_to_scan:
            if progress_callback:
                progress_callback(f"Scanning {len(files_to_scan)} files...")

            worker_count = min(self.config.max_workers, len(files_to_scan))
            if worker_count <= 1:
                for fpath in files_to_scan:
                    findings.extend(
                        self._scan_single_file(
                            fpath, root, include_internal_paths=include_internal_paths
                        )
                    )
            else:
                with ThreadPoolExecutor(max_workers=worker_count) as executor:
                    futures = {
                        executor.submit(
                            self._scan_single_file,
                            fpath,
                            root,
                            include_internal_paths,
                        ): fpath
                        for fpath in files_to_scan
                    }
                    for future in as_completed(futures):
                        try:
                            findings.extend(future.result())
                        except Exception as exc:  # pragma: no cover - defensive guard
                            fpath = futures[future]
                            result.errors.append(f"Failed scanning {fpath}: {exc}")

        if include_git_history and root.is_dir() and (root / ".git").exists():
            if progress_callback:
                progress_callback(f"Scanning last {max_commits} git commits...")
            git_findings, git_errors = self.scan_git_history(
                root,
                max_commits=max_commits,
                include_internal_paths=include_internal_paths,
            )
            findings.extend(git_findings)
            result.errors.extend(git_errors)

        findings.sort(key=lambda f: (f.file_path, f.line_number, f.column_start, f.rule_id))
        result.findings = findings
        result.duration_seconds = time.monotonic() - start_time
        return result

    def _scan_git_patch(
        self,
        patch_text: str,
        staged: bool = False,
        include_internal_paths: bool = False,
    ) -> tuple[list[Finding], int]:
        """Parse unified git diff/log patches and scan added lines with accurate line numbers."""
        findings: list[Finding] = []
        touched_files: set[str] = set()
        current_commit = "staged" if staged else ""
        current_file = "<git-diff>"
        new_line_num = 1
        added_entries: list[tuple[int, str]] = []
        hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

        def flush_buffer() -> None:
            if not added_entries or not current_commit:
                return
            snippet_text = "\n".join(text for _, text in added_entries)
            if staged:
                display_path = current_file
                meta = {"staged": "true", "git_file": current_file}
            else:
                display_path = f"{current_file} (git:{current_commit[:8]})"
                meta = {"commit": current_commit, "git_file": current_file}

            chunk_findings = self.engine.scan_text(
                content=snippet_text,
                file_path=display_path,
                source_type=SourceType.GIT_COMMIT,
                include_internal_paths=include_internal_paths,
                metadata=meta,
            )
            for finding in chunk_findings:
                idx = finding.line_number - 1
                if 0 <= idx < len(added_entries):
                    finding.line_number = added_entries[idx][0]
            findings.extend(chunk_findings)
            added_entries.clear()

        for line in patch_text.splitlines():
            if not staged and line.startswith("commit ") and len(line) >= 47:
                flush_buffer()
                current_commit = line[7:].strip()
                current_file = "<git-diff>"
            elif line.startswith("+++ b/"):
                flush_buffer()
                current_file = line[6:].strip()
                touched_files.add(current_file)
            elif line.startswith("@@ "):
                flush_buffer()
                hunk_match = hunk_re.match(line)
                if hunk_match:
                    new_line_num = int(hunk_match.group(1))
            elif line.startswith("+") and not line.startswith("+++"):
                added_entries.append((new_line_num, line[1:]))
                new_line_num += 1
            elif line.startswith(" "):
                new_line_num += 1

        flush_buffer()
        return findings, len(touched_files)

    def scan_staged(
        self,
        repo_path: Path,
        include_internal_paths: bool = False,
    ) -> tuple[list[Finding], int, list[str]]:
        """Scan staged Git changes (`git diff --cached`) for secret leaks."""
        target_dir = repo_path if repo_path.is_dir() else repo_path.parent
        try:
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(target_dir),
                    "diff",
                    "--cached",
                    "--patch",
                    "--no-color",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return [], 0, [f"Staged git scan failed: {exc}"]

        if proc.returncode != 0:
            err_msg = proc.stderr.strip() or f"git diff --cached exited with {proc.returncode}"
            return [], 0, [f"Staged git scan failed: {err_msg}"]

        findings, touched = self._scan_git_patch(
            proc.stdout,
            staged=True,
            include_internal_paths=include_internal_paths,
        )
        return findings, touched, []

    def scan_git_history(
        self,
        repo_path: Path,
        max_commits: int = 50,
        include_internal_paths: bool = False,
    ) -> tuple[list[Finding], list[str]]:
        """Scan added lines from recent Git commit diffs for historical secret leaks."""
        try:
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_path),
                    "log",
                    f"-n{max_commits}",
                    "--patch",
                    "--no-color",
                    "--format=commit %H",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return [], [f"Git history scan failed: {exc}"]

        if proc.returncode != 0:
            err_msg = proc.stderr.strip() or f"git log exited with status {proc.returncode}"
            return [], [f"Git history scan failed: {err_msg}"]

        findings, _ = self._scan_git_patch(
            proc.stdout,
            staged=False,
            include_internal_paths=include_internal_paths,
        )
        return findings, []
