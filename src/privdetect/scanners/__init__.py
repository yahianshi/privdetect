"""Scanning target implementations for local codebases, Git repos, and remote JS bundles."""

from privdetect.scanners.local import LocalScanner
from privdetect.scanners.remote import RemoteScanner

__all__ = ["LocalScanner", "RemoteScanner"]
