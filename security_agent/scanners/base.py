"""Scanner interface and shared plumbing.

A scanner is any class with ``name``, ``binary`` and ``run()``. ``run()`` must
never raise for an expected failure (missing tool, crash, timeout): it returns
a :class:`ScanOutcome` with ``ran=False`` and an ``error``, because "what was
not scanned" is a required part of the report.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from ..config import ReviewConfig
from ..diff import FileDiff
from ..models import RawFinding
from ..safety import RepoReader


@dataclass
class ScanOutcome:
    scanner: str
    ran: bool = False
    available: bool = True
    version: str = ""
    findings: list[RawFinding] = field(default_factory=list)
    error: str | None = None
    duration_s: float = 0.0
    files_scanned: list[str] = field(default_factory=list)
    files_failed: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    skipped_by_design: bool = False

    @property
    def ok(self) -> bool:
        return self.ran and self.error is None


class Scanner:
    name = "scanner"
    binary = "scanner"

    def run(self, config: ReviewConfig, file_diffs: list[FileDiff], reader: RepoReader) -> ScanOutcome:
        raise NotImplementedError


def python_targets(file_diffs: list[FileDiff]) -> list[FileDiff]:
    """Changed Python files that still exist at head."""
    return [fd for fd in file_diffs if fd.path.endswith(".py") and fd.status != "deleted"]


def changed_line_filter(file_diffs: list[FileDiff], path: str, line: int, end_line: int | None = None) -> bool:
    """True when the scanner hit overlaps a line the PR actually changed."""
    for fd in file_diffs:
        if fd.path != path:
            continue
        if not fd.added_lines:
            # A pure deletion has no added lines; nothing to attribute.
            return False
        if line in fd.added_lines:
            return True
        if end_line:
            for n in range(line, end_line + 1):
                if n in fd.added_lines:
                    return True
        return False
    return False


def timer():
    return time.perf_counter()


def elapsed(start: float) -> float:
    return round(time.perf_counter() - start, 2)


def relpath(path: str, repo: Path) -> str:
    p = Path(path)
    if p.is_absolute():
        try:
            return str(p.resolve().relative_to(Path(repo).resolve()))
        except ValueError:
            return str(p)
    return str(p).lstrip("./")
