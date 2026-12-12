"""Pull-request diff acquisition and parsing.

The agent only ever looks at what the PR changed. Two ways in:

* ``--diff-file`` for a saved unified diff (what a reviewer pastes in), and
* ``--base``/``--head`` for a git range, which is what the workflow uses.

Both produce :class:`FileDiff` objects carrying the exact added line numbers,
so every scanner result can be filtered down to changed lines.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .safety import run_git

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
DIFF_GIT_RE = re.compile(r"^diff --git a/(.*) b/(.*)$")


@dataclass
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    header: str
    added: list[tuple[int, str]] = field(default_factory=list)
    removed: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class FileDiff:
    path: str
    status: str = "modified"  # added | modified | deleted | renamed
    old_path: str | None = None
    added_lines: set[int] = field(default_factory=set)
    removed_lines: set[int] = field(default_factory=set)
    hunks: list[Hunk] = field(default_factory=list)

    def added_snippets(self) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        for hunk in self.hunks:
            out.extend(hunk.added)
        return out

    def line_at(self, number: int) -> str:
        for hunk in self.hunks:
            for line_no, text in hunk.added:
                if line_no == number:
                    return text
        return ""

    def context_span(self, line: int, radius: int = 2) -> list[int]:
        return [n for n in range(line - radius, line + radius + 1) if n > 0]


def parse_unified_diff(text: str) -> list[FileDiff]:
    """Parse a unified diff into per-file change sets."""
    files: list[FileDiff] = []
    current: FileDiff | None = None
    current_hunk: Hunk | None = None
    new_line = 0
    old_line = 0

    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            match = DIFF_GIT_RE.match(raw)
            if match:
                current = FileDiff(path=match.group(2))
                current.old_path = match.group(1)
                files.append(current)
            current_hunk = None
            continue
        if current is None:
            continue
        if raw.startswith("new file mode"):
            current.status = "added"
            continue
        if raw.startswith("deleted file mode"):
            current.status = "deleted"
            continue
        if raw.startswith("rename from "):
            current.old_path = raw[len("rename from ") :]
            current.status = "renamed"
            continue
        if raw.startswith("rename to "):
            current.path = raw[len("rename to ") :]
            continue
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            if target != "/dev/null" and target.startswith("b/"):
                current.path = target[2:]
            continue
        if raw.startswith("--- "):
            source = raw[4:].strip()
            if source != "/dev/null" and source.startswith("a/"):
                current.old_path = source[2:]
            continue
        hunk_match = HUNK_RE.match(raw)
        if hunk_match:
            old_start = int(hunk_match.group(1))
            old_len = int(hunk_match.group(2) or 1)
            new_start = int(hunk_match.group(3))
            new_len = int(hunk_match.group(4) or 1)
            current_hunk = Hunk(old_start, old_len, new_start, new_len, hunk_match.group(5).strip())
            current.hunks.append(current_hunk)
            old_line, new_line = old_start, new_start
            continue
        if current_hunk is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            current_hunk.added.append((new_line, raw[1:]))
            current.added_lines.add(new_line)
            new_line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            current_hunk.removed.append((old_line, raw[1:]))
            current.removed_lines.add(old_line)
            old_line += 1
        elif raw.startswith(" ") or raw == "":
            old_line += 1
            new_line += 1
        elif raw.startswith("\\"):
            continue

    return [f for f in files if f.path]


def load_diff_file(path: Path) -> list[FileDiff]:
    return parse_unified_diff(Path(path).read_text(encoding="utf-8", errors="replace"))


def diff_from_git(repo: Path, base: str, head: str) -> str:
    """Unified diff between two refs, computed with a read-only git call."""
    result = run_git(repo, ["diff", "--unified=3", "--find-renames", "--no-color", f"{base}...{head}"])
    if result.returncode != 0:
        # Fall back to a two-dot diff when there is no merge base (shallow clones).
        result = run_git(repo, ["diff", "--unified=3", "--find-renames", "--no-color", base, head])
    if result.returncode != 0:
        raise RuntimeError(f"git diff failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def resolve_ref(repo: Path, ref: str) -> str:
    result = run_git(repo, ["rev-parse", ref])
    if result.returncode != 0:
        raise RuntimeError(f"cannot resolve {ref!r}: {result.stderr.strip()}")
    return result.stdout.strip()


def changed_file_summary(file_diffs: list[FileDiff]) -> list[dict]:
    return [
        {
            "path": fd.path,
            "status": fd.status,
            "added_lines": len(fd.added_lines),
            "removed_lines": len(fd.removed_lines),
            "hunks": len(fd.hunks),
        }
        for fd in file_diffs
    ]
