"""Structural read-only guarantee.

The assignment says the agent must never modify, commit, or merge source code.
That is enforced here rather than promised in the README:

* every git call in the agent goes through :func:`run_git`, which only accepts
  a small allowlist of read-only subcommands and rejects flags that write;
* repository files are opened read-only through :class:`RepoReader`, which
  refuses paths outside the repository;
* reports can only be written inside the configured output directory, so the
  agent cannot drop a file on top of ``app.py``;
* :func:`snapshot_tree` / :func:`verify_tree_unchanged` hash the working tree
  before and after a review and the result is written into the JSON report.

``security_agent/tests/test_safety.py`` fails the build if a module reaches
around these guards.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Iterable

# Subcommands that cannot change the repository or the index.
READ_ONLY_GIT_SUBCOMMANDS = frozenset(
    {
        "diff",
        "show",
        "log",
        "rev-parse",
        "merge-base",
        "status",
        "ls-files",
        "cat-file",
        "rev-list",
        "describe",
    }
)

# Flags that turn an otherwise harmless subcommand into a write.
WRITING_GIT_FLAGS = frozenset(
    {"--output", "-o", "-w", "--in-place", "--update-ref", "--force", "-f"}
)


class UnsafeOperation(RuntimeError):
    """Raised when the agent is asked to do something it must never do."""


class ReadOnlyViolation(UnsafeOperation):
    """Raised on any attempt to write outside the report directory."""


def run_git(repo: Path, args: Iterable[str], timeout: int = 120) -> subprocess.CompletedProcess:
    """Run a read-only git command inside ``repo``.

    Anything that could commit, push, merge, rebase, reset, stash, apply,
    checkout or otherwise mutate the repository is refused before the process
    starts.
    """
    argv = [str(a) for a in args]
    if not argv:
        raise UnsafeOperation("empty git invocation")
    sub = argv[0]
    if sub.startswith("-"):
        raise UnsafeOperation(f"git option {sub!r} is not a subcommand")
    if sub not in READ_ONLY_GIT_SUBCOMMANDS:
        raise UnsafeOperation(
            f"git {sub!r} is not a read-only subcommand; the agent never modifies the repository"
        )
    for arg in argv:
        if arg in WRITING_GIT_FLAGS or arg.startswith("--output="):
            raise UnsafeOperation(f"git flag {arg!r} can write to the repository")
    return subprocess.run(
        ["git", "-C", str(repo), *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class RepoReader:
    """Read-only access to files in the repository under review."""

    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise ReadOnlyViolation(f"repository path is not a directory: {self.root}")

    def resolve(self, rel_path: str) -> Path:
        candidate = (self.root / rel_path).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError as exc:
            raise ReadOnlyViolation(f"path escapes the repository: {rel_path}") from exc
        return candidate

    def exists(self, rel_path: str) -> bool:
        try:
            return self.resolve(rel_path).is_file()
        except ReadOnlyViolation:
            return False

    def read_text(self, rel_path: str) -> str:
        path = self.resolve(rel_path)
        if not path.is_file():
            raise FileNotFoundError(rel_path)
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()

    def read_lines(self, rel_path: str) -> list[str]:
        return self.read_text(rel_path).splitlines()

    def iter_files(self) -> Iterable[Path]:
        for path in sorted(self.root.rglob("*")):
            if ".git" in path.parts or not path.is_file():
                continue
            yield path


class ReportWriter:
    """Writes only inside ``output_dir``; never into the source tree."""

    def __init__(self, output_dir: Path, repo_root: Path):
        self.output_dir = Path(output_dir).resolve()
        self.repo_root = Path(repo_root).resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def path_for(self, name: str) -> Path:
        target = (self.output_dir / name).resolve()
        try:
            target.relative_to(self.output_dir)
        except ValueError as exc:
            raise ReadOnlyViolation(f"report path escapes the output directory: {name}") from exc
        if target.is_dir():
            raise ReadOnlyViolation(f"report target is a directory: {target}")
        # Refuse to overwrite a tracked source file that happens to sit in the
        # output directory (for example app.py if the output dir is the repo).
        if target.suffix in {".py", ".html", ".sql"} and target.exists():
            raise ReadOnlyViolation(f"refusing to overwrite source file: {target}")
        return target

    def write(self, name: str, text: str) -> Path:
        target = self.path_for(name)
        target.write_text(text, encoding="utf-8")
        return target


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_tree(root: Path, exclude: Iterable[Path] = ()) -> dict[str, str]:
    """Hash every file in the tree so a run can prove it changed nothing."""
    root = Path(root).resolve()
    excluded = [Path(p).resolve() for p in exclude]
    snap: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if ".git" in path.parts or not path.is_file():
            continue
        resolved = path.resolve()
        if any(resolved == e or e in resolved.parents for e in excluded):
            continue
        snap[str(resolved.relative_to(root))] = _hash_file(resolved)
    return snap


def verify_tree_unchanged(root: Path, before: dict[str, str], exclude: Iterable[Path] = ()) -> list[str]:
    """Return a list of changes; empty means the tree is byte-identical."""
    after = snapshot_tree(root, exclude=exclude)
    changed: list[str] = []
    for path, digest in before.items():
        if path not in after:
            changed.append(f"deleted: {path}")
        elif after[path] != digest:
            changed.append(f"modified: {path}")
    for path in after:
        if path not in before:
            changed.append(f"added: {path}")
    return sorted(changed)
