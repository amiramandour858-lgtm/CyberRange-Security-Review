"""Runtime configuration for one review."""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_SCANNERS = ("bandit", "semgrep", "pip-audit")

# Files the agent will ask scanners to look at. Everything else in the diff is
# reported as skipped rather than silently dropped.
PYTHON_SUFFIXES = (".py",)
DEPENDENCY_FILES = ("requirements.txt", "requirements-dev.txt", "requirements-dev.in", "Pipfile", "pyproject.toml")


@dataclass
class ReviewConfig:
    repo: Path
    base: str | None = None
    head: str | None = None
    diff_file: Path | None = None
    output_dir: Path = Path("security_reports")
    ledger: Path | None = None
    scanners: tuple[str, ...] = DEFAULT_SCANNERS
    disabled: tuple[str, ...] = ()
    scanner_bins: dict[str, str] = field(default_factory=dict)
    semgrep_rules: Path | None = None
    pr_number: int | None = None
    pr_title: str = ""
    pr_author: str = ""
    pr_url: str = ""
    commit_sha: str = ""
    fail_on: str | None = None
    pip_audit_always: bool = False
    timeout: int = 300
    max_findings: int = 200
    offline: bool = False

    def scanner_enabled(self, name: str) -> bool:
        return name in self.scanners and name not in self.disabled

    def scanner_bin(self, name: str) -> str | None:
        override = self.scanner_bins.get(name)
        if override:
            return override if Path(override).exists() else override
        return shutil.which(name)

    def semgrep_rules_path(self) -> Path:
        if self.semgrep_rules:
            return Path(self.semgrep_rules)
        return Path(__file__).parent / "rules" / "cyberrange.yml"

    def ledger_path(self) -> Path:
        if self.ledger:
            return Path(self.ledger)
        return Path(__file__).parent / "false_positive_ledger.json"

    def pr_metadata(self) -> dict:
        return {
            "number": self.pr_number,
            "title": self.pr_title,
            "author": self.pr_author,
            "url": self.pr_url,
            "commit": self.commit_sha,
        }

    @classmethod
    def from_event_payload(cls, payload_path: Path, **overrides) -> "ReviewConfig":
        """Build a config from a GitHub ``pull_request`` event payload."""
        data = json.loads(Path(payload_path).read_text(encoding="utf-8"))
        pr = data.get("pull_request", {})
        repo = Path(overrides.pop("repo", "."))
        return cls(
            repo=repo,
            base=pr.get("base", {}).get("sha") or overrides.pop("base", None),
            head=pr.get("head", {}).get("sha") or overrides.pop("head", None),
            pr_number=pr.get("number"),
            pr_title=pr.get("title", ""),
            pr_author=(pr.get("user") or {}).get("login", ""),
            pr_url=pr.get("html_url", ""),
            commit_sha=pr.get("head", {}).get("sha", ""),
            **overrides,
        )


def env_scanner_overrides() -> dict[str, str]:
    """Allow CI to point at a specific scanner binary: SECURITY_AGENT_BIN_SEMGREP=/path."""
    overrides = {}
    for name in DEFAULT_SCANNERS:
        key = "SECURITY_AGENT_BIN_" + name.upper().replace("-", "_")
        if os.environ.get(key):
            overrides[name] = os.environ[key]
    return overrides
