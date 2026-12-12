"""Bandit scanner adapter."""

from __future__ import annotations

import json
import subprocess

from ..config import ReviewConfig
from ..diff import FileDiff
from ..models import RawFinding
from ..safety import RepoReader
from .base import ScanOutcome, Scanner, changed_line_filter, elapsed, python_targets, relpath, timer

# Bandit test id -> (rule family, default CWE). Bandit also reports issue_cwe,
# which wins when present.
BANDIT_FAMILIES: dict[str, tuple[str, list[int]]] = {
    "B101": ("assert-use", [703]),
    "B102": ("code-injection", [95]),
    "B103": ("permissions", [732]),
    "B104": ("network-binding", [0]),
    "B105": ("hardcoded-credentials", [259]),
    "B106": ("hardcoded-credentials", [259]),
    "B107": ("hardcoded-credentials", [259]),
    "B108": ("tempfile", [377]),
    "B110": ("error-handling", [703]),
    "B112": ("error-handling", [703]),
    "B201": ("debug-mode", [489]),
    "B301": ("deserialization", [502]),
    "B307": ("code-injection", [95]),
    "B310": ("ssrf", [918]),
    "B311": ("weak-random", [330]),
    "B324": ("weak-hash", [327]),
    "B404": ("subprocess-use", [78]),
    "B506": ("deserialization", [502]),
    "B602": ("command-injection", [78]),
    "B603": ("subprocess-use", [78]),
    "B604": ("command-injection", [78]),
    "B607": ("subprocess-use", [78]),
    "B608": ("sql-injection", [89]),
    "B609": ("command-injection", [78]),
    "B610": ("sql-injection", [89]),
    "B611": ("sql-injection", [89]),
    "B701": ("xss", [79]),
    "B704": ("xss", [79]),
}


class BanditScanner(Scanner):
    name = "bandit"
    binary = "bandit"

    def _version(self, exe: str) -> str:
        try:
            out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60)
            first = (out.stdout or out.stderr).strip().splitlines()
            return first[0].strip() if first else ""
        except Exception:  # pragma: no cover - version probing is best effort
            return ""

    def run(self, config: ReviewConfig, file_diffs: list[FileDiff], reader: RepoReader) -> ScanOutcome:
        outcome = ScanOutcome(scanner=self.name)
        exe = config.scanner_bin(self.binary)
        if not exe:
            outcome.available = False
            outcome.error = "bandit is not installed or not on PATH"
            return outcome

        targets = python_targets(file_diffs)
        if not targets:
            outcome.skipped_by_design = True
            outcome.version = self._version(exe)
            outcome.notes.append("no changed Python files in this PR, so bandit had nothing to scan")
            return outcome

        paths = [fd.path for fd in targets]
        cmd = [exe, "-f", "json", "-q", *paths]
        start = timer()
        try:
            proc = subprocess.run(
                cmd, cwd=str(config.repo), capture_output=True, text=True, timeout=config.timeout
            )
        except subprocess.TimeoutExpired:
            outcome.duration_s = elapsed(start)
            outcome.error = f"bandit timed out after {config.timeout}s"
            return outcome
        except OSError as exc:
            outcome.available = False
            outcome.error = f"bandit could not be started: {exc}"
            return outcome

        outcome.duration_s = elapsed(start)
        outcome.version = self._version(exe)

        payload = None
        if proc.stdout.strip():
            try:
                payload = json.loads(proc.stdout)
            except json.JSONDecodeError:
                payload = None
        if payload is None:
            outcome.error = (
                "bandit produced no parsable JSON"
                + (f" (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:400]}" if proc.returncode else "")
            )
            return outcome
        if payload.get("errors"):
            errs = payload["errors"]
            for err in errs:
                outcome.files_failed.append(
                    {
                        "path": relpath(err.get("filename", "?"), config.repo),
                        "reason": err.get("reason", "unparsable file"),
                    }
                )
            outcome.notes.append(
                "bandit could not parse "
                + ", ".join(sorted({e.get("filename", "?") for e in errs}))
                + " and reported them as not scanned"
            )
        if proc.returncode not in (0, 1):
            outcome.error = f"bandit exited {proc.returncode}: {(proc.stderr or '').strip()[:400]}"
            return outcome

        outcome.ran = True
        outcome.files_scanned = paths
        for issue in payload.get("results", []):
            path = relpath(issue.get("filename", ""), config.repo)
            line = int(issue.get("line_number") or 0)
            line_range = issue.get("line_range") or [line]
            end_line = max(int(x) for x in line_range) if line_range else line
            if not changed_line_filter(file_diffs, path, line, end_line):
                continue
            test_id = issue.get("test_id", "")
            family, default_cwe = BANDIT_FAMILIES.get(test_id, ("unmapped", []))
            cwe_block = issue.get("issue_cwe") or {}
            cwes = [int(cwe_block["id"])] if cwe_block.get("id") else list(default_cwe)
            outcome.findings.append(
                RawFinding(
                    scanner=self.name,
                    rule_id=test_id,
                    rule_family=family,
                    path=path,
                    line=line,
                    end_line=end_line,
                    message=(issue.get("issue_text") or "").strip(),
                    scanner_severity=(issue.get("issue_severity") or "").lower(),
                    cwe=cwes,
                    snippet=(issue.get("code") or "").strip(),
                    metadata={
                        "test_name": issue.get("test_name", ""),
                        "scanner_confidence": (issue.get("issue_confidence") or "").lower(),
                        "more_info": issue.get("more_info", ""),
                    },
                )
            )
        return outcome
