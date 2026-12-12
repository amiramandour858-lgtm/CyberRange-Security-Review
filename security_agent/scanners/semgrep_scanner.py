"""Semgrep scanner adapter.

Runs the agent's own rule pack (``security_agent/rules/cyberrange.yml``) so the
run needs no network and the rules are reviewable in the repository.
"""

from __future__ import annotations

import json
import re
import subprocess

from ..config import ReviewConfig
from ..diff import FileDiff
from ..models import RawFinding
from ..safety import RepoReader
from .base import ScanOutcome, Scanner, changed_line_filter, elapsed, python_targets, relpath, timer

SEVERITY_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}

# Fallback family/CWE, keyed by the short rule name (the part after
# "cyberrange."). Semgrep prefixes check ids with the config path, so the
# scanner normalises them before this lookup.
RULE_FAMILIES: dict[str, tuple[str, list[int]]] = {
    "sql-injection": ("sql-injection", [89]),
    "path-traversal": ("path-traversal", [22]),
    "path-traversal-assigned": ("path-traversal", [22]),
    "xss-unsafe-html": ("xss", [79]),
    "hardcoded-secret": ("hardcoded-credentials", [798]),
    "debug-mode": ("debug-mode", [489]),
    "weak-random-token": ("weak-random", [330]),
    "open-redirect": ("open-redirect", [601]),
    "unsafe-deserialization": ("deserialization", [502]),
    "eval-on-request-data": ("code-injection", [95]),
}


def normalize_check_id(check_id: str) -> str:
    """`security_agent.rules.cyberrange.sql-injection` -> `sql-injection`."""
    if "cyberrange." in check_id:
        return check_id.rsplit("cyberrange.", 1)[-1]
    return check_id


def _cwe_from_metadata(meta: dict) -> list[int]:
    raw = meta.get("cwe") or meta.get("CWE") or []
    if isinstance(raw, str):
        raw = [raw]
    found: list[int] = []
    for item in raw:
        for num in re.findall(r"CWE-(\d+)", str(item)):
            found.append(int(num))
    return found


class SemgrepScanner(Scanner):
    name = "semgrep"
    binary = "semgrep"

    def _version(self, exe: str) -> str:
        try:
            out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60)
            return (out.stdout or "").strip().splitlines()[0] if out.stdout.strip() else ""
        except Exception:  # pragma: no cover
            return ""

    def run(self, config: ReviewConfig, file_diffs: list[FileDiff], reader: RepoReader) -> ScanOutcome:
        outcome = ScanOutcome(scanner=self.name)
        exe = config.scanner_bin(self.binary)
        if not exe:
            outcome.available = False
            outcome.error = "semgrep is not installed or not on PATH"
            return outcome
        rules = config.semgrep_rules_path()
        if not rules.exists():
            outcome.error = f"semgrep rule pack not found: {rules}"
            return outcome

        targets = python_targets(file_diffs)
        if not targets:
            outcome.skipped_by_design = True
            outcome.notes.append("no changed Python files in this PR, so semgrep had nothing to scan")
            return outcome

        paths = [fd.path for fd in targets]
        cmd = [
            exe,
            "--config",
            str(rules),
            "--json",
            "--quiet",
            "--metrics",
            "off",
            "--disable-version-check",
            "--no-git-ignore",
            "--timeout",
            "60",
            *paths,
        ]
        start = timer()
        try:
            proc = subprocess.run(
                cmd, cwd=str(config.repo), capture_output=True, text=True, timeout=config.timeout
            )
        except subprocess.TimeoutExpired:
            outcome.duration_s = elapsed(start)
            outcome.error = f"semgrep timed out after {config.timeout}s"
            return outcome
        except OSError as exc:
            outcome.available = False
            outcome.error = f"semgrep could not be started: {exc}"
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
            outcome.error = f"semgrep produced no parsable JSON (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:400]}"
            return outcome
        if proc.returncode not in (0, 1):
            outcome.error = f"semgrep exited {proc.returncode}: {(proc.stderr or '').strip()[:400]}"
            return outcome

        errors = payload.get("errors") or []
        if errors:
            for err in errors:
                paths = err.get("path") or err.get("spans") or []
                first = paths[0] if isinstance(paths, list) and paths else ""
                outcome.files_failed.append(
                    {"path": relpath(str(first), config.repo) if first else "", "reason": err.get("message") or err.get("type", "semgrep error")}
                )
            outcome.notes.append(f"semgrep reported {len(errors)} rule or file error(s); see scanner errors in the report")

        outcome.ran = True
        outcome.files_scanned = paths
        for hit in payload.get("results", []):
            path = relpath(hit.get("path", ""), config.repo)
            start_line = int((hit.get("start") or {}).get("line") or 0)
            end_line = int((hit.get("end") or {}).get("line") or start_line)
            if not changed_line_filter(file_diffs, path, start_line, end_line):
                continue
            raw_check_id = hit.get("check_id", "")
            check_id = normalize_check_id(raw_check_id)
            extra = hit.get("extra") or {}
            meta = extra.get("metadata") or {}
            family, default_cwe = RULE_FAMILIES.get(check_id, ("unmapped", []))
            cwes = _cwe_from_metadata(meta) or default_cwe
            outcome.findings.append(
                RawFinding(
                    scanner=self.name,
                    rule_id=check_id,
                    rule_family=family,
                    path=path,
                    line=start_line,
                    end_line=end_line,
                    message=(extra.get("message") or "").strip(),
                    scanner_severity=SEVERITY_MAP.get((extra.get("severity") or "").upper(), "medium"),
                    cwe=cwes,
                    snippet=(extra.get("lines") or "").strip(),
                    metadata={"metadata": meta},
                )
            )
        return outcome
