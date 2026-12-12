"""pip-audit scanner adapter for dependency advisories.

Only runs when the PR touches a dependency file, unless ``pip_audit_always``
is set, because a PR that changes no dependency cannot change the dependency
risk.
"""

from __future__ import annotations

import json
import re
import subprocess

from ..config import DEPENDENCY_FILES, ReviewConfig
from ..diff import FileDiff
from ..models import RawFinding
from ..safety import RepoReader
from .base import ScanOutcome, Scanner, elapsed, timer

SEVERITY_HINTS = {
    "remote code execution": "critical",
    "rce": "critical",
    "sql injection": "high",
    "path traversal": "high",
    "authentication bypass": "high",
    "denial of service": "medium",
    "session": "medium",
    "information disclosure": "medium",
}

KEYWORDS = (
    "remote code execution",
    "session",
    "cookie",
    "denial of service",
    "path traversal",
    "sql injection",
    "information disclosure",
    "authentication",
    "open redirect",
    "cross-site",
)


def _requirement_line(reader: RepoReader, path: str, package: str) -> int:
    try:
        lines = reader.read_lines(path)
    except FileNotFoundError:
        return 0
    pattern = re.compile(rf"^\s*{re.escape(package)}\s*(==|>=|~=|===|$)", re.IGNORECASE)
    for index, line in enumerate(lines, start=1):
        if pattern.match(line):
            return index
    return 0


class PipAuditScanner(Scanner):
    name = "pip-audit"
    binary = "pip-audit"

    def _version(self, exe: str) -> str:
        try:
            out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60)
            return (out.stdout or "").strip().splitlines()[0] if out.stdout.strip() else ""
        except Exception:  # pragma: no cover
            return ""

    def run(self, config: ReviewConfig, file_diffs: list[FileDiff], reader: RepoReader) -> ScanOutcome:
        outcome = ScanOutcome(scanner=self.name)
        changed_deps = [
            fd for fd in file_diffs if fd.path in DEPENDENCY_FILES and fd.status != "deleted"
        ]
        if not changed_deps and not config.pip_audit_always:
            outcome.skipped_by_design = True
            outcome.notes.append(
                "this PR changes no dependency file, so pip-audit was not run (dependency risk cannot "
                "change without a dependency change)"
            )
            return outcome

        exe = config.scanner_bin(self.binary)
        if not exe:
            outcome.available = False
            outcome.error = "pip-audit is not installed or not on PATH"
            return outcome

        target = changed_deps[0].path if changed_deps else "requirements.txt"
        if not reader.exists(target):
            outcome.error = f"dependency file {target} is not present at the head commit"
            return outcome

        cmd = [exe, "-r", target, "-f", "json", "--progress-spinner", "off"]
        start = timer()
        try:
            proc = subprocess.run(
                cmd, cwd=str(config.repo), capture_output=True, text=True, timeout=config.timeout
            )
        except subprocess.TimeoutExpired:
            outcome.duration_s = elapsed(start)
            outcome.error = f"pip-audit timed out after {config.timeout}s"
            return outcome
        except OSError as exc:
            outcome.available = False
            outcome.error = f"pip-audit could not be started: {exc}"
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
                f"pip-audit produced no parsable JSON (exit {proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()[:400]}"
            )
            return outcome
        if proc.returncode not in (0, 1):
            outcome.error = f"pip-audit exited {proc.returncode}: {(proc.stderr or '').strip()[:400]}"
            return outcome

        outcome.ran = True
        outcome.files_scanned = [target]

        deps = payload.get("dependencies", payload if isinstance(payload, list) else [])
        for dep in deps:
            package = dep.get("name", "")
            version = dep.get("version", "")
            for vuln in dep.get("vulns", []) or dep.get("vulnerabilities", []) or []:
                description = (vuln.get("description") or "").strip()
                keywords = [k for k in KEYWORDS if k in description.lower()]
                outcome.findings.append(
                    RawFinding(
                        scanner=self.name,
                        rule_id=vuln.get("id", "advisory"),
                        rule_family="dependency",
                        path=target,
                        line=_requirement_line(reader, target, package),
                        end_line=_requirement_line(reader, target, package),
                        message=f"{package} {version} has a published advisory: {vuln.get('id', '')}",
                        scanner_severity=_hint_severity(description),
                        cwe=[],
                        snippet=f"{package}=={version}",
                        metadata={
                            "package": package,
                            "version": version,
                            "fix_versions": vuln.get("fix_versions") or vuln.get("fixes") or [],
                            "aliases": vuln.get("aliases", []),
                            "description": description[:600],
                            "dependency_keywords": keywords,
                        },
                    )
                )
        if not outcome.findings:
            outcome.notes.append(f"no known advisories for the packages pinned in {target}")
        return outcome


def _hint_severity(description: str) -> str:
    text = description.lower()
    for needle, severity in SEVERITY_HINTS.items():
        if needle in text:
            return severity
    return "medium"
