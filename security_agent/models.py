"""Shared data model for findings.

Every scanner is normalised into :class:`RawFinding`; validation, correlation
and scoring turn those into :class:`Finding` objects that the reports render.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")

# Human review is the only gate that can move a finding out of PENDING.
HUMAN_PENDING = "pending_review"
HUMAN_APPROVED = "approved"
HUMAN_REJECTED = "rejected"
HUMAN_KNOWN_FP = "known_false_positive"

STATUS_ACTIONABLE = "actionable"
STATUS_NEEDS_REVIEW = "needs_review"
STATUS_LIKELY_FP = "likely_false_positive"
STATUS_SUPPRESSED = "suppressed_by_approved_decision"


def normalize_code(text: str) -> str:
    """Collapse whitespace so a fingerprint survives re-indentation."""
    return re.sub(r"\s+", " ", (text or "").strip())


def fingerprint(rule_family: str, path: str, code_line: str) -> str:
    """Stable identity for a finding.

    Built from the rule family, the file and the normalised code line rather
    than the line number, so that adding an import above a finding does not
    turn an approved false positive back into a live finding.
    """
    h = hashlib.sha256()
    for part in (rule_family, path, normalize_code(code_line)):
        h.update(part.encode("utf-8", "replace"))
        h.update(b"\x00")
    return h.hexdigest()[:16]


@dataclass
class RawFinding:
    """One result from one scanner, before normalisation."""

    scanner: str
    rule_id: str
    rule_family: str
    path: str
    line: int
    end_line: int
    message: str
    scanner_severity: str = ""
    cwe: list[int] = field(default_factory=list)
    snippet: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        return fingerprint(self.rule_family, self.path, self.snippet)


@dataclass
class Finding:
    """A normalised, validated, scored finding ready for the report."""

    id: str
    title: str
    path: str
    line_start: int
    line_end: int
    code_snippet: str
    severity: str
    severity_score: float
    confidence: str
    confidence_score: float
    category: str
    family: str
    cwe: list[int]
    stride: dict[str, Any]
    evidence: list[str]
    explanation: str
    impact: str
    remediation: str
    validation: dict[str, Any]
    sources: list[dict[str, Any]]
    related_findings: list[str] = field(default_factory=list)
    human_review_status: str = HUMAN_PENDING
    status: str = STATUS_NEEDS_REVIEW
    suppressed_by: dict[str, Any] | None = None
    fingerprint: str = ""
    scanner_rule_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = dict(self.__dict__)
        return data

    @property
    def is_actionable(self) -> bool:
        return self.status == STATUS_ACTIONABLE


def sort_key(f: Finding) -> tuple:
    sev = SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 99
    return (sev, -f.severity_score, -f.confidence_score, f.path, f.line_start)
