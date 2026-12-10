"""Normalisation and correlation.

Scanners speak different dialects and often say the same thing twice: Bandit
B608 and the agent's own semgrep rule both point at the SQL string that
``add_note`` builds. Correlation merges those into one finding with two
sources, so a reviewer sees one issue, not two tickets for the same bug.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import (
    HUMAN_PENDING,
    STATUS_ACTIONABLE,
    STATUS_LIKELY_FP,
    STATUS_NEEDS_REVIEW,
    Finding,
    RawFinding,
    fingerprint,
)
from .severity import assess
from .taxonomy import category_name, impact_for, pick_cwe, remediation_for, stride_for
from .validate import ContextAnalyzer

PROXIMITY = 4  # lines within which two scanners are talking about the same change

TITLES = {
    "sql-injection": "SQL injection",
    "path-traversal": "Path traversal",
    "xss": "Reflected cross-site scripting",
    "hardcoded-credentials": "Hard-coded secret in configuration",
    "command-injection": "OS command injection",
    "subprocess-use": "Subprocess call",
    "assert-use": "`assert` used as a runtime check",
    "weak-hash": "Weak hash for a security value",
    "weak-random": "Predictable token generation",
    "debug-mode": "Debugger enabled at startup",
    "dependency": "Vulnerable dependency",
    "idor": "Missing object ownership check (IDOR)",
    "deserialization": "Unsafe deserialization",
    "code-injection": "Code injection",
    "open-redirect": "Open redirect",
    "error-handling": "Exception handling swallows errors",
    "unmapped": "Scanner finding",
}

# Families that describe the same weakness from different angles.
RELATED_FAMILIES = [
    {"subprocess-use", "command-injection"},
    {"hardcoded-credentials", "dependency"},
    {"sql-injection", "code-injection"},
]


@dataclass
class Cluster:
    path: str
    family: str
    line: int
    end_line: int
    key: str = ""
    raws: list[RawFinding] = field(default_factory=list)

    @property
    def scanners(self) -> list[str]:
        return sorted({r.scanner for r in self.raws})

    @property
    def corroborated(self) -> bool:
        return len(self.scanners) > 1

    @property
    def primary(self) -> RawFinding:
        # Prefer the rule with the most specific message: semgrep rules and
        # bandit call-site tests over import-level notices.
        ranked = sorted(self.raws, key=lambda r: (_specificity(r), r.line))
        return ranked[0]


def _specificity(raw: RawFinding) -> int:
    if raw.rule_id in {"B404"}:
        return 9
    if raw.scanner == "context-analysis":
        return 1
    if raw.scanner == "semgrep":
        return 2
    return 3


def cluster_key(raw: RawFinding) -> str:
    """Second-level identity inside a file.

    Dependency advisories are grouped by package, not by line: two packages
    pinned on adjacent lines are two findings, while twelve advisories against
    one package are one finding with twelve sources.
    """
    if raw.rule_family == "dependency":
        return raw.metadata.get("package", "").lower()
    return ""


def correlate(raws: list[RawFinding]) -> list[Cluster]:
    clusters: list[Cluster] = []
    for raw in sorted(raws, key=lambda r: (r.path, r.line, r.rule_id)):
        placed = False
        for cluster in clusters:
            if cluster.path != raw.path or cluster.family != raw.rule_family:
                continue
            if cluster.key != cluster_key(raw):
                continue
            if cluster.family == "dependency" or abs(cluster.line - raw.line) <= PROXIMITY:
                cluster.raws.append(raw)
                cluster.line = min(cluster.line, raw.line)
                cluster.end_line = max(cluster.end_line, raw.end_line)
                placed = True
                break
        if not placed:
            clusters.append(
                Cluster(
                    path=raw.path,
                    family=raw.rule_family,
                    line=raw.line,
                    end_line=raw.end_line,
                    key=cluster_key(raw),
                    raws=[raw],
                )
            )
    return clusters


def _title_for(cluster: Cluster, function_name: str, route: str) -> str:
    raw = cluster.primary
    if raw.rule_id == "B404":
        return f"Subprocess module imported at {cluster.path}:{cluster.line}"
    base = TITLES.get(cluster.family, raw.message[:80] or "Scanner finding")
    if cluster.family == "dependency":
        package = raw.metadata.get("package", "dependency")
        count = len({r.rule_id for r in cluster.raws})
        suffix = f" ({count} advisories)" if count > 1 else ""
        return f"{base}: {package} {raw.metadata.get('version', '')}{suffix}".strip()
    where = ""
    if function_name:
        where = f" in {function_name}()"
    if route:
        where += f" ({route})"
    return f"{base}{where}" if where else f"{base} at {cluster.path}:{cluster.line}"


def build_findings(clusters: list[Cluster], analyzer: ContextAnalyzer) -> list[Finding]:
    findings: list[Finding] = []
    for cluster in clusters:
        primary = cluster.primary
        validation = analyzer.validate(primary, corroborated=cluster.corroborated)
        scoring = assess(primary, validation, cluster.corroborated)
        cwe = pick_cwe(
            [c for raw in cluster.raws for c in raw.cwe],
            cluster.family,
        )
        context = {
            "taint": validation.taint,
            "auth": validation.auth,
            "dependency_keywords": primary.metadata.get("dependency_keywords", []),
        }
        stride = stride_for(cwe, cluster.family, context)

        sources = [
            {
                "scanner": raw.scanner,
                "rule_id": raw.rule_id,
                "message": raw.message,
                "line": raw.line,
                "scanner_severity": raw.scanner_severity,
                "metadata": raw.metadata,
            }
            for raw in cluster.raws
        ]
        evidence = []
        for raw in cluster.raws:
            evidence.append(f"{raw.scanner} {raw.rule_id} at line {raw.line}: {raw.message}")
        evidence.extend(validation.reasons)
        evidence.extend(scoring["severity_evidence"])
        evidence.extend(scoring["confidence_evidence"])

        status = {
            "actionable": STATUS_ACTIONABLE,
            "needs_review": STATUS_NEEDS_REVIEW,
            "likely_false_positive": STATUS_LIKELY_FP,
        }[validation.decision]

        findings.append(
            Finding(
                id="",
                title=_title_for(cluster, validation.function.get("name", ""), validation.auth.get("route", "")),
                path=cluster.path,
                line_start=cluster.line,
                line_end=max(cluster.end_line, cluster.line),
                code_snippet=primary.snippet or analyzer.snippet(cluster.path, cluster.line),
                severity=scoring["severity"],
                severity_score=scoring["severity_score"],
                confidence=scoring["confidence"],
                confidence_score=scoring["confidence_score"],
                category=category_name(cwe, cluster.family),
                family=cluster.family,
                cwe=[c for c in {cwe} if c],
                stride=stride,
                evidence=evidence,
                explanation=(
                    f"{primary.message} "
                    f"Correlated from {len(cluster.raws)} scanner result(s): "
                    + ", ".join(f"{s['scanner']}:{s['rule_id']}" for s in sources)
                    + "."
                ),
                impact=impact_for(cwe),
                remediation=remediation_for(cwe),
                validation=validation.to_dict(),
                sources=sources,
                human_review_status=HUMAN_PENDING,
                status=status,
                fingerprint=fingerprint(cluster.family, cluster.path, primary.snippet),
                scanner_rule_ids=[raw.rule_id for raw in cluster.raws],
            )
        )

    findings.sort(key=lambda f: (f.path, f.line_start))
    for index, finding in enumerate(findings, start=1):
        finding.id = f"CR-{index:03d}"

    _link_related(findings)
    return findings


def _link_related(findings: list[Finding]) -> None:
    """Link findings a reviewer should read together.

    Same file and close together, or the same weakness seen from two angles
    (an import-level notice next to the call site that uses it).
    """
    for finding in findings:
        for other in findings:
            if other.id == finding.id:
                continue
            same_file_close = (
                other.path == finding.path and abs(other.line_start - finding.line_start) <= 30
            )
            family_pair = {_family_of(finding), _family_of(other)}
            paired = any(family_pair == pair for pair in RELATED_FAMILIES)
            if same_file_close or paired:
                finding.related_findings.append(other.id)
    for finding in findings:
        finding.related_findings = sorted(set(finding.related_findings))


def _family_of(finding: Finding) -> str:
    return finding.family
