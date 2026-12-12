"""Severity and confidence scoring with the evidence behind each number.

Nothing here is a black box: every adjustment appends a sentence to
``evidence`` saying what moved the score, and the report prints those sentences
next to the finding.
"""

from __future__ import annotations

from .models import RawFinding
from .taxonomy import CWE_TABLE
from .validate import ValidationResult

SEVERITY_SCORES = {"critical": 9.2, "high": 7.8, "medium": 5.4, "low": 2.6, "info": 0.4}

FAMILY_BASE = {
    "deserialization": "critical",
    "code-injection": "critical",
    "command-injection": "high",
    "sql-injection": "high",
    "path-traversal": "high",
    "xss": "medium",
    "idor": "medium",
    "hardcoded-credentials": "medium",
    "debug-mode": "medium",
    "weak-random": "medium",
    "dependency": "medium",
    "open-redirect": "low",
    "weak-hash": "low",
    "subprocess-use": "low",
    "assert-use": "low",
    "error-handling": "info",
    "unmapped": "medium",
}


def band_for(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 1.0:
        return "low"
    return "info"


def confidence_label(value: float) -> str:
    if value >= 0.75:
        return "high"
    if value >= 0.5:
        return "medium"
    return "low"


def base_severity(raw: RawFinding) -> tuple[str, str]:
    for cwe in raw.cwe:
        info = CWE_TABLE.get(cwe)
        if info:
            return info.base_severity, f"base severity {info.base_severity} from CWE-{cwe} ({info.name})"
    family_sev = FAMILY_BASE.get(raw.rule_family)
    if family_sev:
        return family_sev, f"base severity {family_sev} from rule family '{raw.rule_family}'"
    if raw.scanner_severity in SEVERITY_SCORES:
        return raw.scanner_severity, f"base severity {raw.scanner_severity} reported by {raw.scanner}"
    return "medium", "no severity signal; defaulted to medium"


def assess(raw: RawFinding, validation: ValidationResult, corroborated: bool) -> dict:
    severity, base_reason = base_severity(raw)
    score = SEVERITY_SCORES[severity]
    evidence = [base_reason]

    if raw.rule_family == "dependency" and raw.scanner_severity in SEVERITY_SCORES:
        hint_score = SEVERITY_SCORES[raw.scanner_severity]
        if abs(hint_score - score) > 0.1:
            evidence.append(
                f"advisory text suggests {raw.scanner_severity} ({hint_score:.1f}); using the higher of the two"
            )
        score = max(score, hint_score)

    signals = {s["kind"] for s in validation.signals}
    adjustments: list[tuple[float, str]] = []

    if "taint_confirmed" in signals:
        adjustments.append((0.6, "request data confirmed reaching the sink (+0.6)"))
    if "shell_true" in signals:
        adjustments.append((0.8, "shell=True with a built command string (+0.8)"))
    if "unauthenticated_route" in signals:
        adjustments.append((0.5, "reachable without authentication (+0.5)"))
    if "authenticated_route" in signals:
        adjustments.append((-0.6, "behind a login guard (-0.6)"))
    if "test_fixture" in signals or "fixed_argv" in signals:
        adjustments.append((-2.5, "validation found a false-positive signal (-2.5)"))
    if "parameterised" in signals or "sanitised_path" in signals:
        adjustments.append((-3.0, "validation found the sink is already safe (-3.0)"))
    if "import_only" in signals:
        adjustments.append((-4.0, "the rule only reports an import, not a risky call (-4.0)"))
    if validation.function.get("decorators"):
        decs = " ".join(validation.function["decorators"])
        if "role_required" in decs:
            adjustments.append((-0.4, "restricted to privileged roles (-0.4)"))
    if raw.rule_family == "debug-mode":
        adjustments.append((-0.5, "debug flag is in the development entrypoint only (-0.5)"))

    for delta, reason in adjustments:
        score += delta
        evidence.append(f"{reason}: score now {score:.1f}")

    score = max(0.0, min(10.0, round(score, 1)))
    if validation.decision == "likely_false_positive":
        # Still listed for the reviewer, but it must not compete with real issues
        # in the triage order.
        score = min(score, SEVERITY_SCORES["low"])
        evidence.append(f"validation judged this a likely false positive, so severity is capped at low: {score:.1f}")
    severity = band_for(score)

    # ---- confidence -----------------------------------------------------------
    conf = 0.6
    conf_evidence = ["starting confidence 0.60"]
    if corroborated:
        conf += 0.2
        conf_evidence.append("two or more independent scanners flagged the same change (+0.20)")
    if "taint_confirmed" in signals:
        conf += 0.15
        conf_evidence.append("code context confirms request data reaches the sink (+0.15)")
    if raw.rule_family == "dependency":
        conf += 0.1
        conf_evidence.append("published advisory for the pinned version (+0.10)")
    if validation.decision == "likely_false_positive":
        conf -= 0.25
        conf_evidence.append("validation found a false-positive signal (-0.25)")
    if validation.decision == "needs_review":
        conf -= 0.1
        conf_evidence.append("validation could not settle it either way (-0.10)")
    if raw.scanner == "context-analysis":
        conf -= 0.15
        conf_evidence.append("agent heuristic rather than a scanner rule (-0.15)")
    conf = round(max(0.05, min(0.98, conf)), 2)

    return {
        "severity": severity,
        "severity_score": score,
        "severity_evidence": evidence,
        "confidence": confidence_label(conf),
        "confidence_score": conf,
        "confidence_evidence": conf_evidence,
    }
