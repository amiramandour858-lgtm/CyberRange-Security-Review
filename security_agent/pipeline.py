"""Review orchestration: diff -> scanners -> validation -> reports."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import AGENT_NAME, __version__
from .config import ReviewConfig
from .diff import FileDiff, changed_file_summary, diff_from_git, load_diff_file, parse_unified_diff
from .falsepositives import FalsePositiveLedger
from .models import SEVERITIES, STATUS_ACTIONABLE, STATUS_SUPPRESSED, Finding
from .normalize import build_findings, correlate
from .report import render_json, render_markdown
from .safety import RepoReader, ReportWriter, snapshot_tree, verify_tree_unchanged
from .scanners import SCANNER_REGISTRY, ScanOutcome
from .severity import SEVERITY_SCORES
from .validate import ContextAnalyzer


class ReviewError(RuntimeError):
    pass


@dataclass
class ReviewResult:
    config: ReviewConfig
    file_diffs: list[FileDiff]
    outcomes: list[ScanOutcome]
    findings: list[Finding]
    suppressed: list[Finding]
    coverage: dict
    safety: dict
    summary: dict
    duration_s: float
    diff_source: str
    report_paths: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "schema_version": "1.0",
            "agent": {"name": AGENT_NAME, "version": __version__},
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "pull_request": self.config.pr_metadata(),
            "review": {
                "repo": str(self.config.repo),
                "base": self.config.base,
                "head": self.config.head,
                "diff_source": self.diff_source,
                "duration_s": self.duration_s,
                "scanners_requested": list(self.config.scanners),
                "scanners_disabled": list(self.config.disabled),
            },
            "summary": self.summary,
            "changed_files": changed_file_summary(self.file_diffs),
            "scanners": [
                {
                    "name": o.scanner,
                    "ran": o.ran,
                    "skipped_by_design": o.skipped_by_design,
                    "available": o.available,
                    "version": o.version,
                    "duration_s": o.duration_s,
                    "finding_count": len(o.findings),
                    "error": o.error,
                    "notes": o.notes,
                    "files_scanned": o.files_scanned,
                    "files_failed": o.files_failed,
                }
                for o in self.outcomes
            ],
            "coverage": self.coverage,
            "findings": [f.to_dict() for f in self.findings],
            "suppressed_findings": [f.to_dict() for f in self.suppressed],
            "safety": self.safety,
            "human_review": {
                "required": True,
                "status": "awaiting_human_review",
                "note": (
                    "Every finding above is pending review. The agent does not modify, commit, or merge "
                    "code, and does not decide that a finding is a false positive without an approved "
                    "ledger entry."
                ),
                "sign_off": {"reviewer": "", "date": "", "decision": ""},
            },
        }


def run_review(config: ReviewConfig) -> ReviewResult:
    started = time.perf_counter()
    repo = Path(config.repo).resolve()
    reader = RepoReader(repo)

    # ---- 1. what changed -----------------------------------------------------
    if config.diff_file:
        file_diffs = load_diff_file(config.diff_file)
        diff_source = f"diff file {config.diff_file}"
    elif config.base and config.head:
        text = diff_from_git(repo, config.base, config.head)
        file_diffs = parse_unified_diff(text)
        diff_source = f"git diff {config.base}...{config.head}"
    else:
        raise ReviewError("give either --diff-file or both --base and --head")
    if not file_diffs:
        raise ReviewError("the diff is empty: nothing to review")

    # ---- 2. prove the tree before we start -----------------------------------
    output_dir = Path(config.output_dir).resolve()
    before = snapshot_tree(repo, exclude=[output_dir])

    # ---- 3. scanners ---------------------------------------------------------
    outcomes: list[ScanOutcome] = []
    for name in config.scanners:
        if not config.scanner_enabled(name):
            outcomes.append(ScanOutcome(scanner=name, ran=False, available=True, error="disabled by configuration"))
            continue
        scanner_cls = SCANNER_REGISTRY.get(name)
        if scanner_cls is None:
            outcomes.append(ScanOutcome(scanner=name, ran=False, available=False, error=f"unknown scanner {name}"))
            continue
        outcomes.append(scanner_cls().run(config, file_diffs, reader))

    # ---- 4. context analysis (authorisation check) ---------------------------
    analyzer = ContextAnalyzer(reader)
    context_raws = analyzer.authorization_findings(file_diffs)

    # ---- 5. normalise, validate, score --------------------------------------
    raws = [raw for outcome in outcomes for raw in outcome.findings] + context_raws
    findings = build_findings(correlate(raws), analyzer)

    # ---- 6. approved false positives ----------------------------------------
    ledger = FalsePositiveLedger(config.ledger_path())
    suppressed: list[Finding] = []
    applied: list[dict] = []
    for finding in findings:
        decision, how = ledger.match(finding.fingerprint, finding.path, finding.family, finding.scanner_rule_ids)
        if decision is None:
            continue
        finding.status = STATUS_SUPPRESSED
        finding.human_review_status = "known_false_positive"
        finding.suppressed_by = {
            "approved_by": decision.approved_by,
            "approved_at": decision.approved_at,
            "reason": decision.reason,
            "scope": decision.scope,
            "matched_by": how,
            "ticket": decision.ticket,
            "expires_at": decision.expires_at,
            "finding_id_at_decision": decision.finding_id_at_decision,
        }
        suppressed.append(finding)
        applied.append({"finding_id": finding.id, "fingerprint": finding.fingerprint, **finding.suppressed_by})
    findings = [f for f in findings if f.status != STATUS_SUPPRESSED]

    # ---- 7. prove the tree did not change -----------------------------------
    after_changes = verify_tree_unchanged(repo, before, exclude=[output_dir])

    # ---- 8. coverage: what was and was not scanned --------------------------
    coverage = _coverage(config, file_diffs, outcomes, before, after_changes)

    summary = _summary(findings, suppressed, coverage)

    # ---- 9. reports ---------------------------------------------------------
    result = ReviewResult(
        config=config,
        file_diffs=file_diffs,
        outcomes=outcomes,
        findings=findings,
        suppressed=suppressed,
        coverage=coverage,
        safety={
            "repo_tree_unchanged": not after_changes,
            "changes_detected": after_changes,
            "guarantee": (
                "Every file in the working tree was hashed before and after the review; the agent has "
                "no code path that writes inside the repository, git access is restricted to read-only "
                "subcommands, and reports can only be written to the configured output directory."
            ),
            "git_access": "read-only subcommands only (diff, show, log, rev-parse, merge-base, status, ...)",
            "writes": f"report files only, under {output_dir}",
        },
        summary=summary,
        duration_s=round(time.perf_counter() - started, 2),
        diff_source=diff_source,
    )

    writer = ReportWriter(output_dir, repo)
    stem = config.pr_number and f"pr-{config.pr_number}" or "review"
    markdown_path = writer.write(f"{stem}.md", render_markdown(result))
    json_path = writer.write(f"{stem}.json", render_json(result))
    result.report_paths = {"markdown": str(markdown_path), "json": str(json_path)}
    summary_path = writer.write(f"{stem}-summary.md", _pr_comment(result))
    result.report_paths["pr_comment"] = str(summary_path)
    return result


def _coverage(config, file_diffs, outcomes, before, after_changes) -> dict:
    python_files = [fd.path for fd in file_diffs if fd.path.endswith(".py") and fd.status != "deleted"]
    dep_files = [fd.path for fd in file_diffs if fd.path in {"requirements.txt", "requirements-dev.txt"}]
    scanned: dict[str, list[str]] = {}
    not_scanned: list[dict] = []
    skipped: list[dict] = []
    tool_errors: list[dict] = []

    for outcome in outcomes:
        if outcome.ran and outcome.files_scanned:
            scanned[outcome.scanner] = outcome.files_scanned
        if outcome.error:
            tool_errors.append({"scanner": outcome.scanner, "error": outcome.error})

    for fd in file_diffs:
        if fd.status == "deleted":
            skipped.append({"path": fd.path, "reason": "deleted by this PR; no code left to scan"})
            continue
        if fd.path.endswith(".py"):
            continue
        if fd.path in dep_files:
            continue
        skipped.append(
            {
                "path": fd.path,
                "reason": "not a Python or dependency file; the scanners have no rules for it",
            }
        )

    python_scanners = {"bandit", "semgrep"}
    for path in python_files:
        for outcome in outcomes:
            if outcome.scanner not in python_scanners:
                continue
            if not outcome.ran:
                not_scanned.append(
                    {
                        "path": path,
                        "scanner": outcome.scanner,
                        "reason": outcome.error or "scanner did not run",
                    }
                )
                continue
            failed = {f["path"] for f in outcome.files_failed}
            if path in failed:
                reason = next((f["reason"] for f in outcome.files_failed if f["path"] == path), "scanner error")
                not_scanned.append({"path": path, "scanner": outcome.scanner, "reason": reason})
            elif outcome.files_scanned and path not in outcome.files_scanned:
                not_scanned.append(
                    {"path": path, "scanner": outcome.scanner, "reason": "file was not passed to the scanner"}
                )

    if dep_files:
        for outcome in outcomes:
            if outcome.scanner == "pip-audit" and not outcome.ran:
                for path in dep_files:
                    not_scanned.append(
                        {"path": path, "scanner": outcome.scanner, "reason": outcome.error or "pip-audit did not run"}
                    )
    else:
        not_scanned.append(
            {
                "path": "(none)",
                "scanner": "pip-audit",
                "reason": "this PR changes no dependency file, so dependency scanning was skipped by design",
            }
        )

    limitations = [
        "The agent reads the changed files at the head commit; it does not execute the application.",
        "Validation is pattern and dataflow heuristics over the enclosing function, not a full "
        "interprocedural taint analysis.",
        "Template files, SQL migrations and JavaScript are not scanned; only Python and dependency "
        "manifests are.",
        "A clean report means the scanners and the context checks found nothing in the changed lines; "
        "it is not proof that the change is safe.",
    ]
    return {
        "files_in_diff": len(file_diffs),
        "python_files_in_diff": python_files,
        "dependency_files_in_diff": dep_files,
        "scanned": scanned,
        "not_scanned": not_scanned,
        "skipped": skipped,
        "tool_errors": tool_errors,
        "limitations": limitations,
    }


def _summary(findings: list[Finding], suppressed: list[Finding], coverage: dict) -> dict:
    by_severity = {sev: 0 for sev in SEVERITIES}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
    actionable = [f for f in findings if f.status == STATUS_ACTIONABLE]
    needs_review = [f for f in findings if f.status == "needs_review"]
    likely_fp = [f for f in findings if f.status == "likely_false_positive"]
    if actionable:
        verdict = f"{len(actionable)} actionable issue(s) to address before merge"
    elif needs_review:
        verdict = f"{len(needs_review)} finding(s) need a human decision"
    else:
        verdict = "no actionable issues found in the changed lines"
    if coverage["not_scanned"] or coverage["tool_errors"]:
        verdict += "; review the coverage gaps before relying on this report"
    return {
        "total": len(findings),
        "by_severity": by_severity,
        "actionable": len(actionable),
        "needs_review": len(needs_review),
        "likely_false_positive": len(likely_fp),
        "suppressed": len(suppressed),
        "verdict": verdict,
        "human_review_required": True,
        "highest_severity": next((s for s in SEVERITIES if by_severity.get(s)), None),
    }


def _pr_comment(result: ReviewResult) -> str:
    """Short markdown for a PR comment; the full report is the artifact."""
    s = result.summary
    lines = [
        f"## Security review agent - {s['verdict']}",
        "",
        f"Changed files reviewed: {len(result.file_diffs)} · "
        f"findings: {s['total']} (actionable {s['actionable']}, "
        f"needs review {s['needs_review']}, likely false positive {s['likely_false_positive']}, "
        f"approved false positives {s['suppressed']})",
        "",
    ]
    if result.findings:
        lines += ["| ID | Severity | Confidence | Finding | File |", "|---|---|---|---|---|"]
        for f in result.findings[:15]:
            lines.append(
                f"| {f.id} | {f.severity} | {f.confidence} | {f.title} | `{f.path}:{f.line_start}` |"
            )
        if len(result.findings) > 15:
            lines.append(f"| ... | | | {len(result.findings) - 15} more in the artifact | |")
    gaps = result.coverage["not_scanned"] + [
        {"path": e["scanner"], "scanner": e["scanner"], "reason": e["error"]} for e in result.coverage["tool_errors"]
    ]
    if gaps:
        lines += ["", "**Not scanned:**"]
        for gap in gaps[:8]:
            lines.append(f"- `{gap['path']}` via {gap['scanner']}: {gap['reason']}")
    lines += [
        "",
        "_Every finding is pending human review. The agent does not modify, commit, or merge code._",
        "",
        f"Full report: `security_reports/{Path(result.report_paths['markdown']).name}`",
    ]
    return "\n".join(lines) + "\n"


def exit_code_for(result: ReviewResult) -> int:
    threshold = result.config.fail_on
    if not threshold:
        return 0
    if threshold not in SEVERITIES:
        return 0
    limit = SEVERITIES.index(threshold)
    for finding in result.findings:
        if finding.status != STATUS_ACTIONABLE:
            continue
        if SEVERITIES.index(finding.severity) <= limit:
            return 2
    return 0


def _unused(*args):  # pragma: no cover - keeps linters quiet about SEVERITY_SCORES import
    return SEVERITY_SCORES, time
