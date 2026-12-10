"""Command line interface.

    python -m security_agent review --repo . --base origin/main --head HEAD
    python -m security_agent review --repo . --event event.json --output-dir security_reports
    python -m security_agent record-fp --finding CR-002 --approved-by "Adham" --reason "..."
    python -m security_agent list-fps
    python -m security_agent scanners
    python -m security_agent self-check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import AGENT_NAME, __version__
from .config import DEFAULT_SCANNERS, ReviewConfig, env_scanner_overrides
from .falsepositives import ApprovalRequired, FalsePositiveLedger
from .pipeline import ReviewError, exit_code_for, run_review


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="security_agent", description=f"{AGENT_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    review = sub.add_parser("review", help="review a pull request diff")
    review.add_argument("--repo", default=".", help="path to the repository under review")
    review.add_argument("--base", help="base ref (e.g. origin/main or a sha)")
    review.add_argument("--head", help="head ref (e.g. HEAD or a sha)")
    review.add_argument("--diff-file", help="a saved unified diff to review instead of a git range")
    review.add_argument("--event", help="a GitHub pull_request event payload (JSON) to read PR metadata and shas from")
    review.add_argument("--output-dir", default="security_reports")
    review.add_argument("--ledger", help="path to the false-positive ledger (default: security_agent/false_positive_ledger.json)")
    review.add_argument("--scanners", default=",".join(DEFAULT_SCANNERS))
    review.add_argument("--disable", default="", help="comma-separated scanners to skip")
    review.add_argument("--semgrep-rules", help="override the semgrep rule pack path")
    review.add_argument("--pr-number", type=int)
    review.add_argument("--pr-title", default="")
    review.add_argument("--pr-author", default="")
    review.add_argument("--pip-audit-always", action="store_true", help="run pip-audit even when no dependency file changed")
    review.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit 2 when an actionable finding is at or above this severity")
    review.add_argument("--timeout", type=int, default=300, help="per-scanner timeout in seconds")
    review.add_argument("--json", action="store_true", help="print the JSON result to stdout")

    fp = sub.add_parser("record-fp", help="record a human-approved false positive")
    fp.add_argument("--ledger", help="path to the ledger file")
    fp.add_argument("--finding", required=True, help="finding id (CR-00X) or fingerprint")
    fp.add_argument("--report", help="path to the JSON report the finding came from")
    fp.add_argument("--approved-by", required=True, help="name of the human approving the decision")
    fp.add_argument("--reason", required=True, help="why this is a false positive")
    fp.add_argument("--scope", choices=["finding", "file", "glob"], default="finding")
    fp.add_argument("--path", help="path or glob for file/glob scopes")
    fp.add_argument("--family", help="rule family for file/glob scopes")
    fp.add_argument("--ticket", default="", help="issue or PR reference for the decision")
    fp.add_argument("--expires-at", default="", help="YYYY-MM-DD; the decision stops applying after this date")

    lf = sub.add_parser("list-fps", help="list approved false-positive decisions")
    lf.add_argument("--ledger", help="path to the ledger file")
    lf.add_argument("--json", action="store_true")

    sub.add_parser("scanners", help="show which scanners are installed")
    sub.add_parser("self-check", help="verify the agent's own safety guarantees")
    return parser


def _config_from_args(args) -> ReviewConfig:
    overrides = {}
    if args.event:
        config = ReviewConfig.from_event_payload(
            Path(args.event),
            repo=Path(args.repo),
            output_dir=Path(args.output_dir),
            ledger=Path(args.ledger) if args.ledger else None,
            scanners=tuple(s.strip() for s in args.scanners.split(",") if s.strip()),
            disabled=tuple(s.strip() for s in (args.disable or "").split(",") if s.strip()),
            scanner_bins=env_scanner_overrides(),
            semgrep_rules=Path(args.semgrep_rules) if args.semgrep_rules else None,
            pip_audit_always=args.pip_audit_always,
            fail_on=args.fail_on,
            timeout=args.timeout,
        )
        return config

    return ReviewConfig(
        repo=Path(args.repo),
        base=args.base,
        head=args.head,
        diff_file=Path(args.diff_file) if args.diff_file else None,
        output_dir=Path(args.output_dir),
        ledger=Path(args.ledger) if args.ledger else None,
        scanners=tuple(s.strip() for s in args.scanners.split(",") if s.strip()),
        disabled=tuple(s.strip() for s in (args.disable or "").split(",") if s.strip()),
        scanner_bins=env_scanner_overrides(),
        semgrep_rules=Path(args.semgrep_rules) if args.semgrep_rules else None,
        pr_number=args.pr_number,
        pr_title=args.pr_title,
        pr_author=args.pr_author,
        pip_audit_always=args.pip_audit_always,
        fail_on=args.fail_on,
        timeout=args.timeout,
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "review":
        config = _config_from_args(args)
        try:
            result = run_review(config)
        except ReviewError as exc:
            print(f"review failed: {exc}", file=sys.stderr)
            return 3
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(f"{AGENT_NAME} {__version__}")
            print(f"  {result.summary['verdict']}")
            print(f"  findings: {result.summary['total']} "
                  f"(actionable {result.summary['actionable']}, needs review {result.summary['needs_review']}, "
                  f"likely false positive {result.summary['likely_false_positive']}, "
                  f"suppressed {result.summary['suppressed']})")
            print(f"  markdown: {result.report_paths['markdown']}")
            print(f"  json:     {result.report_paths['json']}")
            print(f"  comment:  {result.report_paths['pr_comment']}")
            if result.coverage["not_scanned"]:
                print(f"  not scanned: {len(result.coverage['not_scanned'])} gap(s) - see the report")
            print(f"  working tree unchanged: {result.safety['repo_tree_unchanged']}")
        return exit_code_for(result)

    if args.command == "record-fp":
        ledger = FalsePositiveLedger(Path(args.ledger) if args.ledger else ReviewConfig(repo=Path(".")).ledger_path())
        target = args.finding
        path = args.path or ""
        family = args.family or ""
        fingerprint = target
        finding_id = target
        if args.report:
            report = json.loads(Path(args.report).read_text(encoding="utf-8"))
            match = next((f for f in report.get("findings", []) if f["id"] == target), None)
            if match is None:
                print(f"finding {target} is not in {args.report}", file=sys.stderr)
                return 2
            fingerprint = match["fingerprint"]
            path = path or match["path"]
            family = family or match.get("family", "")
        elif len(target) == 16 and all(c in "0123456789abcdef" for c in target):
            finding_id = ""
            if args.scope == "finding" and not path:
                print("with a raw fingerprint, pass --path (and --family for file/glob scopes)", file=sys.stderr)
                return 2
        else:
            print("pass --report so the agent can look the finding up, or pass the 16-character fingerprint",
                  file=sys.stderr)
            return 2
        try:
            decision = ledger.record(
                fingerprint=fingerprint,
                path=path,
                family=family,
                scope=args.scope,
                reason=args.reason,
                approved_by=args.approved_by,
                ticket=args.ticket,
                expires_at=args.expires_at,
                finding_id=finding_id,
            )
        except ApprovalRequired as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
        print(f"recorded: {decision.scope} decision for {finding_id or fingerprint} "
              f"approved by {decision.approved_by}")
        print(f"ledger: {ledger.path}")
        return 0

    if args.command == "list-fps":
        ledger = FalsePositiveLedger(Path(args.ledger) if args.ledger else ReviewConfig(repo=Path(".")).ledger_path())
        decisions = ledger.active()
        if args.json:
            print(json.dumps([d.__dict__ for d in decisions], indent=2))
            return 0
        if not decisions:
            print(f"no active decisions in {ledger.path}")
            return 0
        for decision in decisions:
            print(f"{decision.scope:8} {decision.path or '-':40} {decision.family or '-':22} "
                  f"{decision.approved_by:16} {decision.approved_at}  {decision.reason[:60]}")
        for decision in ledger.expired():
            print(f"(expired) {decision.scope} {decision.path} approved by {decision.approved_by} "
                  f"expired {decision.expires_at}")
        return 0

    if args.command == "scanners":
        config = ReviewConfig(repo=Path("."))
        for name in DEFAULT_SCANNERS:
            binary = config.scanner_bin(name)
            print(f"{name:10} {binary or 'NOT FOUND'}")
        return 0

    if args.command == "self-check":
        from .selfcheck import run_self_check

        return run_self_check()

    return 1
