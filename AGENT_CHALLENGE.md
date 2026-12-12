# AGENT_CHALLENGE.md

CyberRange Security Review Agent. Repo: amiramandour858-lgtm/CyberRange-Security-Review.

## 1. The challenge as set

Source: `agent_challenge` file uploaded to the course Drive by Maryam on Dec 6 2026, 6:28 PM
(https://drive.google.com/file/d/1xs7YBbN_oSt2WZXT7psJTqnkYfVVtkL2/view). Quoted verbatim:

> # CyberRange — Security Review Agent
>
> ## Objective
>
> Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.
>
> ## Requirements
>
> - Review only files and lines changed in the PR.
> - Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.
> - Normalize scanner results into a common finding format and correlate duplicate or related findings.
> - Validate findings using code context; distinguish actionable issues from likely false positives.
> - Map validated findings to STRIDE categories and explain the reasoning.
> - Assign severity and confidence, with supporting evidence.
> - Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.
> - Handle scanner errors or unavailable tools gracefully and report what was not scanned.
> - Generate both Markdown and JSON reports.
> - Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.
> - Require human review and approval. The agent must not automatically modify, commit, or merge source code.
>
> ## Report Contents
>
> Each finding should include:
>
> - Finding ID and title
> - File and line number(s)
> - Severity and confidence
> - Security category / STRIDE mapping
> - Evidence and explanation
> - Potential impact
> - Recommended remediation
> - Human-review status
>
> ## Deliverables
>
> - Agent implementation under `security_agent/`
> - GitHub Actions workflow under `.github/workflows/security-review.yml`
> - Generated reports under `security_reports/`
> - Completed `AGENT_CHALLENGE.md`
> - README documentation describing setup, execution, limitations, and how reviewers use the results
>
> ## Evaluation Focus
>
> The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.

## 2. What we built

| Requirement | Where it lives | How it is shown |
|---|---|---|
| Review only changed files and lines | `diff.py`, `scanners/base.py` (`changed_line_filter`) | Scanner hits outside added lines are dropped. Report lists the changed files. |
| At least two scanners | `scanners/` : Bandit, Semgrep (own rule pack `rules/cyberrange.yml`), pip-audit | All three ran in run 1. |
| Normalise and correlate | `models.py`, `normalize.py` | One finding format. Scanners on the same line and rule family merge; advisories group per package. |
| Contextual validation | `validate.py` | Request data flow in the enclosing function, route auth decorators, test-file and fixed-argv detection, parameterised-query detection, plus an ownership (IDOR) check no scanner provides. |
| STRIDE with reasoning | `taxonomy.py` | Reason sentence built from the actual validation result. Unknown CWE shows "unmapped", not a guess. |
| Severity and confidence with evidence | `severity.py` | Every score change is written into the finding's evidence list. |
| Human-approved, scoped false positives | `falsepositives.py`, `record-fp` command | Needs approver name and reason. Scopes: finding, file, glob. Optional expiry. Suppressed findings stay listed. |
| Scanner errors and what was not scanned | `pipeline.py` (`_coverage`) | Section 4 of each report. |
| Markdown and JSON reports | `report.py` | `security_reports/` |
| GitHub Actions | `.github/workflows/security-review.yml` | Runs on PR events, uploads artifact, posts one updating PR comment and job summary. |
| Human approval, no code changes | `safety.py`, `selfcheck.py` | See section 5. |

## 3. How we ran it

PR-style diff: `feature/player-notes` against `main` in a local copy of the repo (patch in
`demo/player_notes.patch`). It adds notes, preview, export, a backup script, a Python 2 style
legacy script, tests, and downgrades Flask to 2.2.2. Scanners: bandit 1.9.4, semgrep 1.188.0, pip-audit 2.10.1.

Run 1 result (15 findings, 7 actionable, 2 need review, 6 likely false positive):

| ID | Title | Location | Severity/confidence | STRIDE | Status |
|---|---|---|---|---|---|
| CR-001 | Hard-coded secret in configuration at app.py:10 | `app.py:10` | medium/medium | S | needs_review |
| CR-002 | SQL injection in add_note() (/notes) | `app.py:326` | high/high | T | actionable |
| CR-003 | Reflected cross-site scripting in add_note() (/notes) | `app.py:329` | high/high | T | actionable |
| CR-004 | Missing object ownership check (IDOR) in get_note() (/api/notes/<int:note_id>) | `app.py:334` | medium/low | I | needs_review |
| CR-005 | Path traversal in preview_attachment() (/preview) | `app.py:345` | high/high | I | actionable |
| CR-006 | Vulnerable dependency: flask 2.2.2 (2 advisories) | `requirements.txt:1` | medium/medium | E | actionable |
| CR-007 | Vulnerable dependency: werkzeug 2.2.2 (11 advisories) | `requirements.txt:2` | medium/medium | E | actionable |
| CR-008 | Vulnerable dependency: pytest 8.3.4 | `requirements.txt:3` | medium/medium | E | actionable |
| CR-009 | Subprocess module imported at scripts/backup_db.py:7 | `scripts/backup_db.py:7` | low/low | E | likely_false_positive |
| CR-010 | OS command injection in backup() | `scripts/backup_db.py:15` | high/medium | E | actionable |
| CR-011 | Subprocess call in database_version() | `scripts/backup_db.py:20` | low/low | E | likely_false_positive |
| CR-012 | Hard-coded secret in configuration at tests/test_notes.py:10 | `tests/test_notes.py:10` | low/low | S | likely_false_positive |
| CR-013 | `assert` used as a runtime check in test_add_note_requires_login() | `tests/test_notes.py:15` | info/low | R | likely_false_positive |
| CR-014 | `assert` used as a runtime check in test_add_note_stores_body() | `tests/test_notes.py:22` | info/low | R | likely_false_positive |
| CR-015 | `assert` used as a runtime check in test_login_with_test_password() | `tests/test_notes.py:30` | info/low | R | likely_false_positive |

## 4. The two paths that must really run

False positives (run 2): `record-fp` was refused twice (no approver, too short a reason), then accepted
once with a glob scope `tests/*` for rule family `assert-use`. Run 2 suppressed 3 findings
(CR-013 to CR-015) and listed them in section 3 of the report. The ledger entry in
`security_reports/demo_ledger.json` is a walkthrough entry, not a real team approval. The shipped
ledger (`security_agent/false_positive_ledger.json`) is empty.

Not scanned (runs 1 and 3): Bandit could not parse `scripts/legacy_import.py` and the report says so (run 1).
In run 3 Semgrep was pointed at a binary that does not exist: it is recorded as "could not be started",
every Python file is listed as not scanned by Semgrep, and the verdict says to review the gaps.
Also, pip-audit is skipped by design when a PR changes no dependency file.

## 5. Human review and read-only guarantee

- Every finding is `pending_review`. Only a human running `record-fp` can mark a false positive.
- `safety.py` allows only read-only git subcommands and refuses writing flags, opens repo files read-only, writes reports only inside the output directory, and hashes the working tree before and after (result in the JSON `safety` block; `repo_tree_unchanged` was true in all runs).
- `python -m security_agent self-check` and the unit tests fail if the code gains a forbidden call.
- The workflow has `contents: read`. It never commits, pushes or merges.

## 6. Limitations

See `security_agent/README.md`. Short version: heuristics, not full taint analysis; Python and requirements.txt only; templates and JavaScript are not scanned; a clean report is not proof of safety.
