# CyberRange Security Review Agent

Reviews a GitHub pull request for the CyberRange Flask app. It helps a human reviewer find, check and
rank security issues in the changed lines. It does not replace review and never edits, commits or merges code.

## Setup
Python 3.10+, git, and the scanners:

    pip install bandit semgrep pip-audit pytest

No network is needed for Bandit and Semgrep (the rule pack is `security_agent/rules/cyberrange.yml`).
pip-audit needs network access to the advisory database.

## Run locally

    python -m security_agent review --repo . --base origin/main --head HEAD --output-dir security_reports
    python -m security_agent review --repo . --diff-file my.patch      # a saved diff instead
    python -m security_agent review --repo . --event event.json         # GitHub PR event payload
    python -m security_agent scanners                                   # which tools are installed
    python -m security_agent self-check                                 # prove the read-only guards
    python -m pytest security_agent/tests -q

Options: `--disable semgrep`, `--fail-on high` (exit 2 on actionable finding at or above that level),
`--pip-audit-always`, `--ledger PATH`. Point at a specific scanner binary with
`SECURITY_AGENT_BIN_SEMGREP=/path/to/semgrep`.

Output in the output directory: `pr-N.md` (read this), `pr-N.json`, `pr-N-summary.md` (PR comment text).

## GitHub Actions
`.github/workflows/security-review.yml` runs on PR opened/synchronize/reopened/ready_for_review, runs the agent,
uploads `security_reports/` as an artifact, writes a job summary and posts one PR comment (updated on each push;
skipped for fork PRs, which get no write token). It does not touch `tests.yml`.
The tests in `security_agent/tests` are picked up by `pytest -q` in `tests.yml` once merged, and need the scanners installed to run all of them.

## How a reviewer uses the report
1. Open the Markdown report. Read the verdict and the coverage section first: gaps there are files nobody checked.
2. For each `actionable` finding, reproduce it. The evidence list shows why the agent believes it.
3. For `needs_review`, decide. For `likely_false_positive`, read the reason and confirm or reject it.
4. To mark a false positive, run (a named human is required):

       python -m security_agent record-fp --report security_reports/pr-N.json --finding CR-013 \
         --approved-by "Your Name" --reason "why" --scope finding|file|glob [--path 'tests/*' --family assert-use] [--expires-at 2027-01-01]

   Scope `finding` matches the code line fingerprint (survives line moves). `file` and `glob` need a rule family.
   Suppressed findings are still listed in the next report. Commit the ledger change yourself, in its own PR.
5. Fill the sign-off table at the bottom of the report.

## Limitations
- Validation is pattern and single-function data flow, not full taint analysis. It can miss flows across functions and can mislabel.
- Only Python and `requirements.txt` are scanned. Jinja/HTML templates, JavaScript and SQL files are listed as skipped.
- The agent does not run the app, so it cannot confirm exploitability.
- Severity and confidence are heuristic scores explained per finding, not CVSS.
- The Semgrep rules are small and tuned for this app's patterns (`request.*`, `db().execute`, `page(...)`).
- A clean report is not proof a change is safe.
