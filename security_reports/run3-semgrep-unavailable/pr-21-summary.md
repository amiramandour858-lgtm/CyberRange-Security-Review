## Security review agent - 5 actionable issue(s) to address before merge; review the coverage gaps before relying on this report

Changed files reviewed: 6 · findings: 10 (actionable 5, needs review 2, likely false positive 3, approved false positives 3)

| ID | Severity | Confidence | Finding | File |
|---|---|---|---|---|
| CR-001 | medium | medium | Hard-coded secret in configuration at app.py:10 | `app.py:10` |
| CR-002 | high | high | SQL injection in add_note() (/notes) | `app.py:326` |
| CR-003 | medium | low | Missing object ownership check (IDOR) in get_note() (/api/notes/<int:note_id>) | `app.py:334` |
| CR-004 | medium | medium | Vulnerable dependency: flask 2.2.2 (2 advisories) | `requirements.txt:1` |
| CR-005 | medium | medium | Vulnerable dependency: werkzeug 2.2.2 (11 advisories) | `requirements.txt:2` |
| CR-006 | medium | medium | Vulnerable dependency: pytest 8.3.4 | `requirements.txt:3` |
| CR-007 | low | low | Subprocess module imported at scripts/backup_db.py:7 | `scripts/backup_db.py:7` |
| CR-008 | high | medium | OS command injection in backup() | `scripts/backup_db.py:15` |
| CR-009 | low | low | Subprocess call in database_version() | `scripts/backup_db.py:20` |
| CR-010 | low | low | Hard-coded secret in configuration at tests/test_notes.py:10 | `tests/test_notes.py:10` |

**Not scanned:**
- `app.py` via semgrep: semgrep could not be started: [Errno 2] No such file or directory: '/nonexistent/semgrep'
- `scripts/backup_db.py` via semgrep: semgrep could not be started: [Errno 2] No such file or directory: '/nonexistent/semgrep'
- `scripts/legacy_import.py` via bandit: syntax error while parsing AST from file
- `scripts/legacy_import.py` via semgrep: semgrep could not be started: [Errno 2] No such file or directory: '/nonexistent/semgrep'
- `tests/test_notes.py` via semgrep: semgrep could not be started: [Errno 2] No such file or directory: '/nonexistent/semgrep'
- `semgrep` via semgrep: semgrep could not be started: [Errno 2] No such file or directory: '/nonexistent/semgrep'

_Every finding is pending human review. The agent does not modify, commit, or merge code._

Full report: `security_reports/pr-21.md`
