## Security review agent - 7 actionable issue(s) to address before merge; review the coverage gaps before relying on this report

Changed files reviewed: 6 · findings: 15 (actionable 7, needs review 2, likely false positive 6, approved false positives 0)

| ID | Severity | Confidence | Finding | File |
|---|---|---|---|---|
| CR-001 | medium | medium | Hard-coded secret in configuration at app.py:10 | `app.py:10` |
| CR-002 | high | high | SQL injection in add_note() (/notes) | `app.py:326` |
| CR-003 | high | high | Reflected cross-site scripting in add_note() (/notes) | `app.py:329` |
| CR-004 | medium | low | Missing object ownership check (IDOR) in get_note() (/api/notes/<int:note_id>) | `app.py:334` |
| CR-005 | high | high | Path traversal in preview_attachment() (/preview) | `app.py:345` |
| CR-006 | medium | medium | Vulnerable dependency: flask 2.2.2 (2 advisories) | `requirements.txt:1` |
| CR-007 | medium | medium | Vulnerable dependency: werkzeug 2.2.2 (11 advisories) | `requirements.txt:2` |
| CR-008 | medium | medium | Vulnerable dependency: pytest 8.3.4 | `requirements.txt:3` |
| CR-009 | low | low | Subprocess module imported at scripts/backup_db.py:7 | `scripts/backup_db.py:7` |
| CR-010 | high | medium | OS command injection in backup() | `scripts/backup_db.py:15` |
| CR-011 | low | low | Subprocess call in database_version() | `scripts/backup_db.py:20` |
| CR-012 | low | low | Hard-coded secret in configuration at tests/test_notes.py:10 | `tests/test_notes.py:10` |
| CR-013 | info | low | `assert` used as a runtime check in test_add_note_requires_login() | `tests/test_notes.py:15` |
| CR-014 | info | low | `assert` used as a runtime check in test_add_note_stores_body() | `tests/test_notes.py:22` |
| CR-015 | info | low | `assert` used as a runtime check in test_login_with_test_password() | `tests/test_notes.py:30` |

**Not scanned:**
- `scripts/legacy_import.py` via bandit: syntax error while parsing AST from file

_Every finding is pending human review. The agent does not modify, commit, or merge code._

Full report: `security_reports/pr-21.md`
