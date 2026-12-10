"""Unit tests for the review agent.

These run offline: no scanner and no network are needed, because each stage is
tested with findings the test constructs itself.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from security_agent.diff import parse_unified_diff
from security_agent.falsepositives import ApprovalRequired, FalsePositiveLedger
from security_agent.models import HUMAN_PENDING, RawFinding, fingerprint
from security_agent.normalize import build_findings, correlate
from security_agent.report import render_markdown
from security_agent.safety import (
    ReadOnlyViolation,
    RepoReader,
    ReportWriter,
    UnsafeOperation,
    run_git,
    snapshot_tree,
    verify_tree_unchanged,
)
from security_agent.selfcheck import run_self_check
from security_agent.severity import assess
from security_agent.validate import ContextAnalyzer, file_kind

SAMPLE_DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,3 +1,4 @@
 import os
+import subprocess
 def f():
-    pass
+    return 1
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,2 +1,2 @@
-Flask==3.1.0
+Flask==2.2.2
 pytest==8.3.4
"""

APP_WITH_SQLI = '''import sqlite3
from flask import Flask, request, session

app = Flask(__name__)


def page(body):
    return body


@app.route("/search")
def search():
    q = request.args.get("q", "")
    sql = f"SELECT id,title FROM challenges WHERE title LIKE '%{q}%'"
    rows = app.db.execute(sql).fetchall()
    return page("<h1>" + q + "</h1>")
'''

APP_WITH_SAFE_QUERY = '''from flask import request


def lookup(conn):
    identity = request.form.get("identity", "")
    row = conn.execute("SELECT * FROM users WHERE username = ?", (identity,)).fetchone()
    return row
'''


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "tests").mkdir(parents=True)
    (root / "app.py").write_text(APP_WITH_SQLI, encoding="utf-8")
    (root / "requirements.txt").write_text("Flask==2.2.2\n", encoding="utf-8")
    (root / "tests" / "test_notes.py").write_text(
        'PASSWORD = "notes-test-password"\n\n\ndef test_x():\n    assert 1 == 1\n', encoding="utf-8"
    )
    return root


# --------------------------------------------------------------------- diff
def test_parse_diff_records_added_line_numbers():
    files = parse_unified_diff(SAMPLE_DIFF)
    assert [f.path for f in files] == ["app.py", "requirements.txt"]
    app = files[0]
    assert app.added_lines == {2, 4}
    assert app.removed_lines == {3}
    assert app.line_at(2) == "import subprocess"


def test_changed_line_filter_only_keeps_changed_lines():
    from security_agent.scanners.base import changed_line_filter

    files = parse_unified_diff(SAMPLE_DIFF)
    assert changed_line_filter(files, "app.py", 2)
    assert not changed_line_filter(files, "app.py", 1)
    assert not changed_line_filter(files, "other.py", 2)


# ------------------------------------------------------------- normalisation
def test_correlate_merges_two_scanners_on_the_same_line():
    a = RawFinding("bandit", "B608", "sql-injection", "app.py", 12, 12, "sql built from string", "medium", [89], "sql = f'...'")
    b = RawFinding("semgrep", "sql-injection", "sql-injection", "app.py", 13, 13, "request data reaches execute", "high", [89], "rows = conn.execute(sql)")
    clusters = correlate([a, b])
    assert len(clusters) == 1
    assert clusters[0].corroborated
    assert clusters[0].scanners == ["bandit", "semgrep"]


def test_correlate_keeps_different_packages_apart():
    flask = RawFinding("pip-audit", "PYSEC-1", "dependency", "requirements.txt", 1, 1, "advisory", "high", [],
                       "flask==2.2.2", {"package": "flask", "version": "2.2.2"})
    werkzeug = RawFinding("pip-audit", "PYSEC-2", "dependency", "requirements.txt", 2, 2, "advisory", "high", [],
                          "werkzeug==2.2.2", {"package": "werkzeug", "version": "2.2.2"})
    clusters = correlate([flask, werkzeug])
    assert len(clusters) == 2
    assert {c.key for c in clusters} == {"flask", "werkzeug"}


# ---------------------------------------------------------------- validation
def test_tainted_sql_injection_is_actionable(repo):
    analyzer = ContextAnalyzer(RepoReader(repo))
    raw = RawFinding("semgrep", "sql-injection", "sql-injection", "app.py", 14, 14,
                     "request data reaches a SQL sink", "high", [89], 'sql = f"...{q}..."')
    result = analyzer.validate(raw)
    assert result.taint["confirmed"]
    assert result.decision == "actionable"
    assert any("request data reaches" in reason.lower() for reason in result.reasons)


def test_parameterised_query_is_likely_false_positive(tmp_path):
    root = tmp_path / "safe"
    root.mkdir()
    (root / "app.py").write_text(APP_WITH_SAFE_QUERY, encoding="utf-8")
    analyzer = ContextAnalyzer(RepoReader(root))
    raw = RawFinding("bandit", "B608", "sql-injection", "app.py", 5, 5, "possible SQL injection",
                     "medium", [89], 'row = conn.execute("SELECT * FROM users WHERE username = ?", (identity,)).fetchone()')
    result = analyzer.validate(raw)
    assert result.decision == "likely_false_positive"
    assert any(signal["kind"] == "parameterised" for signal in result.signals)


def test_assert_in_test_file_is_likely_false_positive(repo):
    analyzer = ContextAnalyzer(RepoReader(repo))
    raw = RawFinding("bandit", "B101", "assert-use", "tests/test_notes.py", 5, 5,
                     "Use of assert detected", "low", [703], "assert 1 == 1")
    result = analyzer.validate(raw)
    assert file_kind("tests/test_notes.py") == "test"
    assert result.decision == "likely_false_positive"


def test_shell_true_command_injection_is_actionable(tmp_path):
    root = tmp_path / "scripts"
    (root / "scripts").mkdir(parents=True)
    (root / "scripts" / "backup.py").write_text(
        "import subprocess\n\n\ndef backup(dest):\n"
        "    command = 'sqlite3 db ' + dest\n"
        "    return subprocess.run(command, shell=True)\n",
        encoding="utf-8",
    )
    analyzer = ContextAnalyzer(RepoReader(root))
    raw = RawFinding("bandit", "B602", "command-injection", "scripts/backup.py", 6, 6,
                     "subprocess call with shell=True", "high", [78],
                     "return subprocess.run(command, shell=True)")
    result = analyzer.validate(raw)
    assert result.decision == "actionable"
    assert any(signal["kind"] == "shell_true" for signal in result.signals)


def test_authorization_check_finds_missing_ownership(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "app.py").write_text(
        "from flask import request, jsonify, abort\n\n\n"
        "@app.route('/api/notes/<int:note_id>')\n"
        "def get_note(note_id):\n"
        "    row = app.db.execute('SELECT id,user_id,body FROM notes WHERE id=?', (note_id,)).fetchone()\n"
        "    return jsonify(dict(row))\n",
        encoding="utf-8",
    )
    from security_agent.diff import FileDiff

    fd = FileDiff(path="app.py", added_lines=set(range(1, 10)))
    analyzer = ContextAnalyzer(RepoReader(root))
    found = analyzer.authorization_findings([fd])
    assert found and found[0].rule_family == "idor"


# ------------------------------------------------------------------ severity
def test_likely_false_positive_severity_is_capped():
    analyzer_result = type("V", (), {})()
    from security_agent.validate import ValidationResult

    validation = ValidationResult(
        decision="likely_false_positive",
        reasons=["test file"],
        signals=[{"kind": "test_fixture", "weight": -3, "detail": "test file"}],
        taint={"confirmed": False},
        auth={"is_route": False, "decorators": []},
        function={},
        file_kind="test",
    )
    raw = RawFinding("bandit", "B608", "sql-injection", "tests/test_x.py", 3, 3, "sql", "medium", [89], "x")
    scored = assess(raw, validation, corroborated=False)
    assert scored["severity"] in {"low", "info"}
    assert scored["confidence_score"] < 0.6


# -------------------------------------------------------------------- ledger
def test_ledger_requires_named_approver_and_reason(tmp_path):
    ledger = FalsePositiveLedger(tmp_path / "ledger.json")
    with pytest.raises(ApprovalRequired):
        ledger.record(fingerprint="a" * 16, path="app.py", family="sql-injection",
                      scope="finding", reason="a good enough reason", approved_by="")
    with pytest.raises(ApprovalRequired):
        ledger.record(fingerprint="a" * 16, path="app.py", family="sql-injection",
                      scope="finding", reason="", approved_by="Adham")
    with pytest.raises(ApprovalRequired):
        ledger.record(fingerprint="a" * 16, path="tests/*", family="",
                      scope="glob", reason="test fixture assertions", approved_by="Adham")


def test_ledger_matches_by_scope_and_honours_expiry(tmp_path):
    ledger = FalsePositiveLedger(tmp_path / "ledger.json")
    fp = fingerprint("assert-use", "tests/test_x.py", "assert 1 == 1")
    ledger.record(fingerprint=fp, path="tests/test_x.py", family="assert-use", scope="finding",
                  reason="pytest assertions in tests are expected", approved_by="Reviewer")
    decision, how = ledger.match(fp, "tests/test_x.py", "assert-use", ["B101"])
    assert decision is not None and "fingerprint" in how
    other, _ = ledger.match(fingerprint("assert-use", "tests/test_y.py", "assert 2 == 2"),
                            "tests/test_y.py", "assert-use", ["B101"])
    assert other is None

    ledger.record(fingerprint="b" * 16, path="tests/*", family="assert-use", scope="glob",
                  reason="all assertions in tests are scaffolding", approved_by="Reviewer",
                  expires_at="2020-01-01")
    expired_match, _ = ledger.match("b" * 16, "tests/test_z.py", "assert-use", ["B101"])
    assert expired_match is None


# -------------------------------------------------------------------- safety
def test_git_guard_refuses_writes(tmp_path):
    with pytest.raises(UnsafeOperation):
        run_git(tmp_path, ["commit", "-m", "nope"])
    with pytest.raises(UnsafeOperation):
        run_git(tmp_path, ["push"])
    with pytest.raises(UnsafeOperation):
        run_git(tmp_path, ["diff", "--output", "x.diff"])


def test_reader_rejects_path_escape(tmp_path):
    reader = RepoReader(tmp_path)
    with pytest.raises(ReadOnlyViolation):
        reader.read_text("../../etc/passwd")


def test_report_writer_refuses_to_overwrite_source(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
    writer = ReportWriter(repo, repo)
    with pytest.raises(ReadOnlyViolation):
        writer.write("app.py", "print(2)\n")
    assert (repo / "app.py").read_text() == "print(1)\n"


def test_snapshot_detects_a_change(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    before = snapshot_tree(tmp_path)
    assert verify_tree_unchanged(tmp_path, before) == []
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    assert verify_tree_unchanged(tmp_path, before) == ["modified: a.py"]


def test_self_check_passes():
    assert run_self_check() == 0


# -------------------------------------------------------------------- report
def test_report_contains_every_required_field(repo):
    from security_agent.pipeline import ReviewResult

    analyzer = ContextAnalyzer(RepoReader(repo))
    raw = RawFinding("semgrep", "sql-injection", "sql-injection", "app.py", 14, 14,
                     "request data reaches a SQL sink", "high", [89], 'sql = f"...{q}..."')
    findings = build_findings(correlate([raw]), analyzer)
    finding = findings[0]
    assert finding.human_review_status == HUMAN_PENDING

    class Config:
        repo = repo
        base = "main"
        head = "HEAD"

        def pr_metadata(self):
            return {"number": 1, "title": "test", "author": "tester", "url": "", "commit": ""}

    result = ReviewResult(
        config=Config(),
        file_diffs=parse_unified_diff(SAMPLE_DIFF),
        outcomes=[],
        findings=findings,
        suppressed=[],
        coverage={
            "files_in_diff": 2,
            "python_files_in_diff": ["app.py"],
            "dependency_files_in_diff": [],
            "scanned": {},
            "not_scanned": [],
            "skipped": [],
            "tool_errors": [],
            "limitations": ["limits"],
        },
        safety={"repo_tree_unchanged": True, "changes_detected": [], "git_access": "read-only", "writes": "reports only"},
        summary={
            "total": 1,
            "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
            "actionable": 1,
            "needs_review": 0,
            "likely_false_positive": 0,
            "suppressed": 0,
            "verdict": "1 actionable issue(s)",
            "human_review_required": True,
            "highest_severity": "high",
        },
        duration_s=0.1,
        diff_source="test",
    )
    markdown = render_markdown(result)
    for needle in ["CR-001", "app.py", "Severity", "Confidence", "STRIDE", "Evidence",
                   "Potential impact", "Recommended remediation", "Human review", "pending_review"]:
        assert needle in markdown
    assert "Read-only guarantee" in markdown
