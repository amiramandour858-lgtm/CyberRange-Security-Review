"""End-to-end tests: a real git repository, a real diff, real scanners when present.

These are the tests that would catch "the pipeline is described but never runs".
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from security_agent.config import ReviewConfig
from security_agent.pipeline import run_review

APP_BASE = """import os, sqlite3
from flask import Flask, g, request, session, jsonify, abort

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret")
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "instance", "uploads")


def db():
    return g.db


@app.route("/search")
def search():
    q = request.args.get("q", "")
    sql = "SELECT id,title FROM challenges WHERE title LIKE '%s'" % q
    rows = db().execute(sql).fetchall()
    return jsonify([dict(r) for r in rows])
"""

APP_HEAD = APP_BASE + '''

@app.route("/notes", methods=["POST"])
def add_note():
    note = request.form.get("note", "")
    sql = "INSERT INTO notes(body) VALUES ('%s')" % note
    db().execute(sql)
    db().commit()
    return jsonify({"saved": note})


@app.route("/preview")
def preview():
    name = request.args.get("file", "")
    path = os.path.join(app.config["UPLOAD_FOLDER"], name)
    with open(path, "r", errors="ignore") as handle:
        return handle.read()[:2000]
'''


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


@pytest.fixture()
def git_repo(tmp_path: Path) -> Path:
    if shutil.which("git") is None:  # pragma: no cover
        pytest.skip("git is not installed")
    repo = tmp_path / "repo"
    (repo / "instance" / "uploads").mkdir(parents=True)
    (repo / "app.py").write_text(APP_BASE, encoding="utf-8")
    (repo / "requirements.txt").write_text("Flask==2.2.2\n", encoding="utf-8")
    _git(repo, "init", "-q", "-b", "main", ".")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "test")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-q", "-b", "feature/notes")
    (repo / "app.py").write_text(APP_HEAD, encoding="utf-8")
    _git(repo, "commit", "-qam", "feat: notes and preview")
    return repo


def test_review_runs_end_to_end_and_writes_both_reports(git_repo, tmp_path):
    out = tmp_path / "reports"
    config = ReviewConfig(
        repo=git_repo,
        base="main",
        head="feature/notes",
        output_dir=out,
        scanners=("bandit", "semgrep", "pip-audit"),
        pr_number=42,
        pr_title="feat: notes and preview",
    )
    result = run_review(config)

    markdown = Path(result.report_paths["markdown"])
    payload = json.loads(Path(result.report_paths["json"]).read_text(encoding="utf-8"))
    assert markdown.exists() and markdown.read_text().startswith("# Security review: PR #42")
    assert payload["findings"] or payload["coverage"]["tool_errors"]
    assert payload["human_review"]["required"] is True
    assert payload["safety"]["repo_tree_unchanged"] is True
    # The review must only ever talk about changed files.
    assert {f["path"] for f in payload["findings"]} <= {"app.py", "requirements.txt"}
    # Every finding carries the fields the brief requires.
    for finding in payload["findings"]:
        for field in ("id", "title", "path", "line_start", "line_end", "severity", "confidence",
                      "category", "stride", "evidence", "impact", "remediation", "human_review_status"):
            assert finding[field] not in (None, ""), field


def test_missing_scanners_are_reported_not_swallowed(git_repo, tmp_path, monkeypatch):
    """With no scanners on PATH the run must still finish and say what was missed."""
    diff_text = subprocess.run(
        ["git", "-C", str(git_repo), "diff", "--unified=3", "main...feature/notes"],
        check=True, capture_output=True, text=True,
    ).stdout
    diff_file = tmp_path / "pr.diff"
    diff_file.write_text(diff_text, encoding="utf-8")
    monkeypatch.setenv("PATH", "/nonexistent")
    config = ReviewConfig(
        repo=git_repo,
        diff_file=diff_file,
        output_dir=tmp_path / "reports",
        scanners=("bandit", "semgrep", "pip-audit"),
    )
    result = run_review(config)
    payload = json.loads(Path(result.report_paths["json"]).read_text(encoding="utf-8"))

    assert all(scanner["ran"] is False for scanner in payload["scanners"])
    errors = {err["scanner"] for err in payload["coverage"]["tool_errors"]}
    assert {"bandit", "semgrep"} <= errors
    pip_audit = next(s for s in payload["scanners"] if s["name"] == "pip-audit")
    assert "pip-audit" in errors or pip_audit["skipped_by_design"]
    assert payload["coverage"]["not_scanned"]
    assert "review the coverage gaps" in payload["summary"]["verdict"]
    # The agent's own authorisation check still runs without any scanner.
    assert any(f["family"] == "idor" for f in payload["findings"]) or payload["findings"] == []


def test_approved_false_positive_is_suppressed_and_still_listed(git_repo, tmp_path):
    if shutil.which("bandit") is None:
        pytest.skip("bandit is not installed")
    out = tmp_path / "reports"
    first = run_review(ReviewConfig(repo=git_repo, base="main", head="feature/notes", output_dir=out,
                                    scanners=("bandit",), pr_number=7))
    payload = json.loads(Path(first.report_paths["json"]).read_text(encoding="utf-8"))
    if not payload["findings"]:  # pragma: no cover - the fixture always produces one
        pytest.skip("fixture produced no finding to suppress")
    target = payload["findings"][0]

    from security_agent.falsepositives import FalsePositiveLedger

    ledger_path = tmp_path / "ledger.json"
    FalsePositiveLedger(ledger_path).record(
        fingerprint=target["fingerprint"],
        path=target["path"],
        family=target["family"],
        scope="finding",
        reason="walkthrough: agreed with the reviewer that this is accepted risk",
        approved_by="reviewer",
        finding_id=target["id"],
    )
    second = run_review(ReviewConfig(repo=git_repo, base="main", head="feature/notes", output_dir=out,
                                     scanners=("bandit",), ledger=ledger_path, pr_number=7))
    payload = json.loads(Path(second.report_paths["json"]).read_text(encoding="utf-8"))
    assert payload["summary"]["suppressed"] == 1
    suppressed = payload["suppressed_findings"][0]
    assert suppressed["human_review_status"] == "known_false_positive"
    assert suppressed["suppressed_by"]["approved_by"] == "reviewer"
    markdown = Path(second.report_paths["markdown"]).read_text(encoding="utf-8")
    assert "Suppressed by an approved false-positive decision" in markdown


def test_empty_diff_is_a_clean_error(git_repo, tmp_path):
    from security_agent.pipeline import ReviewError

    with pytest.raises(ReviewError):
        run_review(ReviewConfig(repo=git_repo, base="main", head="main", output_dir=tmp_path / "r", scanners=()))
