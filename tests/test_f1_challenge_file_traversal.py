"""Regression tests for SEC-P4-01: path traversal / unauthorised file access in /challenge-file.

Run with:  python -m pytest -v
"""
import os
import sqlite3

import pytest

from tests.helpers import maya, sara


def add_challenge_with_file(d, name, content, published):
    """Create a file in the uploads folder and a challenge row that references it."""
    with open(os.path.join(d, "uploads", name), "wb") as fh:
        fh.write(content)
    conn = sqlite3.connect(os.path.join(d, "test.sqlite"))
    conn.execute(
        "INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,file_name,is_published)"
        " VALUES(1,'T','Forensics','d',10,'x','h',?,?)",
        (name, int(published)),
    )
    conn.commit()
    conn.close()


@pytest.mark.parametrize("url", [
    "/challenge-file/../secret.txt",
    "/challenge-file/..%2fsecret.txt",
    "/challenge-file/%2e%2e/secret.txt",
    "/challenge-file/sub/../../secret.txt",
])
def test_traversal_cannot_read_files_outside_uploads(url):
    c, d = maya()
    with open(os.path.join(d, "secret.txt"), "w") as fh:
        fh.write("TOP-SECRET")
    r = c.get(url)
    assert b"TOP-SECRET" not in r.data
    assert r.status_code in (400, 403, 404)


def test_unregistered_file_in_uploads_is_not_downloadable():
    c, d = maya()
    with open(os.path.join(d, "uploads", "orphan.txt"), "w") as fh:
        fh.write("orphan")
    assert c.get("/challenge-file/orphan.txt").status_code == 404


def test_file_of_unpublished_challenge_is_hidden_from_players():
    c, d = maya()
    add_challenge_with_file(d, "draft.txt", b"DRAFT-FLAG-MATERIAL", published=False)
    r = c.get("/challenge-file/draft.txt")
    assert r.status_code == 404
    assert b"DRAFT-FLAG-MATERIAL" not in r.data


def test_author_can_download_unpublished_challenge_file():
    s, d = sara()
    add_challenge_with_file(d, "draft2.txt", b"AUTHOR-OK", published=False)
    r = s.get("/challenge-file/draft2.txt")
    assert r.status_code == 200
    assert r.data == b"AUTHOR-OK"


def test_player_can_download_published_challenge_file():
    c, d = maya()
    add_challenge_with_file(d, "evidence.txt", b"PUBLIC-EVIDENCE", published=True)
    r = c.get("/challenge-file/evidence.txt")
    assert r.status_code == 200
    assert r.data == b"PUBLIC-EVIDENCE"


def test_anonymous_user_is_redirected_to_login():
    from app import app
    c, d = maya()
    anon = app.test_client()
    r = anon.get("/challenge-file/evidence.txt")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
