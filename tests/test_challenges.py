"""Part 2 regression checks using the CyberRange demo data."""

import pytest

from app import app, db, setup


@pytest.fixture
def player(tmp_path, monkeypatch):
    """Use a fresh database for each test and the seeded team 1 player."""
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "challenges.sqlite"))
    with app.app_context():
        setup()

    client = app.test_client()
    with client.session_transaction() as session:
        session.update(user_id=2, role="player")
    return client


def test_response_fields(player):
    """N-05: return only public fields for a published challenge."""
    response = player.get("/api/challenge/1")
    assert response.status_code == 200
    assert response.is_json
    data = response.get_json()
    assert set(data) == {"id", "title", "category", "description", "points"}
    assert data["id"] == 1


def test_visibility(player):
    """N-06: players see published challenges only, including direct views."""
    page = player.get("/competition/1")
    assert page.status_code == 200
    assert b"Cookie Crumbs" in page.data
    assert b"Team Spirit" not in page.data
    assert b"The Scorekeeper" not in page.data
    assert player.get("/challenge/1").status_code == 200
    assert player.get("/challenge/3").status_code == 404
    assert player.get("/api/challenge/3").status_code == 404


def test_one_award(player):
    """N-09: the first and repeated correct submissions yield one award."""
    for _ in range(2):
        response = player.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
        assert response.status_code == 302
        assert response.headers["Location"] == "/challenge/1"
        with app.app_context():
            result = db().execute(
                "SELECT COUNT(*), SUM(points_awarded) FROM solves "
                "WHERE team_id = ? AND challenge_id = ?",
                (1, 1),
            ).fetchone()
            assert tuple(result) == (1, 100)
