"""Task 3 regression tests for team access, challenges and profile roles."""
import pytest
from app import app


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "teams.sqlite"))
    with app.test_client() as c:
        yield c


def login(client, identity, password):
    return client.post(
        "/login",
        data={"identity": identity, "password": password},
        follow_redirects=True,
    )


# ---------------------------------------------------------------------------
# Finding 1 (High): IDOR on /team/<team_id> -- must require membership
# ---------------------------------------------------------------------------
def test_non_member_cannot_view_other_teams_roster(client):
    """omar (team 2 only) must be refused when reading team 1's roster."""
    login(client, "omar", "OmarPass!2026")

    resp = client.get("/team/1")  # omar is NOT a member of team 1

    assert resp.status_code == 403


def test_member_can_still_view_own_team_roster(client):
    """The fix must not break legitimate access to your own team."""
    login(client, "omar", "OmarPass!2026")

    resp = client.get("/team/2")  # omar's own team

    assert resp.status_code == 200
    assert b"omar" in resp.data


def test_admin_can_view_any_team_roster(client):
    """Admins retain oversight access to any team."""
    login(client, "admin", "AdminPass!2026")

    resp = client.get("/team/1")

    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# Finding 2 (Critical): IDOR on /api/team/<tid>/activity -- must require membership
# ---------------------------------------------------------------------------
def test_non_member_cannot_read_other_teams_flag_submissions(client):
    """A player must not be able to read another team's submission history."""
    login(client, "maya", "MayaPass!2026")
    client.post("/submit/1", data={"flag": "flag{not_the_real_one}"})
    client.get("/logout")

    login(client, "omar", "OmarPass!2026")
    resp = client.get("/api/team/1/activity")  # omar is not on team 1

    assert resp.status_code == 403


def test_member_can_read_own_teams_activity(client):
    login(client, "maya", "MayaPass!2026")
    client.post("/submit/1", data={"flag": "flag{not_the_real_one}"})

    resp = client.get("/api/team/1/activity")  # maya's own team

    assert resp.status_code == 200
    assert len(resp.get_json()) >= 1


# ---------------------------------------------------------------------------
# Finding 3 (High): /api/challenge/<cid> must not leak flag_hash or
# unpublished challenges to ordinary players
# ---------------------------------------------------------------------------
def test_api_challenge_never_returns_flag_hash(client):
    login(client, "omar", "OmarPass!2026")

    resp = client.get("/api/challenge/1")  # a published challenge

    assert resp.status_code == 200
    assert "flag_hash" not in resp.get_json()


def test_player_cannot_fetch_unpublished_challenge(client):
    login(client, "omar", "OmarPass!2026")

    resp = client.get("/api/challenge/3")  # "Team Spirit", is_published=0

    assert resp.status_code == 404


def test_author_can_still_fetch_unpublished_challenge(client):
    """Authors/admins still need to see unpublished content while building it."""
    login(client, "sara", "SaraPass!2026")

    resp = client.get("/api/challenge/3")

    assert resp.status_code == 200
    assert "flag_hash" not in resp.get_json()


# ---------------------------------------------------------------------------
# Finding 4 (Medium): /team/join must not allow joining a second team
# ---------------------------------------------------------------------------
def test_user_cannot_join_a_second_team(client):
    """omar (already captain of team 2) must be rejected when trying to
    also join team 1, and must remain on only his original team."""
    login(client, "omar", "OmarPass!2026")

    client.post(
        "/team/join",
        data={"team_id": 1, "invite_code": "NULL-2026"},
        follow_redirects=True,
    )

    resp = client.get("/api/me")
    user_id = resp.get_json()["id"]

    import sqlite3
    conn = sqlite3.connect(app.config["DATABASE"])
    rows = conn.execute(
        "SELECT team_id FROM members WHERE user_id=?", (user_id,)
    ).fetchall()
    conn.close()

    team_ids = {r[0] for r in rows}
    assert team_ids == {2}  # still only on his original team


# ---------------------------------------------------------------------------
# Finding 5 (Critical): /profile must not allow self-service role changes
# ---------------------------------------------------------------------------
def test_profile_cannot_self_escalate_role(client):
    """A plain player posting role=admin to their own profile must be a no-op."""
    login(client, "maya", "MayaPass!2026")

    before = client.get("/manage")
    assert before.status_code == 403

    client.post("/profile", data={"role": "admin", "email": "maya@cyberrange.local"})

    after = client.get("/manage")
    assert after.status_code == 403  # role change was ignored

    resp = client.get("/api/me")
    assert resp.get_json()["role"] == "player"
