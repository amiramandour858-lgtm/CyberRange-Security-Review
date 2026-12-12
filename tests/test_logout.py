from app import app


def test_logout_clears_session(monkeypatch):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")

    client = app.test_client()

    with client.session_transaction() as session:
        session["user_id"] = 1
        session["role"] = "player"

    response = client.get("/logout")

    assert response.status_code == 302
    assert response.headers["Location"] == "/login"

    with client.session_transaction() as session:
        assert len(session) == 0