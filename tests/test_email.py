from app import app


def test_invalid_email_rejected():
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret"
    )

    client = app.test_client()

    response = client.post("/register", data={
        "username": "emailtest",
        "email": "abc",
        "password": "CyberRange!2026Test"
    }, follow_redirects=True)

    assert b"Invalid email address." in response.data

    with client.session_transaction() as session:
        assert "user_id" not in session
        
def test_invalid_profile_email_rejected(monkeypatch):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")

    client = app.test_client()

    with client.session_transaction() as session:
        session["user_id"] = 1

    response = client.post("/profile", data={
        "email": "abc"
    }, follow_redirects=False)

    assert response.status_code == 302
    assert response.headers["Location"] == "/profile"

    with client.session_transaction() as session:
        assert ("message", "Invalid email address.") in session.get("_flashes", [])