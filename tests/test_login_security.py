from app import app, setup


def test_invalid_login(monkeypatch, tmp_path):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "test.sqlite"))

    with app.app_context():
        setup()

    client = app.test_client()

    response = client.post("/login", data={
        "identity": "unknown_user",
        "password": "incorrect-password"
    })

    assert response.status_code == 200
    assert b"Invalid credentials." in response.data

    with client.session_transaction() as session:
        assert "user_id" not in session
        
def test_login_handles_apostrophe(monkeypatch, tmp_path):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "test.sqlite"))

    with app.app_context():
        setup()

    client = app.test_client()

    response = client.post("/login", data={
        "identity": "O'Connor",
        "password": "incorrect-password"
    })

    assert response.status_code == 200
    assert b"Invalid credentials." in response.data