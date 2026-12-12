from app import app, setup, db


def test_profile_preserves_role(monkeypatch, tmp_path):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")
    monkeypatch.setitem(
        app.config, "DATABASE", str(tmp_path / "test.sqlite")
    )

    with app.app_context():
        setup()
        user = db().execute(
            "SELECT id, role FROM users WHERE username=?",
            ("maya",)
        ).fetchone()

        user_id = user["id"]
        original_role = user["role"]

    client = app.test_client()

    with client.session_transaction() as session:
        session["user_id"] = user_id

    response = client.post("/profile", data={
        "email": "maya.updated@example.com",
        "role": "ignored-test-value"
    })

    assert response.status_code == 302

    with app.app_context():
        user = db().execute(
            "SELECT email, role FROM users WHERE id=?",
            (user_id,)
        ).fetchone()

        assert user["role"] == original_role
        assert user["email"] == "maya.updated@example.com"
