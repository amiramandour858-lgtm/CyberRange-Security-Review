from app import app


def test_weak_password_rejected():
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret"
    )

    client = app.test_client()

    response = client.post("/register", data={
        "username": "regressionuser",
        "email": "regression@example.com",
        "password": "12345678"
    }, follow_redirects=True)

    assert b"Username or password does not meet requirements." in response.data

    with client.session_transaction() as session:
        assert "user_id" not in session