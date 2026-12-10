import os, tempfile
from app import app


def make_client(username, password):
    d = tempfile.mkdtemp()
    app.config.update(TESTING=True, SECRET_KEY="test-only-secret",
                      DATABASE=os.path.join(d, "test.sqlite"),
                      UPLOAD_FOLDER=os.path.join(d, "uploads"))
    os.makedirs(app.config["UPLOAD_FOLDER"])
    client = app.test_client()
    client.post("/login", data={"identity": username, "password": password})
    return client, d


def maya():
    return make_client("maya", "MayaPass!2026")


def sara():
    return make_client("sara", "SaraPass!2026")


def other_client(username, password):
    client = app.test_client()
    client.post("/login", data={"identity": username, "password": password})
    return client
