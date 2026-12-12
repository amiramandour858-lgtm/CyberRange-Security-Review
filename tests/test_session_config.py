import os
import subprocess
import sys


def test_missing_secret_key():
    env = os.environ.copy()
    env.pop("SECRET_KEY", None)

    result = subprocess.run(
        [sys.executable, "-c", "import app"],
        env=env,
        capture_output=True,
        text=True
    )

    assert result.returncode != 0
    assert "SECRET_KEY" in result.stderr


def test_configured_secret_key():
    env = os.environ.copy()
    env["SECRET_KEY"] = "test-only-secret"

    result = subprocess.run(
        [sys.executable, "-c",
         "from app import app; assert app.config['SECRET_KEY'] == 'test-only-secret'"],
        env=env,
        capture_output=True,
        text=True
    )

    assert result.returncode == 0