import pytest

from app import app


@pytest.fixture
def client(tmp_path):
    app.config.update(TESTING=True, SECRET_KEY='test-only-secret',
                      DATABASE=str(tmp_path / 'cyberrange.sqlite'))
    with app.test_client() as c:
        yield c


def login(client, username, password):
    return client.post('/login', data={'identity': username, 'password': password})


def test_team_activity_rejects_non_member(client):
    login(client, 'maya', 'MayaPass!2026')
    response = client.get('/api/team/2/activity')
    assert response.status_code == 403


def test_team_activity_does_not_return_submitted_flags(client):
    login(client, 'maya', 'MayaPass!2026')
    client.post('/submit/1', data={'flag': 'not-the-flag'})
    response = client.get('/api/team/1/activity')
    assert response.status_code == 200
    rows = response.get_json()
    assert len(rows) == 1
    assert 'submitted_flag' not in rows[0]
