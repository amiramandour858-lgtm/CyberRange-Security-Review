"""Regression tests for SEC-P4-02: SQL injection and unpublished-challenge disclosure in /search."""
from tests.helpers import maya, sara

UNION = "zzz' UNION SELECT id,password_hash,username,0 FROM users--"


def test_union_injection_does_not_leak_password_hashes():
    c, d = maya()
    r = c.get("/search", query_string={"q": UNION})
    text = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "scrypt" not in text and "pbkdf2" not in text
    assert "admin" not in text.split("<ul>")[-1]


def test_boolean_injection_does_not_return_every_challenge():
    c, d = maya()
    text = c.get("/search", query_string={"q": "nomatch' OR '1'='1"}).get_data(as_text=True)
    assert "/challenge/" not in text


def test_single_quote_in_query_does_not_crash():
    c, d = maya()
    r = c.get("/search", query_string={"q": "O'Brien"})
    assert r.status_code == 200


def test_player_does_not_see_unpublished_challenges():
    c, d = maya()
    text = c.get("/search?q=Web").get_data(as_text=True)
    assert "/challenge/1" in text          # published, category Web
    assert "/challenge/3" not in text      # "Team Spirit" is unpublished


def test_author_can_search_unpublished_challenges():
    s, d = sara()
    text = s.get("/search?q=Web").get_data(as_text=True)
    assert "/challenge/3" in text


def test_normal_search_still_works():
    c, d = maya()
    text = c.get("/search?q=Cookie").get_data(as_text=True)
    assert "Cookie Crumbs" in text
