"""Focused end-to-end tests for the KOLLIVO MVP foundation."""
import re

import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.security import hash_password, verify_password


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.sqlite3")
    with TestClient(app, follow_redirects=False) as test_client:
        yield test_client


def csrf(client, path):
    response = client.get(path)
    assert response.status_code == 200
    match = re.search(r'name="csrf" value="([^"]+)"', response.text)
    assert match, f"No CSRF token found on {path}"
    return match.group(1)


def register(client, name, email, password):
    return client.post("/register", data={
        "name": name, "email": email, "password": password,
        "csrf": csrf(client, "/register"),
    })


def login(client, email, password):
    return client.post("/login", data={
        "email": email, "password": password,
        "csrf": csrf(client, "/login"),
    })


def test_password_hashing_is_salted_and_verified():
    first = hash_password("a-strong-test-password")
    second = hash_password("a-strong-test-password")
    assert first != second
    assert verify_password("a-strong-test-password", first)
    assert not verify_password("wrong-password", first)
    assert not verify_password("anything", "not-a-valid-hash")


def test_main_user_project_and_authorization_flow(client):
    for path in ("/", "/projects", "/people", "/register", "/login"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["x-content-type-options"] == "nosniff"

    forged = client.post("/register", data={
        "name": "Alice", "email": "alice@example.com",
        "password": "password123", "csrf": "invalid",
    })
    assert forged.status_code == 403

    assert register(client, "Alice", "Alice@Example.com", "password123").status_code == 303
    with TestClient(app, follow_redirects=False) as other_client:
        duplicate = register(other_client, "Alice 2", "alice@example.com", "password123")
        assert duplicate.status_code == 400
    profile_update = client.post("/profile", data={
        "bio": "I build products", "skills": "Python, product design",
        "csrf": csrf(client, "/profile"),
    })
    assert profile_update.status_code == 303
    assert "I build products" in client.get("/profile").text

    project = client.post("/projects/new", data={
        "title": "Build a global platform",
        "description": "We need a designer and developer to build a useful global collaboration platform.",
        "category": "digital", "collaboration_type": "open", "budget": "",
        "csrf": csrf(client, "/projects/new"),
    })
    assert project.status_code == 303
    assert "Build a global platform" in client.get("/projects").text
    assert client.get("/projects/9999").status_code == 404

    assert client.post("/logout", data={"csrf": csrf(client, "/profile")}).status_code == 303
    assert register(client, "Bob", "bob@example.com", "password456").status_code == 303
    join_data = {"message": "I can help with the project", "csrf": csrf(client, "/projects/1")}
    assert client.post("/projects/1/join", data=join_data).status_code == 303
    assert client.post("/projects/1/join", data=join_data).status_code == 303

    assert client.post("/logout", data={"csrf": csrf(client, "/profile")}).status_code == 303
    assert login(client, "alice@example.com", "password123").status_code == 303
    assert "Bob" in client.get("/projects/1").text
    accepted = client.post("/requests/1/accept", data={"csrf": csrf(client, "/projects/1")})
    assert accepted.status_code == 303

    assert client.post("/logout", data={"csrf": csrf(client, "/profile")}).status_code == 303
    assert login(client, "bob@example.com", "password456").status_code == 303
    forbidden = client.post("/requests/1/decline", data={"csrf": csrf(client, "/projects/1")})
    assert forbidden.status_code == 404


def test_login_failure_language_and_safe_redirect(client):
    assert register(client, "Carol", "carol@example.com", "password789").status_code == 303
    client.post("/logout", data={"csrf": csrf(client, "/profile")})
    bad_login = login(client, "carol@example.com", "incorrect-password")
    assert bad_login.status_code == 400

    external = client.get("/language/ar", headers={"referer": "https://evil.example/phishing"})
    assert external.status_code == 303
    assert external.headers["location"] == "/"
    assert 'dir="rtl"' in client.get("/").text

    local = client.get("/language/en", headers={"referer": "http://testserver/projects?q=design"})
    assert local.headers["location"] == "/projects?q=design"
    assert 'dir="ltr"' in client.get("/").text


def test_database_connections_are_closed_after_use(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "connection.sqlite3")
    with db.get_conn() as connection:
        connection.execute("CREATE TABLE connection_check (id INTEGER PRIMARY KEY)")
    with pytest.raises(Exception):
        connection.execute("SELECT 1")


def test_login_rate_limit_is_enforced(client):
    for _ in range(10):
        response = client.post("/login", data={
            "email": "missing@example.com",
            "password": "incorrect-password",
            "csrf": csrf(client, "/login"),
        })
        assert response.status_code == 400
    blocked = client.post("/login", data={
        "email": "missing@example.com",
        "password": "incorrect-password",
        "csrf": csrf(client, "/login"),
    })
    assert blocked.status_code == 429


def test_postgres_adapter_translates_qmark_placeholders():
    class FakeConnection:
        def __init__(self):
            self.call = None

        def execute(self, sql, params):
            self.call = (sql, params)
            return "cursor"

    raw = FakeConnection()
    adapter = db.ConnectionAdapter(raw, postgres=True)
    params = ("alice@example.com", 7)
    assert adapter.execute("SELECT * FROM users WHERE email=? AND id=?", params) == "cursor"
    assert raw.call == ("SELECT * FROM users WHERE email=%s AND id=%s", params)


def test_sqlite_adapter_preserves_qmark_placeholders():
    class FakeConnection:
        def __init__(self):
            self.call = None

        def execute(self, sql, params):
            self.call = (sql, params)
            return "cursor"

    raw = FakeConnection()
    adapter = db.ConnectionAdapter(raw)
    params = ("alice@example.com",)
    adapter.execute("SELECT * FROM users WHERE email=?", params)
    assert raw.call == ("SELECT * FROM users WHERE email=?", params)
