"""Authentication, password hashing, and access control tests."""

from __future__ import annotations

from app.db import get_db
from tests.conftest import extract_csrf, login_user, register_user


def test_first_user_becomes_admin_and_second_is_analyst(app, client):
    resp1 = register_user(client, "firstadmin", "first@test.local", "SecurePass1")
    assert resp1.status_code == 200
    assert b"Administrator" in resp1.data

    resp2 = register_user(client, "seconduser", "second@test.local", "SecurePass2")
    assert resp2.status_code == 200
    assert b"Account created successfully" in resp2.data

    with app.app_context():
        db = get_db()
        rows = {r["username"]: r for r in db.execute("SELECT * FROM users").fetchall()}
        assert rows["firstadmin"]["role"] == "admin"
        assert rows["seconduser"]["role"] == "analyst"
        # Passwords must be securely hashed, never stored in plaintext
        assert rows["firstadmin"]["password_hash"] != "SecurePass1"
        assert len(rows["firstadmin"]["password_hash"]) > 40


def test_rejects_weak_password_and_duplicate_email(client):
    resp_weak = register_user(client, "weakuser", "weak@test.local", "short")
    assert resp_weak.status_code == 400
    assert b"at least 8 characters" in resp_weak.data

    register_user(client, "validuser", "dup@test.local", "ValidPass1")
    resp_dup = register_user(client, "otheruser", "dup@test.local", "ValidPass2")
    assert resp_dup.status_code == 400
    assert b"already exists" in resp_dup.data


def test_login_logout_and_protected_redirect(client):
    # Unauthenticated request redirects to login
    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 302
    assert "/login" in dash_resp.headers["Location"]

    register_user(client, "alice", "alice@test.local", "AlicePass1")
    bad_login = login_user(client, "alice", "WrongPass9")
    assert bad_login.status_code == 401
    assert b"Invalid username/email or password" in bad_login.data

    good_login = login_user(client, "alice@test.local", "AlicePass1")
    assert good_login.status_code == 200
    assert b"Forensic Operations Dashboard" in good_login.data

    # Logout via POST + CSRF
    dash_html = client.get("/dashboard").data
    token = extract_csrf(dash_html)
    out_resp = client.post("/logout", data={"csrf_token": token}, follow_redirects=True)
    assert out_resp.status_code == 200
    assert b"signed out securely" in out_resp.data

    # Dashboard blocked again
    assert client.get("/dashboard").status_code == 302


def test_open_redirect_protection_on_login(client):
    register_user(client, "bob", "bob@test.local", "BobPass123")
    token = extract_csrf(client.get("/login").data)
    resp = client.post(
        "/login",
        data={
            "csrf_token": token,
            "identifier": "bob",
            "password": "BobPass123",
            "next": "https://evil.example/phish",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/dashboard")


def test_analyst_cannot_access_admin_console(analyst_client):
    resp = analyst_client.get("/admin")
    assert resp.status_code == 403
