"""Shared pytest fixtures for isolated testing of the Digital Image Forensics app."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app
from app.config import TestConfig
from scripts.generate_samples import generate_all


def extract_csrf(html_bytes: bytes) -> str:
    """Extract Flask-WTF CSRF token from rendered HTML form."""
    text = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
    assert match, "CSRF token not found in HTML response"
    return match.group(1)


@pytest.fixture()
def app(tmp_path: Path):
    """Create a fresh Flask app backed by a temporary SQLite DB and storage directories."""

    class LocalTestConfig(TestConfig):
        INSTANCE_DIR = tmp_path / "instance"
        STORAGE_DIR = INSTANCE_DIR / "storage"
        UPLOAD_FOLDER = STORAGE_DIR / "uploads"
        OUTPUT_FOLDER = STORAGE_DIR / "outputs"
        DATABASE_PATH = INSTANCE_DIR / "test_forensics.db"

    flask_app = create_app(LocalTestConfig)
    yield flask_app


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()


@pytest.fixture()
def sample_images(tmp_path_factory) -> dict[str, Path]:
    """Generate sample images once per test session in a temp folder."""
    sample_dir = tmp_path_factory.mktemp("samples")
    return generate_all(sample_dir)


def register_user(client, username: str, email: str, password: str, full_name: str = ""):
    """Register a user through the real registration route with CSRF."""
    get_resp = client.get("/register")
    token = extract_csrf(get_resp.data)
    return client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": username,
            "full_name": full_name or username,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=True,
    )


def login_user(client, identifier: str, password: str):
    """Sign in a user through the real login route with CSRF."""
    get_resp = client.get("/login")
    token = extract_csrf(get_resp.data)
    return client.post(
        "/login",
        data={
            "csrf_token": token,
            "identifier": identifier,
            "password": password,
        },
        follow_redirects=True,
    )


@pytest.fixture()
def admin_client(app):
    """Test client authenticated as the first registered user (admin)."""
    c = app.test_client()
    register_user(c, "adminuser", "admin@test.local", "StrongPass1", "Admin One")
    login_user(c, "adminuser", "StrongPass1")
    return c


@pytest.fixture()
def analyst_client(app, admin_client):
    """Test client authenticated as a second regular analyst user."""
    _ = admin_client  # ensure adminuser registered first
    c = app.test_client()
    register_user(c, "analystone", "analyst@test.local", "AnalystPass2", "Analyst One")
    login_user(c, "analystone", "AnalystPass2")
    return c
