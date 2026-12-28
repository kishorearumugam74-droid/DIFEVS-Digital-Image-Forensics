"""Application configuration settings."""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
logger = logging.getLogger(__name__)


def _load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a .env file without extra dependencies."""
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        pass


_load_dotenv(BASE_DIR / ".env")


class Config:
    """Default configuration for the Digital Image Forensics web app."""

    BASE_DIR = BASE_DIR
    # Use DATA_DIR env var when set (e.g. /tmp/difevs_data or a mounted disk /var/data);
    # defaults to BASE_DIR / "instance" so local Windows paths stay completely unchanged.
    _data_dir_env = os.environ.get("DATA_DIR", "").strip()
    INSTANCE_DIR = Path(_data_dir_env) if _data_dir_env else (BASE_DIR / "instance")
    if not INSTANCE_DIR.is_absolute():
        INSTANCE_DIR = BASE_DIR / INSTANCE_DIR

    STORAGE_DIR = INSTANCE_DIR / "storage"
    UPLOAD_FOLDER = STORAGE_DIR / "uploads"
    OUTPUT_FOLDER = STORAGE_DIR / "outputs"
    COMPARE_FOLDER = STORAGE_DIR / "comparisons"

    _secret_env = os.environ.get("SECRET_KEY", "").strip()
    if not _secret_env and (
        os.environ.get("RENDER") or os.environ.get("FLASK_ENV") == "production"
    ):
        logger.warning(
            "SECRET_KEY environment variable is not set in production. "
            "Falling back to an ephemeral key — sessions and CSRF tokens will reset on restart."
        )
    SECRET_KEY = _secret_env or secrets.token_hex(32)

    DATABASE_PATH = Path(
        os.environ.get("DATABASE_PATH", str(INSTANCE_DIR / "forensics.db"))
    )
    if not DATABASE_PATH.is_absolute():
        DATABASE_PATH = BASE_DIR / DATABASE_PATH

    MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "12"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
    ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}
    ALLOWED_MIME_TYPES = {"image/jpeg", "image/png"}
    # Configurable pixel cap prevents out-of-memory errors on low-RAM hosts
    MAX_IMAGE_PIXELS = int(os.environ.get("MAX_IMAGE_PIXELS", "25000000"))
    MAX_VIS_DIM = int(os.environ.get("MAX_VIS_DIM", "1400"))

    # Forensic defaults
    ELA_QUALITY = 90
    ELA_SCALE_DEFAULT = 15

    # Session & cookie security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 8  # 8 hours

    # CSRF
    WTF_CSRF_TIME_LIMIT = 60 * 60 * 4


class TestConfig(Config):
    """Isolated configuration used by automated pytest runs."""

    TESTING = True
    WTF_CSRF_ENABLED = True
    SECRET_KEY = "test-secret-key-for-automated-suite-only"
