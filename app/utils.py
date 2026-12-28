"""Security, file validation, hashing, and formatting utilities."""

from __future__ import annotations

import hashlib
import hmac
import io
import re
import warnings
from pathlib import Path
from typing import Tuple

from PIL import Image, UnidentifiedImageError
from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}
JPEG_MAGIC = b"\xff\xd8\xff"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class FileValidationError(ValueError):
    """Raised when an uploaded image fails security or format validation."""


def compute_sha256_bytes(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 hash of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(path: Path) -> str:
    """Stream-hash a file on disk using SHA-256."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_compare_hash(hash_a: str, hash_b: str) -> bool:
    """Constant-time comparison for hexadecimal SHA-256 digests."""
    return hmac.compare_digest(hash_a.strip().lower(), hash_b.strip().lower())


def is_valid_sha256(value: str) -> bool:
    """Return True if value is a valid 64-character hexadecimal SHA-256 string."""
    return bool(value and SHA256_RE.match(value.strip()))


def clean_display_filename(filename: str) -> str:
    """Sanitize an uploaded filename for safe UI display while preserving readability."""
    if not filename:
        return "evidence_image"
    base = Path(filename).name
    cleaned = secure_filename(base)
    return cleaned or "evidence_image"


def extract_extension(filename: str) -> str:
    """Return lowercase extension without dot."""
    return Path(filename).suffix.lower().lstrip(".")


def detect_magic_format(data: bytes) -> str | None:
    """Detect JPEG or PNG format from magic bytes."""
    if data.startswith(JPEG_MAGIC):
        return "JPEG"
    if data.startswith(PNG_MAGIC):
        return "PNG"
    return None


def validate_image_upload(
    raw_bytes: bytes,
    filename: str,
    max_bytes: int,
    max_pixels: int = 40_000_000,
) -> Tuple[str, str, int, int, str]:
    """Validate uploaded image bytes thoroughly before saving.

    Returns:
        Tuple of (image_format, mime_type, width, height, color_mode)
    """
    if not filename:
        raise FileValidationError("No file selected. Please choose a JPG, JPEG, or PNG image.")

    ext = extract_extension(filename)
    if ext not in ALLOWED_EXTENSIONS:
        raise FileValidationError(
            "Unsupported file extension. Only JPG, JPEG, and PNG images are permitted."
        )

    if not raw_bytes:
        raise FileValidationError("Uploaded file is empty (0 bytes).")

    if len(raw_bytes) > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise FileValidationError(
            f"File exceeds the maximum allowed size of {limit_mb:.0f} MB."
        )

    magic_fmt = detect_magic_format(raw_bytes)
    if magic_fmt not in ("JPEG", "PNG"):
        raise FileValidationError(
            "File signature does not match a valid JPEG or PNG image. "
            "Disguised or corrupted files are rejected."
        )

    # Guard against decompression bombs & oversized images before full pixel decoding
    Image.MAX_IMAGE_PIXELS = max_pixels
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw_bytes)) as img:
                header_w, header_h = img.size
                if header_w * header_h > max_pixels:
                    max_mp = max_pixels / 1_000_000
                    raise FileValidationError(
                        f"Image resolution ({header_w}×{header_h} px) exceeds the safe server limit "
                        f"of {max_mp:.0f} MP. Please resize a copy or upload a smaller image."
                    )
                img.verify()
            with Image.open(io.BytesIO(raw_bytes)) as img:
                img.load()
                fmt = (img.format or magic_fmt).upper()
                if fmt not in ("JPEG", "PNG"):
                    raise FileValidationError(f"Unsupported decoded image format: {fmt}.")
                width, height = img.size
                color_mode = img.mode
    except FileValidationError:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        max_mp = max_pixels / 1_000_000
        raise FileValidationError(
            f"Image dimensions exceed safe memory limits ({max_mp:.0f} MP max — potential decompression bomb)."
        ) from exc
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        raise FileValidationError(
            "Image data is corrupted or cannot be decoded safely."
        ) from exc

    if width < 16 or height < 16:
        raise FileValidationError("Image is too small for forensic analysis (minimum 16×16 pixels).")

    mime_type = "image/jpeg" if fmt == "JPEG" else "image/png"
    return fmt, mime_type, width, height, color_mode


def format_bytes(num_bytes: int | float) -> str:
    """Format byte size into a concise human-readable string."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{size:.1f} GB"


def format_timestamp(iso_str: str | None) -> str:
    """Format ISO-8601 UTC timestamp for display."""
    if not iso_str:
        return "—"
    return iso_str.replace("T", " ").replace("+00:00", " UTC")


def is_safe_redirect_url(target: str | None) -> bool:
    """Prevent open-redirect vulnerabilities by accepting only local relative paths."""
    if not target:
        return False
    target = target.strip()
    return target.startswith("/") and not target.startswith("//") and "\\" not in target


def validate_password_strength(password: str) -> str | None:
    """Return an error message if password does not meet minimum policy, else None."""
    if not password or len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Za-z]", password):
        return "Password must contain at least one letter."
    if not re.search(r"\d", password):
        return "Password must contain at least one number."
    return None
