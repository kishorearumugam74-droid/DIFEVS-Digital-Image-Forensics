"""Unit tests for the real image forensics engine, validation, and PDF generator."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.forensic_engine import run_forensic_analysis
from app.pdf_report import generate_pdf_report
from app.utils import (
    FileValidationError,
    compute_sha256_bytes,
    safe_compare_hash,
    validate_image_upload,
)


def test_validation_accepts_real_jpeg_and_png(sample_images: dict[str, Path]):
    jpg_bytes = sample_images["authentic"].read_bytes()
    fmt, mime, w, h, mode = validate_image_upload(jpg_bytes, "evidence.jpg", 16 * 1024 * 1024)
    assert fmt == "JPEG"
    assert mime == "image/jpeg"
    assert w > 100 and h > 100
    assert mode == "RGB"

    png_bytes = sample_images["png"].read_bytes()
    fmt2, mime2, w2, h2, _ = validate_image_upload(png_bytes, "clean.png", 16 * 1024 * 1024)
    assert fmt2 == "PNG"
    assert mime2 == "image/png"
    assert w2 == 640 and h2 == 440


def test_validation_rejects_disguised_and_invalid_files():
    with pytest.raises(FileValidationError, match="Unsupported file extension"):
        validate_image_upload(b"MZfakeexe", "malware.exe", 1024 * 1024)

    with pytest.raises(FileValidationError, match="signature does not match"):
        validate_image_upload(b"MZfakeexe_disguised_as_jpg", "photo.jpg", 1024 * 1024)

    with pytest.raises(FileValidationError, match="empty"):
        validate_image_upload(b"", "empty.png", 1024 * 1024)

    with pytest.raises(FileValidationError, match="maximum allowed size"):
        validate_image_upload(b"\x89PNG\r\n\x1a\n" + b"0" * 2048, "big.png", 512)


def test_forensic_engine_detects_copymove_and_spliced_indicators(
    sample_images: dict[str, Path], tmp_path: Path
):
    out_dir = tmp_path / "out"

    # Authentic baseline
    auth_path = sample_images["authentic"]
    auth_res, auth_art = run_forensic_analysis(
        auth_path, auth_path.name, auth_path.stat().st_size, out_dir, "auth_case"
    )
    assert (out_dir / auth_art["ela"]).is_file()
    assert (out_dir / auth_art["heatmap"]).is_file()
    assert (out_dir / auth_art["copymove"]).is_file()
    assert auth_res.copymove_clusters == 0
    assert auth_res.indicator_score < 35

    # Copy-move forged image should trigger consistent ORB cluster(s)
    cm_path = sample_images["copymove"]
    cm_res, _ = run_forensic_analysis(
        cm_path, cm_path.name, cm_path.stat().st_size, out_dir, "cm_case"
    )
    assert cm_res.copymove_clusters >= 1
    assert cm_res.copymove_matches >= 7
    assert cm_res.indicator_score > auth_res.indicator_score

    # Spliced & Photoshop-tagged JPEG should show ELA anomaly + software + timestamp mismatch
    sp_path = sample_images["spliced"]
    sp_res, _ = run_forensic_analysis(
        sp_path, sp_path.name, sp_path.stat().st_size, out_dir, "sp_case"
    )
    assert "Adobe Photoshop" in sp_res.metadata["software_detected"]
    assert sp_res.ela_block_ratio > auth_res.ela_block_ratio
    assert any("timestamp mismatch" in f["title"].lower() for f in sp_res.findings)
    assert sp_res.is_suspicious is True


def _extract_pdf_streams_text(pdf_bytes: bytes) -> str:
    """Decode ASCII85/FlateDecode streams inside a ReportLab PDF using stdlib only."""
    import base64
    import re
    import zlib

    chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", pdf_bytes, re.DOTALL):
        raw_stream = match.group(1).strip()
        if raw_stream.endswith(b"~>"):
            try:
                raw_stream = base64.a85decode(raw_stream, adobe=True)
            except Exception:
                pass
        try:
            decoded = zlib.decompress(raw_stream).decode("latin-1", errors="ignore")
            chunks.append(decoded)
        except zlib.error:
            chunks.append(raw_stream.decode("latin-1", errors="ignore"))
    return "\n".join(chunks)


def test_sha256_and_pdf_report_generation(sample_images: dict[str, Path], tmp_path: Path):
    sp_path = sample_images["spliced"]
    raw = sp_path.read_bytes()
    digest = compute_sha256_bytes(raw)
    tampered_digest = "a" * 64
    assert len(digest) == 64
    assert safe_compare_hash(digest, digest.upper()) is True
    assert safe_compare_hash(digest, "0" * 64) is False

    upload_dir = tmp_path / "uploads"
    output_dir = tmp_path / "outputs"
    upload_dir.mkdir()
    stored = upload_dir / "evidence.jpg"
    stored.write_bytes(raw)

    result, artifacts = run_forensic_analysis(
        stored, sp_path.name, len(raw), output_dir, "pdf_case"
    )

    analysis_dict = {
        "case_ref": "DIF-TEST-0001",
        "created_at": "2026-12-23T10:00:00+00:00",
        "original_filename": sp_path.name,
        "stored_filename": stored.name,
        "ela_filename": artifacts["ela"],
        "heatmap_filename": artifacts["heatmap"],
        "copymove_filename": artifacts["copymove"],
        "sha256_hash": digest,
        "hash_match_status": "matched",
        "file_size_bytes": len(raw),
        "image_format": result.image_format,
        "mime_type": "image/jpeg",
        "width": result.width,
        "height": result.height,
        "color_mode": result.color_mode,
        "indicator_score": result.indicator_score,
        "risk_level": result.risk_level,
        "verdict": result.verdict,
        "ela_mean": result.ela_mean,
        "ela_std": result.ela_std,
        "ela_max": result.ela_max,
        "ela_p99": result.ela_p99,
        "ela_block_ratio": result.ela_block_ratio,
        "copymove_matches": result.copymove_matches,
        "copymove_clusters": result.copymove_clusters,
        "summary_notes": result.summary_notes,
        "metadata": result.metadata,
        "findings": result.findings,
        "indicators": result.indicators,
        "analysis_stats": result.stats,
    }

    # 1. MATCH scenario: green styling (#ECFDF5 -> ~0.9255 0.9922 0.9608), hashes, date/time, audit history
    match_history = [
        {
            "method": "file_compare",
            "submitted_hash": digest,
            "stored_hash": digest,
            "is_match": 1,
            "notes": "File: exact_copy.jpg",
            "username": "senior_examiner",
            "created_at": "2026-12-23T12:15:30+00:00",
        },
        {
            "method": "hash_compare",
            "submitted_hash": tampered_digest,
            "stored_hash": digest,
            "is_match": 0,
            "notes": "Submitted SHA-256 digest",
            "username": "senior_examiner",
            "created_at": "2026-12-23T11:05:10+00:00",
        },
    ]
    pdf_match = generate_pdf_report(
        analysis=analysis_dict,
        analyst_name="Senior Examiner",
        upload_folder=upload_dir,
        output_folder=output_dir,
        disk_integrity_ok=True,
        latest_verification=match_history[0],
        verifications=match_history,
    )
    assert pdf_match.startswith(b"%PDF-")
    assert len(pdf_match) > 5000
    match_text = _extract_pdf_streams_text(pdf_match)
    assert "DIF-TEST-0001" in match_text
    assert "MATCH \\(VERIFIED\\)" in match_text
    assert "2026-12-23 12:15:30 UTC" in match_text
    assert "2026-12-23" in match_text and "11:05:10 UTC" in match_text
    assert "Verification Audit History" in match_text
    assert digest in match_text
    assert "MISMATCH" in match_text  # historical entry preserved in audit table
    # Green header/background RGB colors (#059669 / #ECFDF5) in PDF content stream
    assert ".92549 .992157 .960784 rg" in match_text
    assert ".019608 .588235 .411765 rg" in match_text

    # 2. MISMATCH scenario: red styling (#FEF2F2 / #DC2626), tampered candidate hash, timestamp
    mismatch_history = [match_history[1]]
    pdf_mismatch = generate_pdf_report(
        analysis=analysis_dict,
        analyst_name="Senior Examiner",
        upload_folder=upload_dir,
        output_folder=output_dir,
        disk_integrity_ok=True,
        latest_verification=mismatch_history[0],
        verifications=mismatch_history,
    )
    assert pdf_mismatch.startswith(b"%PDF-")
    mismatch_text = _extract_pdf_streams_text(pdf_mismatch)
    assert "MISMATCH \\(INTEGRITY ALERT\\)" in mismatch_text
    assert "2026-12-23 11:05:10 UTC" in mismatch_text
    assert digest in mismatch_text
    assert tampered_digest in mismatch_text
    # Red header/background RGB colors (#DC2626 / #FEF2F2) in PDF content stream
    assert ".996078 .94902 .94902 rg" in mismatch_text
    assert ".862745 .14902 .14902 rg" in mismatch_text
    assert "MATCH \\(VERIFIED\\)" not in mismatch_text
