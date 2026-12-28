"""End-to-end route tests covering upload, reports, PDF, verification, history, and admin."""

from __future__ import annotations

import io
import re
from pathlib import Path

from app.utils import compute_sha256_bytes
from tests.conftest import extract_csrf


def _upload_image(client, img_path: Path, expected_hash: str = ""):
    """Helper to submit an image via /analyze with CSRF."""
    token = extract_csrf(client.get("/analyze").data)
    raw = img_path.read_bytes()
    return client.post(
        "/analyze",
        data={
            "csrf_token": token,
            "evidence_image": (io.BytesIO(raw), img_path.name),
            "expected_hash": expected_hash,
            "ela_quality": "90",
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )


def test_full_upload_report_pdf_media_and_verify_flow(admin_client, sample_images: dict[str, Path]):
    sp_path = sample_images["spliced"]
    expected_digest = compute_sha256_bytes(sp_path.read_bytes())

    # Upload with matching expected SHA-256
    resp = _upload_image(admin_client, sp_path, expected_hash=expected_digest)
    assert resp.status_code == 302
    report_url = resp.headers["Location"]
    match = re.search(r"/report/(\d+)$", report_url)
    assert match, f"Expected report redirect, got {report_url}"
    analysis_id = int(match.group(1))

    # Report renders all real forensic details
    report_resp = admin_client.get(report_url)
    assert report_resp.status_code == 200
    assert expected_digest.encode() in report_resp.data
    assert b"Adobe Photoshop" in report_resp.data
    assert b"Matched Expected" in report_resp.data
    assert b"Storage Hash Verified" in report_resp.data

    # All 4 protected visualization media endpoints return valid image bytes
    for kind in ("original", "ela", "heatmap", "copymove"):
        m_resp = admin_client.get(f"/media/{analysis_id}/{kind}")
        assert m_resp.status_code == 200
        assert m_resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert len(m_resp.data) > 500

    # Downloadable PDF report
    pdf_resp = admin_client.get(f"/report/{analysis_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF-")

    # Evidence verification: matching file
    v_token = extract_csrf(admin_client.get("/verify").data)
    ok_verify = admin_client.post(
        "/verify",
        data={
            "csrf_token": v_token,
            "analysis_id": str(analysis_id),
            "verify_mode": "file",
            "candidate_file": (io.BytesIO(sp_path.read_bytes()), "candidate.jpg"),
        },
        content_type="multipart/form-data",
    )
    assert ok_verify.status_code == 200
    assert b"INTEGRITY VERIFIED" in ok_verify.data

    # Evidence verification: tampered single byte -> mismatch (now the LATEST record)
    tampered = bytearray(sp_path.read_bytes())
    tampered[-1] ^= 0xFF
    tampered_bytes = bytes(tampered)
    tampered_digest = compute_sha256_bytes(tampered_bytes)
    bad_verify = admin_client.post(
        "/verify",
        data={
            "csrf_token": v_token,
            "analysis_id": str(analysis_id),
            "verify_mode": "file",
            "candidate_file": (io.BytesIO(tampered_bytes), "tampered.jpg"),
        },
        content_type="multipart/form-data",
    )
    assert bad_verify.status_code == 200
    assert b"HASH MISMATCH" in bad_verify.data

    # Open Full Report must reflect the LATEST MISMATCH verification (red section + candidate hash)
    mismatch_report_resp = admin_client.get(report_url)
    assert mismatch_report_resp.status_code == 200
    assert b"Latest Evidence Integrity Verification" in mismatch_report_resp.data
    assert b"alert-cyber-danger" in mismatch_report_resp.data
    assert tampered_digest.encode() in mismatch_report_resp.data
    assert b"Verification Audit History" in mismatch_report_resp.data

    # Download PDF Report must also reflect the LATEST MISMATCH result
    from tests.test_forensics import _extract_pdf_streams_text
    pdf_mismatch_resp = admin_client.get(f"/report/{analysis_id}/pdf")
    assert pdf_mismatch_resp.status_code == 200
    pdf_mismatch_text = _extract_pdf_streams_text(pdf_mismatch_resp.data)
    assert "MISMATCH \\(INTEGRITY ALERT\\)" in pdf_mismatch_text
    assert expected_digest in pdf_mismatch_text
    assert tampered_digest in pdf_mismatch_text
    assert "Verification Audit History" in pdf_mismatch_text

    # Evidence verification: paste valid hash (now MATCH becomes the LATEST record)
    hash_verify = admin_client.post(
        "/verify",
        data={
            "csrf_token": v_token,
            "analysis_id": str(analysis_id),
            "verify_mode": "hash",
            "candidate_hash": expected_digest,
        },
    )
    assert hash_verify.status_code == 200
    assert b"INTEGRITY VERIFIED" in hash_verify.data

    # Open Full Report must now reflect the LATEST MATCH verification (green section)
    match_report_resp = admin_client.get(report_url)
    assert match_report_resp.status_code == 200
    assert b"alert-cyber-success" in match_report_resp.data
    assert expected_digest.encode() in match_report_resp.data
    assert tampered_digest.encode() in match_report_resp.data  # kept in audit history

    # Download PDF Report must now reflect the LATEST MATCH result while retaining history
    pdf_match_resp = admin_client.get(f"/report/{analysis_id}/pdf")
    assert pdf_match_resp.status_code == 200
    pdf_match_text = _extract_pdf_streams_text(pdf_match_resp.data)
    assert "MATCH \\(VERIFIED\\)" in pdf_match_text
    assert "MISMATCH \\(INTEGRITY ALERT\\)" not in pdf_match_text
    assert expected_digest in pdf_match_text
    assert "MISMATCH" in pdf_match_text  # previous mismatch preserved in audit table

    # History search & filter
    hist = admin_client.get("/history?q=spliced&status=suspicious&format=JPEG")
    assert hist.status_code == 200
    assert b"sample_spliced_edited.jpg" in hist.data

    # Dashboard shows live count
    dash = admin_client.get("/dashboard")
    assert dash.status_code == 200
    assert b"sample_spliced_edited.jpg" in dash.data


def test_record_isolation_between_users_and_admin_access(
    admin_client, analyst_client, sample_images: dict[str, Path]
):
    # Admin uploads an evidence image
    resp = _upload_image(admin_client, sample_images["authentic"])
    analysis_id = int(resp.headers["Location"].rsplit("/", 1)[1])

    # Regular analyst cannot view admin's report, media, or PDF
    assert analyst_client.get(f"/report/{analysis_id}").status_code == 403
    assert analyst_client.get(f"/media/{analysis_id}/original").status_code == 403
    assert analyst_client.get(f"/report/{analysis_id}/pdf").status_code == 403

    # Analyst uploads their own image; admin CAN view it
    resp2 = _upload_image(analyst_client, sample_images["png"])
    analyst_record_id = int(resp2.headers["Location"].rsplit("/", 1)[1])
    assert analyst_client.get(f"/report/{analyst_record_id}").status_code == 200
    assert admin_client.get(f"/report/{analyst_record_id}").status_code == 200

    # Admin console displays both users and manages records
    admin_page = admin_client.get("/admin")
    assert admin_page.status_code == 200
    assert b"adminuser" in admin_page.data
    assert b"analystone" in admin_page.data

    # Delete record cleans up
    del_token = extract_csrf(admin_client.get(f"/report/{analyst_record_id}").data)
    del_resp = admin_client.post(
        f"/report/{analyst_record_id}/delete",
        data={"csrf_token": del_token},
        follow_redirects=True,
    )
    assert del_resp.status_code == 200
    assert admin_client.get(f"/report/{analyst_record_id}").status_code == 404


def test_upload_rejects_disguised_file_and_bad_expected_hash(admin_client):
    token = extract_csrf(admin_client.get("/analyze").data)
    bad_file = admin_client.post(
        "/analyze",
        data={
            "csrf_token": token,
            "evidence_image": (io.BytesIO(b"not-an-image"), "fake.jpg"),
        },
        content_type="multipart/form-data",
    )
    assert bad_file.status_code == 400
    assert b"signature does not match" in bad_file.data

    bad_hash = admin_client.post(
        "/analyze",
        data={
            "csrf_token": token,
            "expected_hash": "not-a-valid-sha256",
        },
    )
    assert bad_hash.status_code == 400
    assert b"64 hexadecimal characters" in bad_hash.data


def test_healthz_endpoint_and_data_dir_override(client, tmp_path: Path, monkeypatch):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}

    # Verify DATA_DIR cleanly relocates INSTANCE_DIR, STORAGE_DIR, and default DATABASE_PATH
    import importlib
    import app.config as cfg_mod

    monkeypatch.setenv("DATA_DIR", str(tmp_path / "custom_data"))
    monkeypatch.delenv("DATABASE_PATH", raising=False)
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "1")
    reloaded = importlib.reload(cfg_mod)
    try:
        assert reloaded.Config.INSTANCE_DIR == tmp_path / "custom_data"
        assert reloaded.Config.UPLOAD_FOLDER == tmp_path / "custom_data" / "storage" / "uploads"
        assert reloaded.Config.OUTPUT_FOLDER == tmp_path / "custom_data" / "storage" / "outputs"
        assert reloaded.Config.COMPARE_FOLDER == tmp_path / "custom_data" / "storage" / "comparisons"
        assert reloaded.Config.DATABASE_PATH == tmp_path / "custom_data" / "forensics.db"
        assert reloaded.Config.SESSION_COOKIE_SECURE is True
    finally:
        monkeypatch.delenv("DATA_DIR", raising=False)
        monkeypatch.delenv("SESSION_COOKIE_SECURE", raising=False)
        importlib.reload(cfg_mod)
