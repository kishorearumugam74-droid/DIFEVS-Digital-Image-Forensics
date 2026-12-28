"""Comprehensive tests for all upgraded DIFEVS advanced modules & DB migrations."""

from __future__ import annotations

import io
import re
import shutil
import sqlite3
from pathlib import Path

import pytest

from app import create_app
from app.config import TestConfig
from app.db import get_db
from app.forensic_engine import run_forensic_analysis
from tests.conftest import extract_csrf
from tests.test_forensics import _extract_pdf_streams_text


def _upload_single(client, img_path: Path, case_id: str = "", expected_hash: str = ""):
    token = extract_csrf(client.get("/analyze").data)
    data = {
        "csrf_token": token,
        "evidence_image": (io.BytesIO(img_path.read_bytes()), img_path.name),
        "expected_hash": expected_hash,
        "ela_quality": "90",
    }
    if case_id:
        data["case_id"] = case_id
    return client.post("/analyze", data=data, content_type="multipart/form-data", follow_redirects=False)


def test_real_backup_database_migration_preserves_all_records(tmp_path: Path):
    backup_db = Path(__file__).resolve().parent.parent / "backups" / "pre_upgrade_20261224" / "forensics.db"
    if not backup_db.is_file():
        pytest.skip("Pre-upgrade backup DB not present")

    test_db = tmp_path / "migrated.db"
    shutil.copy2(backup_db, test_db)

    class MigConfig(TestConfig):
        INSTANCE_DIR = tmp_path / "inst"
        STORAGE_DIR = INSTANCE_DIR / "storage"
        UPLOAD_FOLDER = STORAGE_DIR / "uploads"
        OUTPUT_FOLDER = STORAGE_DIR / "outputs"
        COMPARE_FOLDER = STORAGE_DIR / "comparisons"
        DATABASE_PATH = test_db

    app = create_app(MigConfig)
    with app.app_context():
        db = get_db()
        users = db.execute("SELECT username, role, is_active FROM users").fetchall()
        assert len(users) == 1
        assert len(users[0]["username"]) > 0
        assert users[0]["role"] == "admin"
        assert users[0]["is_active"] == 1

        analyses = db.execute("SELECT id, case_ref, evidence_id, report_id, original_filename FROM analyses ORDER BY id").fetchall()
        assert len(analyses) == 3
        for a in analyses:
            assert a["evidence_id"] and a["evidence_id"].startswith("EVD-")
            assert a["report_id"] and a["report_id"].startswith("RPT-")

        assert db.execute("SELECT COUNT(*) FROM verification_logs").fetchone()[0] == 5
        assert db.execute("SELECT COUNT(*) FROM activity_logs").fetchone()[0] == 16
        assert db.execute("SELECT COUNT(*) FROM chain_of_custody").fetchone()[0] >= 11  # 3*2 + 5 legacy verifications

        # Re-running init_db must stay idempotent
        from app.db import init_db
        coc_before = db.execute("SELECT COUNT(*) FROM chain_of_custody").fetchone()[0]
        init_db(app)
        assert db.execute("SELECT COUNT(*) FROM chain_of_custody").fetchone()[0] == coc_before


def test_chain_of_custody_is_immutable(app, admin_client, sample_images: dict[str, Path]):
    resp = _upload_single(admin_client, sample_images["authentic"])
    assert resp.status_code == 302

    with app.app_context():
        db = get_db()
        row = db.execute("SELECT id, event_type FROM chain_of_custody LIMIT 1").fetchone()
        assert row is not None
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            db.execute("UPDATE chain_of_custody SET description = 'tampered' WHERE id = ?", (row["id"],))
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            db.execute("DELETE FROM chain_of_custody WHERE id = ?", (row["id"],))


def test_jpeg_compression_and_noise_metrics_included(sample_images: dict[str, Path], tmp_path: Path):
    sp = sample_images["spliced"]
    res, _ = run_forensic_analysis(sp, sp.name, sp.stat().st_size, tmp_path / "out", "adv_sp")
    jp = res.stats["jpeg_compression"]
    na = res.stats["noise_analysis"]
    assert jp["applicable"] is True
    assert isinstance(jp["estimated_quality"], int) and 1 <= jp["estimated_quality"] <= 100
    assert jp["dct_comb_ratio"] >= 1.0
    assert na["total_blocks"] > 0
    assert na["global_median_sigma"] >= 0.0

    # PNG marks JPEG compression as not applicable cleanly
    pg = sample_images["png"]
    res_png, _ = run_forensic_analysis(pg, pg.name, pg.stat().st_size, tmp_path / "out2", "adv_pg")
    assert res_png.stats["jpeg_compression"]["applicable"] is False


def test_cases_notes_attach_detach_and_isolation(admin_client, analyst_client, sample_images: dict[str, Path]):
    token = extract_csrf(admin_client.get("/cases").data)
    c_resp = admin_client.post(
        "/cases/new",
        data={"csrf_token": token, "title": "Invoice Tampering Case", "priority": "High", "description": "Initial intake."},
        follow_redirects=False,
    )
    assert c_resp.status_code == 302
    case_url = c_resp.headers["Location"]
    case_id = int(case_url.rsplit("/", 1)[1])

    # Analyst cannot view admin's case
    assert analyst_client.get(case_url).status_code == 403

    # Upload evidence directly into case
    up = _upload_single(admin_client, sample_images["spliced"], case_id=str(case_id))
    assert up.status_code == 302
    analysis_id = int(up.headers["Location"].rsplit("/", 1)[1])

    # Add investigation note & update status
    detail_token = extract_csrf(admin_client.get(case_url).data)
    assert admin_client.post(f"/cases/{case_id}/notes", data={"csrf_token": detail_token, "note": "Reviewed ELA spike."}, follow_redirects=True).status_code == 200
    assert admin_client.post(f"/cases/{case_id}/update", data={"csrf_token": detail_token, "title": "Invoice Tampering Case", "status": "In Review", "priority": "Critical", "description": "Escalated."}, follow_redirects=True).status_code == 200

    detail_page = admin_client.get(case_url)
    assert detail_page.status_code == 200
    assert b"Reviewed ELA spike." in detail_page.data
    assert b"In Review" in detail_page.data
    assert b"sample_spliced_edited.jpg" in detail_page.data

    # Filter cases list
    assert b"Invoice Tampering Case" in admin_client.get("/cases?status=In+Review&priority=Critical").data

    # Single PDF report includes Case ID, Evidence ID, Report ID, Chain of Custody, JPEG & Noise metrics
    pdf_resp = admin_client.get(f"/report/{analysis_id}/pdf")
    assert pdf_resp.status_code == 200
    pdf_text = _extract_pdf_streams_text(pdf_resp.data)
    assert "Report ID:" in pdf_text
    assert "Evidence ID:" in pdf_text
    assert "Chain of Custody History" in pdf_text
    assert "Est. JPEG Quality" in pdf_text
    assert "Median Noise" in pdf_text

    # Detach evidence
    det_resp = admin_client.post(f"/cases/{case_id}/detach/{analysis_id}", data={"csrf_token": detail_token}, follow_redirects=True)
    assert det_resp.status_code == 200


def test_batch_analysis_handles_mixed_valid_and_invalid_files(admin_client, sample_images: dict[str, Path]):
    token = extract_csrf(admin_client.get("/batch").data)
    resp = admin_client.post(
        "/batch",
        data={
            "csrf_token": token,
            "ela_quality": "90",
            "evidence_images": [
                (io.BytesIO(sample_images["authentic"].read_bytes()), "authentic.jpg"),
                (io.BytesIO(sample_images["copymove"].read_bytes()), "copymove.jpg"),
                (io.BytesIO(b"MZ_not_an_image"), "bad_file.jpg"),
            ],
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302
    batch_url = resp.headers["Location"]
    batch_id = int(batch_url.rsplit("/", 1)[1])

    detail = admin_client.get(batch_url)
    assert detail.status_code == 200
    assert b"authentic.jpg" in detail.data
    assert b"copymove.jpg" in detail.data
    assert b"bad_file.jpg" in detail.data

    bpdf = admin_client.get(f"/batch/{batch_id}/pdf")
    assert bpdf.status_code == 200
    assert bpdf.mimetype == "application/pdf"
    assert bpdf.data.startswith(b"%PDF-")


def test_side_by_side_comparison_identical_and_modified(admin_client, sample_images: dict[str, Path]):
    token = extract_csrf(admin_client.get("/compare").data)

    # Identical images
    same_resp = admin_client.post(
        "/compare",
        data={
            "csrf_token": token,
            "original_image": (io.BytesIO(sample_images["authentic"].read_bytes()), "orig.jpg"),
            "suspected_image": (io.BytesIO(sample_images["authentic"].read_bytes()), "copy.jpg"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert same_resp.status_code == 302
    same_html = admin_client.get(same_resp.headers["Location"]).data
    assert b"Exact SHA-256 Match" in same_html
    assert b"1.0000" in same_html

    # Different images (authentic vs copy-move forged)
    diff_resp = admin_client.post(
        "/compare",
        data={
            "csrf_token": token,
            "original_image": (io.BytesIO(sample_images["authentic"].read_bytes()), "orig.jpg"),
            "suspected_image": (io.BytesIO(sample_images["copymove"].read_bytes()), "forged.jpg"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert diff_resp.status_code == 302
    comp_url = diff_resp.headers["Location"]
    comp_id = int(comp_url.rsplit("/", 1)[1])
    diff_html = admin_client.get(comp_url).data
    assert b"SHA-256 Hashes Differ" in diff_html

    for kind in ("orig", "susp", "diff", "heatmap"):
        mr = admin_client.get(f"/compare-media/{comp_id}/{kind}")
        assert mr.status_code == 200
        assert len(mr.data) > 500

    cpdf = admin_client.get(f"/compare/{comp_id}/pdf")
    assert cpdf.status_code == 200
    assert cpdf.data.startswith(b"%PDF-")


def test_heatmap_download_custody_notifications_and_advanced_filters(
    admin_client, sample_images: dict[str, Path]
):
    # Upload with deliberately mismatched expected hash to trigger danger notification
    up = _upload_single(admin_client, sample_images["spliced"], expected_hash="0" * 64)
    analysis_id = int(up.headers["Location"].rsplit("/", 1)[1])

    # Heatmap studio & download attachment
    hm = admin_client.get(f"/heatmap/{analysis_id}")
    assert hm.status_code == 200
    assert b"NOT confirmed forgery" in hm.data
    hm_dl = admin_client.get(f"/media/{analysis_id}/heatmap?download=1")
    assert hm_dl.status_code == 200
    assert "attachment" in hm_dl.headers.get("Content-Disposition", "")

    # Chain of Custody explorer shows upload, analysis, and mismatch events
    cust = admin_client.get("/custody?event_type=VERIFICATION_MISMATCH")
    assert cust.status_code == 200
    assert b"Verification Mismatch" in cust.data

    # Notifications contain mismatch alert & mark all read works
    notifs = admin_client.get("/notifications")
    assert notifs.status_code == 200
    assert b"Evidence Hash Mismatch Alert" in notifs.data
    n_token = extract_csrf(notifs.data)
    assert admin_client.post("/notifications/read-all", data={"csrf_token": n_token}, follow_redirects=True).status_code == 200

    # Advanced history filters (verification status MISMATCH + admin user filter + date)
    hist_mis = admin_client.get("/history?verify_status=mismatched&user=adminuser")
    assert hist_mis.status_code == 200
    assert b"sample_spliced_edited.jpg" in hist_mis.data
    hist_mat = admin_client.get("/history?verify_status=matched")
    assert hist_mat.status_code == 200
    assert b"sample_spliced_edited.jpg" not in hist_mat.data
