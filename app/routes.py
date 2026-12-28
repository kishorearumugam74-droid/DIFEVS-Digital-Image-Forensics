"""Main application blueprint: dashboard, analysis, reports, verification, history, admin."""

from __future__ import annotations

import io
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from app.auth import admin_required, login_required
from app.db import (
    create_notification,
    deserialize_analysis,
    generate_unique_code,
    get_db,
    log_activity,
    record_custody_event,
    utc_now_iso,
)
from app.forensic_engine import LIMITATIONS_LIST, run_forensic_analysis
from app.pdf_report import generate_pdf_report
from app.utils import (
    FileValidationError,
    clean_display_filename,
    compute_sha256_bytes,
    compute_sha256_file,
    is_valid_sha256,
    safe_compare_hash,
    validate_image_upload,
)

main_bp = Blueprint("main", __name__)


def _generate_case_ref() -> str:
    """Create a unique, human-readable forensic case reference ID."""
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    token = secrets.token_hex(3).upper()
    return f"DIF-{date_part}-{token}"


def _safe_unlink(folder: Path, filename: str | None) -> None:
    """Safely remove a file inside the designated storage folder."""
    if not filename:
        return
    try:
        base = folder.resolve()
        target = (base / Path(filename).name).resolve()
        if target.parent == base and target.is_file():
            target.unlink()
    except OSError:
        pass


def _can_access_analysis(record: dict[str, Any] | Any) -> bool:
    """Return True if current user owns the record or is an admin."""
    if g.user is None:
        return False
    return g.user["role"] == "admin" or record["user_id"] == g.user["id"]


def _fetch_case_verifications(analysis_id: int) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Fetch verification audit records for a case ID, newest first.

    Returns:
        Tuple of (latest_verification_dict_or_None, all_verifications_list)
    """
    db = get_db()
    rows = db.execute(
        """
        SELECT v.*, u.username
        FROM verification_logs v
        LEFT JOIN users u ON u.id = v.user_id
        WHERE v.analysis_id = ?
        ORDER BY v.created_at DESC, v.id DESC
        """,
        (analysis_id,),
    ).fetchall()
    items = [dict(r) for r in rows]
    latest = items[0] if items else None
    return latest, items


def _build_dashboard_charts(where_clause: str, params: list[Any]) -> dict[str, Any]:
    """Compute real SQLite statistics for Chart.js visualizations."""
    db = get_db()

    # 14-day daily trend (UTC)
    today = datetime.now(timezone.utc).date()
    day_labels: list[str] = []
    day_keys: list[str] = []
    for offset in range(13, -1, -1):
        d = today - timedelta(days=offset)
        day_keys.append(d.isoformat())
        day_labels.append(d.strftime("%b %d"))

    trend_sql = (
        f"SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS total, "
        f"SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious "
        f"FROM analyses {where_clause} GROUP BY day ORDER BY day ASC"
    )
    total_map = {k: 0 for k in day_keys}
    susp_map = {k: 0 for k in day_keys}
    for row in db.execute(trend_sql, params).fetchall():
        if row["day"] in total_map:
            total_map[row["day"]] = int(row["total"] or 0)
            susp_map[row["day"]] = int(row["suspicious"] or 0)

    # Risk breakdown
    risk_counts = {"Low": 0, "Moderate": 0, "Elevated": 0, "High": 0}
    risk_sql = f"SELECT risk_level, COUNT(*) AS cnt FROM analyses {where_clause} GROUP BY risk_level"
    for row in db.execute(risk_sql, params).fetchall():
        if row["risk_level"] in risk_counts:
            risk_counts[row["risk_level"]] = int(row["cnt"])

    # Format breakdown
    fmt_counts = {"JPEG": 0, "PNG": 0}
    fmt_sql = f"SELECT image_format, COUNT(*) AS cnt FROM analyses {where_clause} GROUP BY image_format"
    for row in db.execute(fmt_sql, params).fetchall():
        fmt_counts[row["image_format"]] = int(row["cnt"])

    # Monthly trend (last 6 months)
    month_keys: list[str] = []
    month_labels: list[str] = []
    cur_y, cur_m = today.year, today.month
    for offset in range(5, -1, -1):
        m = cur_m - offset
        y = cur_y
        while m <= 0:
            m += 12
            y -= 1
        mk = f"{y:04d}-{m:02d}"
        month_keys.append(mk)
        month_labels.append(datetime(y, m, 1).strftime("%b %Y"))
    m_total = {k: 0 for k in month_keys}
    m_susp = {k: 0 for k in month_keys}
    month_sql = (
        f"SELECT substr(created_at, 1, 7) AS mo, COUNT(*) AS total, "
        f"SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious "
        f"FROM analyses {where_clause} GROUP BY mo ORDER BY mo ASC"
    )
    for row in db.execute(month_sql, params).fetchall():
        if row["mo"] in m_total:
            m_total[row["mo"]] = int(row["total"] or 0)
            m_susp[row["mo"]] = int(row["suspicious"] or 0)

    # Case status breakdown
    case_where = where_clause.replace("user_id", "created_by")
    case_counts = {"Open": 0, "In Review": 0, "Closed": 0, "Archived": 0}
    for row in db.execute(f"SELECT status, COUNT(*) AS cnt FROM cases {case_where} GROUP BY status", params).fetchall():
        if row["status"] in case_counts:
            case_counts[row["status"]] = int(row["cnt"])

    return {
        "trend": {
            "labels": day_labels,
            "total": [total_map[k] for k in day_keys],
            "suspicious": [susp_map[k] for k in day_keys],
        },
        "monthly": {
            "labels": month_labels,
            "total": [m_total[k] for k in month_keys],
            "suspicious": [m_susp[k] for k in month_keys],
        },
        "case_status": {
            "labels": list(case_counts.keys()),
            "values": list(case_counts.values()),
        },
        "risk": {
            "labels": list(risk_counts.keys()),
            "values": list(risk_counts.values()),
        },
        "formats": {
            "labels": list(fmt_counts.keys()),
            "values": list(fmt_counts.values()),
        },
    }


@main_bp.route("/")
def index():
    """Route root path to dashboard for signed-in users or login otherwise."""
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("auth.login"))


@main_bp.route("/dashboard")
@login_required
def dashboard():
    """Cybersecurity forensic operations dashboard powered solely by live SQLite queries."""
    db = get_db()
    is_admin = g.user["role"] == "admin"

    if is_admin:
        where_clause = ""
        params: list[Any] = []
    else:
        where_clause = "WHERE user_id = ?"
        params = [g.user["id"]]

    kpi_row = db.execute(
        f"""
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END), 0) AS suspicious,
            COALESCE(SUM(CASE WHEN hash_match_status = 'matched' THEN 1 ELSE 0 END), 0) AS hash_matched,
            COALESCE(SUM(CASE WHEN hash_match_status = 'mismatched' THEN 1 ELSE 0 END), 0) AS hash_mismatched,
            COALESCE(AVG(indicator_score), 0) AS avg_score
        FROM analyses {where_clause}
        """,
        params,
    ).fetchone()

    case_where = "WHERE created_by = ?" if not is_admin else ""
    total_cases = db.execute(f"SELECT COUNT(*) FROM cases {case_where}", params).fetchone()[0]
    verified_count = db.execute(
        f"SELECT COUNT(DISTINCT v.analysis_id) FROM verification_logs v "
        f"JOIN analyses a ON a.id = v.analysis_id "
        f"{'WHERE a.user_id = ? AND v.is_match = 1' if not is_admin else 'WHERE v.is_match = 1'}",
        params,
    ).fetchone()[0]
    total_comparisons = db.execute(
        f"SELECT COUNT(*) FROM comparisons {'WHERE user_id = ?' if not is_admin else ''}",
        params,
    ).fetchone()[0]
    recent_custody = db.execute(
        f"SELECT * FROM chain_of_custody {'WHERE user_id = ?' if not is_admin else ''} "
        f"ORDER BY created_at DESC, id DESC LIMIT 8",
        params,
    ).fetchall()

    kpis = {
        "total": int(kpi_row["total"] or 0),
        "suspicious": int(kpi_row["suspicious"] or 0),
        "clean": int((kpi_row["total"] or 0) - (kpi_row["suspicious"] or 0)),
        "hash_matched": int(kpi_row["hash_matched"] or 0),
        "hash_mismatched": int(kpi_row["hash_mismatched"] or 0),
        "verified_count": int(verified_count or 0),
        "total_cases": int(total_cases or 0),
        "total_comparisons": int(total_comparisons or 0),
        "avg_score": round(float(kpi_row["avg_score"] or 0), 1),
    }

    recent_analyses = db.execute(
        f"""
        SELECT a.id, a.case_ref, a.evidence_id, a.original_filename, a.image_format, a.width, a.height,
               a.indicator_score, a.risk_level, a.verdict, a.is_suspicious, a.hash_match_status,
               a.created_at, u.username
        FROM analyses a
        JOIN users u ON u.id = a.user_id
        {'WHERE a.user_id = ?' if not is_admin else ''}
        ORDER BY a.created_at DESC, a.id DESC
        LIMIT 8
        """,
        params,
    ).fetchall()

    if is_admin:
        recent_activities = db.execute(
            """
            SELECT l.*, u.username
            FROM activity_logs l
            LEFT JOIN users u ON u.id = l.user_id
            ORDER BY l.created_at DESC, l.id DESC
            LIMIT 10
            """
        ).fetchall()
        total_users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    else:
        recent_activities = db.execute(
            """
            SELECT l.*, u.username
            FROM activity_logs l
            LEFT JOIN users u ON u.id = l.user_id
            WHERE l.user_id = ?
            ORDER BY l.created_at DESC, l.id DESC
            LIMIT 10
            """,
            (g.user["id"],),
        ).fetchall()
        total_users = None

    chart_data = _build_dashboard_charts(where_clause, params)

    return render_template(
        "dashboard.html",
        kpis=kpis,
        recent_analyses=recent_analyses,
        recent_activities=recent_activities,
        recent_custody=recent_custody,
        total_users=total_users,
        chart_data=chart_data,
        is_admin=is_admin,
    )


@main_bp.route("/analyze", methods=("GET", "POST"))
@login_required
def analyze():
    """Upload an image, validate it thoroughly, run real forensic checks, and persist report."""
    db = get_db()
    max_mb = int(current_app.config["MAX_UPLOAD_MB"])
    if g.user["role"] == "admin":
        available_cases = db.execute("SELECT id, case_code, title FROM cases ORDER BY updated_at DESC LIMIT 100").fetchall()
    else:
        available_cases = db.execute(
            "SELECT id, case_code, title FROM cases WHERE created_by = ? ORDER BY updated_at DESC LIMIT 100",
            (g.user["id"],),
        ).fetchall()
    selected_case_id = request.values.get("case_id", type=int)

    if request.method == "POST":
        file_obj = request.files.get("evidence_image")
        expected_hash = request.form.get("expected_hash", "").strip().lower()
        ela_quality_raw = request.form.get("ela_quality", str(current_app.config["ELA_QUALITY"]))
        if selected_case_id is not None:
            case_row = db.execute("SELECT id, created_by FROM cases WHERE id = ?", (selected_case_id,)).fetchone()
            if case_row is None or (g.user["role"] != "admin" and case_row["created_by"] != g.user["id"]):
                abort(403)

        try:
            ela_quality = int(ela_quality_raw)
        except ValueError:
            ela_quality = int(current_app.config["ELA_QUALITY"])
        if ela_quality not in (75, 80, 85, 90, 95):
            ela_quality = 90

        if expected_hash and not is_valid_sha256(expected_hash):
            flash(
                "Expected SHA-256 hash must be exactly 64 hexadecimal characters (0-9, a-f).",
                "danger",
            )
            return render_template("analyze.html", max_mb=max_mb, expected_hash=expected_hash, cases=available_cases, selected_case_id=selected_case_id), 400

        if file_obj is None or not file_obj.filename:
            flash("Please select a JPG, JPEG, or PNG image file to analyze.", "danger")
            return render_template("analyze.html", max_mb=max_mb, expected_hash=expected_hash, cases=available_cases, selected_case_id=selected_case_id), 400

        raw_bytes = file_obj.read()
        display_name = clean_display_filename(file_obj.filename)

        try:
            fmt, mime_type, width, height, color_mode = validate_image_upload(
                raw_bytes=raw_bytes,
                filename=file_obj.filename,
                max_bytes=int(current_app.config["MAX_CONTENT_LENGTH"]),
                max_pixels=int(current_app.config["MAX_IMAGE_PIXELS"]),
            )
        except FileValidationError as exc:
            flash(str(exc), "danger")
            return render_template("analyze.html", max_mb=max_mb, expected_hash=expected_hash, cases=available_cases, selected_case_id=selected_case_id), 400

        # Compute cryptographic hash on raw untouched uploaded bytes
        sha256_hash = compute_sha256_bytes(raw_bytes)
        if expected_hash:
            hash_match_status = "matched" if safe_compare_hash(sha256_hash, expected_hash) else "mismatched"
        else:
            hash_match_status = "not_provided"

        # Save original untouched evidence bytes using UUID name outside static/
        upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
        output_dir = Path(current_app.config["OUTPUT_FOLDER"])
        upload_dir.mkdir(parents=True, exist_ok=True)
        output_dir.mkdir(parents=True, exist_ok=True)

        file_token = uuid.uuid4().hex
        ext = "jpg" if fmt == "JPEG" else "png"
        stored_filename = f"{file_token}.{ext}"
        stored_path = upload_dir / stored_filename
        file_size_bytes = len(raw_bytes)
        stored_path.write_bytes(raw_bytes)
        # Release raw upload buffer before running OpenCV/Pillow forensic analysis
        del raw_bytes

        try:
            result, artifacts = run_forensic_analysis(
                source_path=stored_path,
                original_filename=file_obj.filename,
                file_size_bytes=file_size_bytes,
                output_dir=output_dir,
                case_prefix=file_token,
                ela_quality=ela_quality,
            )
        except MemoryError:
            import gc
            _safe_unlink(upload_dir, stored_filename)
            _safe_unlink(output_dir, f"{file_token}_ela.png")
            _safe_unlink(output_dir, f"{file_token}_heatmap.png")
            _safe_unlink(output_dir, f"{file_token}_copymove.png")
            gc.collect()
            flash(
                "Server ran low on memory while analyzing this image. Please try a smaller resolution image.",
                "danger",
            )
            return render_template("analyze.html", max_mb=max_mb, expected_hash=expected_hash, cases=available_cases, selected_case_id=selected_case_id), 500
        except Exception as exc:
            _safe_unlink(upload_dir, stored_filename)
            _safe_unlink(output_dir, f"{file_token}_ela.png")
            _safe_unlink(output_dir, f"{file_token}_heatmap.png")
            _safe_unlink(output_dir, f"{file_token}_copymove.png")
            current_app.logger.exception("Forensic analysis failed: %s", exc)
            flash("An error occurred while analyzing the image. Please try another valid image.", "danger")
            return render_template("analyze.html", max_mb=max_mb, expected_hash=expected_hash, cases=available_cases, selected_case_id=selected_case_id), 500

        case_ref = _generate_case_ref()
        evidence_id = generate_unique_code("EVD")
        report_id = generate_unique_code("RPT")
        now = utc_now_iso()
        db = get_db()
        cursor = db.execute(
            """
            INSERT INTO analyses (
                case_ref, evidence_id, report_id, user_id, case_id, uploaded_by_username,
                original_filename, stored_filename,
                ela_filename, heatmap_filename, copymove_filename,
                sha256_hash, expected_hash, hash_match_status,
                file_size_bytes, image_format, mime_type, width, height, color_mode,
                indicator_score, risk_level, verdict, is_suspicious,
                ela_mean, ela_std, ela_max, ela_p99, ela_block_ratio,
                copymove_matches, copymove_clusters, metadata_flags_count,
                summary_notes, metadata_json, findings_json, indicators_json,
                analysis_stats_json, created_at
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                case_ref,
                evidence_id,
                report_id,
                g.user["id"],
                selected_case_id,
                g.user["username"],
                display_name,
                stored_filename,
                artifacts["ela"],
                artifacts["heatmap"],
                artifacts["copymove"],
                sha256_hash,
                expected_hash or None,
                hash_match_status,
                file_size_bytes,
                fmt,
                mime_type,
                width,
                height,
                color_mode,
                result.indicator_score,
                result.risk_level,
                result.verdict,
                1 if result.is_suspicious else 0,
                result.ela_mean,
                result.ela_std,
                result.ela_max,
                result.ela_p99,
                result.ela_block_ratio,
                result.copymove_matches,
                result.copymove_clusters,
                result.metadata_flags_count,
                result.summary_notes,
                json.dumps(result.metadata),
                json.dumps(result.findings),
                json.dumps(result.indicators),
                json.dumps(result.stats),
                now,
            ),
        )
        analysis_id = cursor.lastrowid

        record_custody_event(
            evidence_id=evidence_id,
            analysis_id=analysis_id,
            case_ref=case_ref,
            user_id=g.user["id"],
            actor_username=g.user["username"],
            event_type="EVIDENCE_UPLOADED",
            description=f"Evidence '{display_name}' ({fmt}, {width}×{height} px, {file_size_bytes} bytes) uploaded.",
            sha256_hash=sha256_hash,
            ip_address=request.remote_addr,
            commit=False,
        )
        record_custody_event(
            evidence_id=evidence_id,
            analysis_id=analysis_id,
            case_ref=case_ref,
            user_id=g.user["id"],
            actor_username=g.user["username"],
            event_type="ANALYSIS_COMPLETED",
            description=f"Forensic analysis completed — Score {result.indicator_score}/100 ({result.risk_level} risk).",
            sha256_hash=sha256_hash,
            ip_address=request.remote_addr,
            commit=False,
        )

        if expected_hash:
            db.execute(
                """
                INSERT INTO verification_logs
                    (analysis_id, user_id, method, submitted_hash, stored_hash, is_match, notes, created_at)
                VALUES (?, ?, 'upload_hash', ?, ?, ?, ?, ?)
                """,
                (
                    analysis_id,
                    g.user["id"],
                    expected_hash,
                    sha256_hash,
                    1 if hash_match_status == "matched" else 0,
                    "Expected hash supplied during evidence upload.",
                    now,
                ),
            )
            record_custody_event(
                evidence_id=evidence_id,
                analysis_id=analysis_id,
                case_ref=case_ref,
                user_id=g.user["id"],
                actor_username=g.user["username"],
                event_type="VERIFICATION_MATCH" if hash_match_status == "matched" else "VERIFICATION_MISMATCH",
                description=f"Upload hash check: {'MATCH' if hash_match_status == 'matched' else 'MISMATCH'}.",
                sha256_hash=expected_hash,
                ip_address=request.remote_addr,
                commit=False,
            )
        if selected_case_id is not None:
            db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, selected_case_id))
        db.commit()

        log_activity(
            "IMAGE_ANALYZED",
            f"Case {case_ref} ({evidence_id}): '{display_name}' ({fmt}, {width}x{height}) — Score {result.indicator_score}/100 ({result.risk_level}).",
            user_id=g.user["id"],
            target_type="analysis",
            target_id=analysis_id,
            ip_address=request.remote_addr,
        )

        if hash_match_status == "mismatched":
            create_notification(
                user_id=g.user["id"],
                category="danger",
                title="Evidence Hash Mismatch Alert",
                message=f"{case_ref}: Uploaded file SHA-256 differs from the expected digest.",
                link_url=url_for("main.report", analysis_id=analysis_id),
            )
            flash(
                "Analysis completed, but the uploaded image SHA-256 hash DOES NOT MATCH your expected hash!",
                "warning",
            )
        else:
            create_notification(
                user_id=g.user["id"],
                category="warning" if result.is_suspicious else "success",
                title="Forensic Analysis Completed",
                message=f"{case_ref} ('{display_name}') — Score {result.indicator_score}/100 ({result.risk_level}).",
                link_url=url_for("main.report", analysis_id=analysis_id),
            )
            flash(f"Forensic analysis complete — Case {case_ref} ({evidence_id}).", "success")

        return redirect(url_for("main.report", analysis_id=analysis_id))

    return render_template("analyze.html", max_mb=max_mb, expected_hash="", cases=available_cases, selected_case_id=selected_case_id)


@main_bp.route("/report/<int:analysis_id>")
@login_required
def report(analysis_id: int):
    """Display the comprehensive forensic analysis report for an evidence record."""
    db = get_db()
    row = db.execute(
        """
        SELECT a.*, u.username, u.full_name
        FROM analyses a
        JOIN users u ON u.id = a.user_id
        WHERE a.id = ?
        """,
        (analysis_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if not _can_access_analysis(row):
        abort(403)

    analysis = deserialize_analysis(row)

    # Perform live disk integrity verification on the stored evidence file
    orig_path = Path(current_app.config["UPLOAD_FOLDER"]) / Path(analysis["stored_filename"]).name
    disk_hash = None
    disk_integrity_ok = False
    if orig_path.is_file():
        disk_hash = compute_sha256_file(orig_path)
        disk_integrity_ok = safe_compare_hash(disk_hash, analysis["sha256_hash"])

    latest_verification, verifications = _fetch_case_verifications(analysis_id)
    custody_events = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM chain_of_custody WHERE analysis_id = ? ORDER BY created_at DESC, id DESC",
            (analysis_id,),
        ).fetchall()
    ]
    case_info = (
        db.execute("SELECT id, case_code, title, status, priority FROM cases WHERE id = ?", (analysis.get("case_id"),)).fetchone()
        if analysis.get("case_id")
        else None
    )

    return render_template(
        "report.html",
        analysis=analysis,
        disk_integrity_ok=disk_integrity_ok,
        disk_hash=disk_hash,
        latest_verification=latest_verification,
        verifications=verifications,
        custody_events=custody_events,
        case_info=case_info,
        limitations=LIMITATIONS_LIST,
    )


@main_bp.route("/report/<int:analysis_id>/pdf")
@login_required
def download_pdf(analysis_id: int):
    """Generate and download a PDF forensic report for the specified analysis."""
    db = get_db()
    row = db.execute(
        """
        SELECT a.*, u.username, u.full_name
        FROM analyses a
        JOIN users u ON u.id = a.user_id
        WHERE a.id = ?
        """,
        (analysis_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if not _can_access_analysis(row):
        abort(403)

    analysis = deserialize_analysis(row)
    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    output_dir = Path(current_app.config["OUTPUT_FOLDER"])

    orig_path = upload_dir / Path(analysis["stored_filename"]).name
    disk_integrity_ok = (
        safe_compare_hash(compute_sha256_file(orig_path), analysis["sha256_hash"])
        if orig_path.is_file()
        else False
    )

    latest_verification, verifications = _fetch_case_verifications(analysis_id)
    custody_events = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM chain_of_custody WHERE analysis_id = ? ORDER BY created_at ASC, id ASC",
            (analysis_id,),
        ).fetchall()
    ]
    case_row = (
        db.execute("SELECT id, case_code, title, status FROM cases WHERE id = ?", (analysis.get("case_id"),)).fetchone()
        if analysis.get("case_id")
        else None
    )

    analyst_name = row["full_name"] or row["username"]
    pdf_bytes = generate_pdf_report(
        analysis=analysis,
        analyst_name=analyst_name,
        upload_folder=upload_dir,
        output_folder=output_dir,
        disk_integrity_ok=disk_integrity_ok,
        latest_verification=latest_verification,
        verifications=verifications,
        custody_events=custody_events,
        case_info=dict(case_row) if case_row else None,
    )

    record_custody_event(
        evidence_id=analysis.get("evidence_id") or f"EVD-{analysis['case_ref']}",
        analysis_id=analysis_id,
        case_ref=analysis["case_ref"],
        user_id=g.user["id"],
        actor_username=g.user["username"],
        event_type="REPORT_EXPORTED",
        description=f"PDF forensic report exported ({analysis.get('report_id') or analysis['case_ref']}).",
        sha256_hash=analysis["sha256_hash"],
        ip_address=request.remote_addr,
    )
    create_notification(
        user_id=g.user["id"],
        category="info",
        title="PDF Report Generated",
        message=f"Exported forensic PDF report for {analysis['case_ref']}.",
        link_url=url_for("main.report", analysis_id=analysis_id),
    )

    log_activity(
        "PDF_EXPORTED",
        f"Exported PDF report for case {analysis['case_ref']}.",
        user_id=g.user["id"],
        target_type="analysis",
        target_id=analysis_id,
        ip_address=request.remote_addr,
    )

    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{analysis['case_ref']}_forensic_report.pdf",
    )


@main_bp.route("/media/<int:analysis_id>/<kind>")
@login_required
def serve_media(analysis_id: int, kind: str):
    """Serve protected forensic images (original/ela/heatmap/copymove) with authorization."""
    kind_map = {
        "original": ("UPLOAD_FOLDER", "stored_filename"),
        "ela": ("OUTPUT_FOLDER", "ela_filename"),
        "heatmap": ("OUTPUT_FOLDER", "heatmap_filename"),
        "copymove": ("OUTPUT_FOLDER", "copymove_filename"),
    }
    if kind not in kind_map:
        abort(404)

    db = get_db()
    row = db.execute(
        "SELECT id, user_id, stored_filename, ela_filename, heatmap_filename, copymove_filename, mime_type "
        "FROM analyses WHERE id = ?",
        (analysis_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if not _can_access_analysis(row):
        abort(403)

    folder_key, col_name = kind_map[kind]
    base_dir = Path(current_app.config[folder_key]).resolve()
    filename = Path(row[col_name]).name
    file_path = (base_dir / filename).resolve()
    if file_path.parent != base_dir or not file_path.is_file():
        abort(404)

    mimetype = row["mime_type"] if kind == "original" else "image/png"
    is_dl = request.args.get("download") == "1"
    dl_name = f"{filename}" if is_dl else None
    response = send_file(file_path, mimetype=mimetype, as_attachment=is_dl, download_name=dl_name)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "private, max-age=300"
    return response


@main_bp.route("/report/<int:analysis_id>/delete", methods=("POST",))
@login_required
def delete_analysis(analysis_id: int):
    """Delete an analysis record and its associated files (owner or admin only)."""
    db = get_db()
    row = db.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if row is None:
        abort(404)
    if not _can_access_analysis(row):
        abort(403)

    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    output_dir = Path(current_app.config["OUTPUT_FOLDER"])

    # Preserve immutable Chain of Custody record BEFORE removing the active analysis row
    record_custody_event(
        evidence_id=row["evidence_id"] or f"EVD-{row['case_ref']}",
        analysis_id=analysis_id,
        case_ref=row["case_ref"],
        user_id=g.user["id"],
        actor_username=g.user["username"],
        event_type="EVIDENCE_DELETED",
        description=f"Active analysis record deleted ('{row['original_filename']}'). Historical custody retained.",
        sha256_hash=row["sha256_hash"],
        ip_address=request.remote_addr,
        commit=False,
    )
    db.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
    db.commit()

    _safe_unlink(upload_dir, row["stored_filename"])
    _safe_unlink(output_dir, row["ela_filename"])
    _safe_unlink(output_dir, row["heatmap_filename"])
    _safe_unlink(output_dir, row["copymove_filename"])

    log_activity(
        "ANALYSIS_DELETED",
        f"Deleted case {row['case_ref']} ('{row['original_filename']}').",
        user_id=g.user["id"],
        target_type="analysis",
        target_id=analysis_id,
        ip_address=request.remote_addr,
    )
    flash(f"Analysis record {row['case_ref']} has been deleted.", "info")

    next_target = request.form.get("return_to", "")
    if next_target == "admin" and g.user["role"] == "admin":
        return redirect(url_for("main.admin_dashboard"))
    return redirect(url_for("main.history"))


@main_bp.route("/verify", methods=("GET", "POST"))
@login_required
def verify_evidence():
    """Dedicated evidence integrity verification tool using SHA-256 comparison."""
    db = get_db()
    is_admin = g.user["role"] == "admin"

    if is_admin:
        records = db.execute(
            "SELECT id, case_ref, original_filename, sha256_hash, image_format, created_at "
            "FROM analyses ORDER BY created_at DESC LIMIT 200"
        ).fetchall()
    else:
        records = db.execute(
            "SELECT id, case_ref, original_filename, sha256_hash, image_format, created_at "
            "FROM analyses WHERE user_id = ? ORDER BY created_at DESC LIMIT 200",
            (g.user["id"],),
        ).fetchall()

    selected_id = request.values.get("analysis_id", type=int)
    verification_result = None

    if request.method == "POST":
        if not selected_id:
            flash("Please select an evidence record to verify against.", "danger")
        else:
            record = db.execute("SELECT * FROM analyses WHERE id = ?", (selected_id,)).fetchone()
            if record is None:
                flash("Selected evidence record was not found.", "danger")
            elif not _can_access_analysis(record):
                abort(403)
            else:
                mode = request.form.get("verify_mode", "file")
                submitted_hash = ""
                method = "file_compare"
                candidate_label = ""

                if mode == "hash":
                    method = "hash_compare"
                    raw_hash = request.form.get("candidate_hash", "").strip().lower()
                    if not is_valid_sha256(raw_hash):
                        flash("Candidate SHA-256 hash must be 64 hexadecimal characters.", "danger")
                    else:
                        submitted_hash = raw_hash
                        candidate_label = "Submitted SHA-256 digest"
                else:
                    file_obj = request.files.get("candidate_file")
                    if file_obj is None or not file_obj.filename:
                        flash("Please select a candidate image file to compute its SHA-256 hash.", "danger")
                    else:
                        data = file_obj.read()
                        if not data:
                            flash("Uploaded candidate file is empty.", "danger")
                        else:
                            submitted_hash = compute_sha256_bytes(data)
                            candidate_label = f"File: {clean_display_filename(file_obj.filename)} ({len(data)} bytes)"

                if submitted_hash:
                    is_match = safe_compare_hash(submitted_hash, record["sha256_hash"])
                    # Also check stored file on disk
                    orig_path = Path(current_app.config["UPLOAD_FOLDER"]) / Path(record["stored_filename"]).name
                    disk_ok = (
                        safe_compare_hash(compute_sha256_file(orig_path), record["sha256_hash"])
                        if orig_path.is_file()
                        else False
                    )

                    now = utc_now_iso()
                    db.execute(
                        """
                        INSERT INTO verification_logs
                            (analysis_id, user_id, method, submitted_hash, stored_hash, is_match, notes, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            record["id"],
                            g.user["id"],
                            method,
                            submitted_hash,
                            record["sha256_hash"],
                            1 if is_match else 0,
                            candidate_label,
                            now,
                        ),
                    )
                    db.commit()

                    record_custody_event(
                        evidence_id=record["evidence_id"] or f"EVD-{record['case_ref']}",
                        analysis_id=record["id"],
                        case_ref=record["case_ref"],
                        user_id=g.user["id"],
                        actor_username=g.user["username"],
                        event_type="VERIFICATION_MATCH" if is_match else "VERIFICATION_MISMATCH",
                        description=(
                            f"Evidence verification ({method}): {'MATCH' if is_match else 'MISMATCH'} — {candidate_label}."
                        ),
                        sha256_hash=submitted_hash,
                        ip_address=request.remote_addr,
                    )
                    create_notification(
                        user_id=g.user["id"],
                        category="success" if is_match else "danger",
                        title="Evidence Integrity Verified (MATCH)" if is_match else "Evidence Hash Mismatch Alert",
                        message=(
                            f"{record['case_ref']}: Candidate matches baseline SHA-256."
                            if is_match
                            else f"{record['case_ref']}: File contents differ from recorded baseline SHA-256."
                        ),
                        link_url=url_for("main.report", analysis_id=record["id"]),
                    )

                    log_activity(
                        "EVIDENCE_VERIFIED" if is_match else "EVIDENCE_MISMATCH",
                        f"Case {record['case_ref']} ({method}): {'MATCH' if is_match else 'MISMATCH'} — {candidate_label}.",
                        user_id=g.user["id"],
                        target_type="analysis",
                        target_id=record["id"],
                        ip_address=request.remote_addr,
                    )

                    verification_result = {
                        "record": record,
                        "method": method,
                        "candidate_label": candidate_label,
                        "submitted_hash": submitted_hash,
                        "stored_hash": record["sha256_hash"],
                        "is_match": is_match,
                        "disk_ok": disk_ok,
                        "checked_at": now,
                    }

    if is_admin:
        recent_logs = db.execute(
            """
            SELECT v.*, a.case_ref, a.original_filename, u.username
            FROM verification_logs v
            JOIN analyses a ON a.id = v.analysis_id
            LEFT JOIN users u ON u.id = v.user_id
            ORDER BY v.created_at DESC, v.id DESC
            LIMIT 15
            """
        ).fetchall()
    else:
        recent_logs = db.execute(
            """
            SELECT v.*, a.case_ref, a.original_filename, u.username
            FROM verification_logs v
            JOIN analyses a ON a.id = v.analysis_id
            LEFT JOIN users u ON u.id = v.user_id
            WHERE a.user_id = ?
            ORDER BY v.created_at DESC, v.id DESC
            LIMIT 15
            """,
            (g.user["id"],),
        ).fetchall()

    return render_template(
        "verify.html",
        records=records,
        selected_id=selected_id,
        verification_result=verification_result,
        recent_logs=recent_logs,
    )


@main_bp.route("/history")
@login_required
def history():
    """Searchable, filterable, paginated history of forensic analyses."""
    db = get_db()
    is_admin = g.user["role"] == "admin"

    q = request.args.get("q", "").strip()
    risk = request.args.get("risk", "").strip()
    status = request.args.get("status", "").strip()
    fmt = request.args.get("format", "").strip().upper()
    verify_status = request.args.get("verify_status", "").strip().lower()
    case_status = request.args.get("case_status", "").strip()
    user_filter = request.args.get("user", "").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()
    sort = request.args.get("sort", "newest").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 12

    clauses: list[str] = []
    params: list[Any] = []

    if not is_admin:
        clauses.append("a.user_id = ?")
        params.append(g.user["id"])
    elif user_filter:
        clauses.append("u.username LIKE ?")
        params.append(f"%{user_filter}%")

    if q:
        like_q = f"%{q}%"
        clauses.append(
            "(a.original_filename LIKE ? OR a.case_ref LIKE ? OR a.sha256_hash LIKE ? "
            "OR COALESCE(a.evidence_id, '') LIKE ? OR COALESCE(c.case_code, '') LIKE ?)"
        )
        params.extend([like_q, like_q, like_q, like_q, like_q])

    if risk in ("Low", "Moderate", "Elevated", "High"):
        clauses.append("a.risk_level = ?")
        params.append(risk)

    if status == "suspicious":
        clauses.append("a.is_suspicious = 1")
    elif status == "clear":
        clauses.append("a.is_suspicious = 0")

    if fmt in ("JPEG", "PNG"):
        clauses.append("a.image_format = ?")
        params.append(fmt)

    if verify_status == "matched":
        clauses.append(
            "((SELECT v.is_match FROM verification_logs v WHERE v.analysis_id = a.id ORDER BY v.created_at DESC, v.id DESC LIMIT 1) = 1)"
        )
    elif verify_status == "mismatched":
        clauses.append(
            "((SELECT v.is_match FROM verification_logs v WHERE v.analysis_id = a.id ORDER BY v.created_at DESC, v.id DESC LIMIT 1) = 0)"
        )
    elif verify_status == "unverified":
        clauses.append("NOT EXISTS (SELECT 1 FROM verification_logs v WHERE v.analysis_id = a.id)")

    if case_status in ("Open", "In Review", "Closed", "Archived"):
        clauses.append("c.status = ?")
        params.append(case_status)

    if date_from:
        clauses.append("substr(a.created_at, 1, 10) >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("substr(a.created_at, 1, 10) <= ?")
        params.append(date_to)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order_map = {
        "newest": "a.created_at DESC, a.id DESC",
        "oldest": "a.created_at ASC, a.id ASC",
        "score_desc": "a.indicator_score DESC, a.created_at DESC",
        "score_asc": "a.indicator_score ASC, a.created_at DESC",
    }
    order_sql = order_map.get(sort, order_map["newest"])

    join_sql = "FROM analyses a JOIN users u ON u.id = a.user_id LEFT JOIN cases c ON c.id = a.case_id"
    total_count = db.execute(f"SELECT COUNT(*) {join_sql} {where_sql}", params).fetchone()[0]

    total_pages = max(1, (total_count + per_page - 1) // per_page)
    page = min(page, total_pages)
    offset = (page - 1) * per_page

    rows = db.execute(
        f"""
        SELECT a.id, a.case_ref, a.evidence_id, a.original_filename, a.image_format, a.width, a.height,
               a.file_size_bytes, a.sha256_hash, a.hash_match_status,
               a.indicator_score, a.risk_level, a.verdict, a.is_suspicious,
               a.copymove_clusters, a.created_at, u.username, c.case_code, c.status AS case_status,
               (SELECT v.is_match FROM verification_logs v WHERE v.analysis_id = a.id ORDER BY v.created_at DESC, v.id DESC LIMIT 1) AS latest_verify_match
        {join_sql}
        {where_sql}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        [*params, per_page, offset],
    ).fetchall()

    return render_template(
        "history.html",
        rows=rows,
        total_count=total_count,
        page=page,
        total_pages=total_pages,
        filters={
            "q": q, "risk": risk, "status": status, "format": fmt,
            "verify_status": verify_status, "case_status": case_status,
            "user": user_filter, "date_from": date_from, "date_to": date_to,
            "sort": sort,
        },
        is_admin=is_admin,
    )


@main_bp.route("/admin")
@admin_required
def admin_dashboard():
    """Administration dashboard: users, global stats, record management, and audit log."""
    db = get_db()
    q = request.args.get("q", "").strip()

    stats_row = db.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM users) AS total_users,
            (SELECT COUNT(*) FROM users WHERE is_active = 1) AS active_users,
            (SELECT COUNT(*) FROM users WHERE role = 'admin') AS admin_users,
            (SELECT COUNT(*) FROM analyses) AS total_analyses,
            (SELECT COALESCE(SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END), 0) FROM analyses) AS suspicious_analyses,
            (SELECT COUNT(*) FROM verification_logs) AS total_verifications,
            (SELECT COUNT(*) FROM cases) AS total_cases,
            (SELECT COUNT(*) FROM batch_jobs) AS total_batches,
            (SELECT COUNT(*) FROM comparisons) AS total_comparisons,
            (SELECT COUNT(*) FROM chain_of_custody) AS total_custody,
            (SELECT COALESCE(SUM(file_size_bytes), 0) FROM analyses) AS total_bytes
        """
    ).fetchone()

    users = db.execute(
        """
        SELECT u.id, u.username, u.email, u.full_name, u.role, u.is_active,
               u.created_at, u.last_login_at,
               COUNT(a.id) AS analysis_count,
               COALESCE(SUM(CASE WHEN a.is_suspicious = 1 THEN 1 ELSE 0 END), 0) AS suspicious_count
        FROM users u
        LEFT JOIN analyses a ON a.user_id = u.id
        GROUP BY u.id
        ORDER BY u.created_at ASC
        """
    ).fetchall()

    if q:
        like_q = f"%{q}%"
        analyses = db.execute(
            """
            SELECT a.id, a.case_ref, a.original_filename, a.image_format, a.indicator_score,
                   a.risk_level, a.is_suspicious, a.hash_match_status, a.created_at, u.username
            FROM analyses a
            JOIN users u ON u.id = a.user_id
            WHERE a.case_ref LIKE ? OR a.original_filename LIKE ? OR u.username LIKE ? OR a.sha256_hash LIKE ?
            ORDER BY a.created_at DESC
            LIMIT 100
            """,
            (like_q, like_q, like_q, like_q),
        ).fetchall()
    else:
        analyses = db.execute(
            """
            SELECT a.id, a.case_ref, a.original_filename, a.image_format, a.indicator_score,
                   a.risk_level, a.is_suspicious, a.hash_match_status, a.created_at, u.username
            FROM analyses a
            JOIN users u ON u.id = a.user_id
            ORDER BY a.created_at DESC
            LIMIT 100
            """
        ).fetchall()

    activity_logs = db.execute(
        """
        SELECT l.*, u.username
        FROM activity_logs l
        LEFT JOIN users u ON u.id = l.user_id
        ORDER BY l.created_at DESC, l.id DESC
        LIMIT 30
        """
    ).fetchall()

    chart_data = _build_dashboard_charts("", [])

    return render_template(
        "admin.html",
        stats=dict(stats_row),
        users=users,
        analyses=analyses,
        activity_logs=activity_logs,
        chart_data=chart_data,
        q=q,
    )


@main_bp.route("/admin/users/<int:user_id>/toggle-active", methods=("POST",))
@admin_required
def toggle_user_active(user_id: int):
    """Activate or deactivate a registered user account (cannot deactivate self)."""
    if user_id == g.user["id"]:
        flash("You cannot deactivate your own active administrator account.", "warning")
        return redirect(url_for("main.admin_dashboard"))

    db = get_db()
    user = db.execute("SELECT id, username, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)

    new_status = 0 if user["is_active"] else 1
    if new_status == 0 and user["role"] == "admin":
        active_admins = db.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]
        if active_admins <= 1:
            flash("At least one active administrator account must remain.", "danger")
            return redirect(url_for("main.admin_dashboard"))

    db.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_status, user_id))
    db.commit()

    log_activity(
        "USER_STATUS_CHANGED",
        f"Admin changed '{user['username']}' active status to {bool(new_status)}.",
        user_id=g.user["id"],
        target_type="user",
        target_id=user_id,
        ip_address=request.remote_addr,
    )
    flash(
        f"Account '{user['username']}' has been {'activated' if new_status else 'deactivated'}.",
        "success",
    )
    return redirect(url_for("main.admin_dashboard"))


@main_bp.route("/admin/users/<int:user_id>/toggle-role", methods=("POST",))
@admin_required
def toggle_user_role(user_id: int):
    """Promote an analyst to admin or demote an admin to analyst safely."""
    if user_id == g.user["id"]:
        flash("You cannot change your own role from this panel.", "warning")
        return redirect(url_for("main.admin_dashboard"))

    db = get_db()
    user = db.execute("SELECT id, username, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)

    new_role = "analyst" if user["role"] == "admin" else "admin"
    if new_role == "analyst":
        admin_count = db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1").fetchone()[0]
        if admin_count <= 1:
            flash("Cannot demote the last remaining active administrator.", "danger")
            return redirect(url_for("main.admin_dashboard"))

    db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    db.commit()

    log_activity(
        "USER_ROLE_CHANGED",
        f"Admin changed '{user['username']}' role to '{new_role}'.",
        user_id=g.user["id"],
        target_type="user",
        target_id=user_id,
        ip_address=request.remote_addr,
    )
    flash(f"User '{user['username']}' role updated to {new_role.title()}.", "success")
    return redirect(url_for("main.admin_dashboard"))
