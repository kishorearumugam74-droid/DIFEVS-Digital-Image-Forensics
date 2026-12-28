"""Advanced DIFEVS blueprint: Cases, Batch Analysis, Comparison, Heatmaps, Custody, Notifications."""

from __future__ import annotations

import io
import json
import uuid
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

from app.auth import login_required
from app.db import (
    create_notification,
    deserialize_analysis,
    generate_unique_code,
    get_db,
    log_activity,
    record_custody_event,
    utc_now_iso,
)
from app.forensic_engine import (
    LIMITATIONS_LIST,
    run_forensic_analysis,
    run_side_by_side_comparison,
)
from app.pdf_report import generate_batch_summary_pdf, generate_comparison_pdf
from app.utils import (
    FileValidationError,
    clean_display_filename,
    compute_sha256_bytes,
    validate_image_upload,
)

adv_bp = Blueprint("adv", __name__)

CASE_STATUSES = ("Open", "In Review", "Closed", "Archived")
CASE_PRIORITIES = ("Low", "Medium", "High", "Critical")


def _can_access_owner(owner_id: int) -> bool:
    return g.user is not None and (g.user["role"] == "admin" or owner_id == g.user["id"])


def _safe_unlink(folder: Path, filename: str | None) -> None:
    if not filename:
        return
    try:
        base = folder.resolve()
        target = (base / Path(filename).name).resolve()
        if target.parent == base and target.is_file():
            target.unlink()
    except OSError:
        pass


def _persist_single_analysis(
    raw_bytes: bytes,
    original_filename: str,
    *,
    ela_quality: int = 90,
    case_id: int | None = None,
    batch_id: int | None = None,
    expected_hash: str = "",
) -> tuple[int, dict[str, Any]]:
    """Validate, store, analyze, persist, and log custody for one evidence image."""
    fmt, mime_type, width, height, color_mode = validate_image_upload(
        raw_bytes=raw_bytes,
        filename=original_filename,
        max_bytes=int(current_app.config["MAX_CONTENT_LENGTH"]),
        max_pixels=int(current_app.config["MAX_IMAGE_PIXELS"]),
    )

    display_name = clean_display_filename(original_filename)
    sha256_hash = compute_sha256_bytes(raw_bytes)
    hash_match_status = "not_provided"
    if expected_hash:
        from app.utils import safe_compare_hash

        hash_match_status = "matched" if safe_compare_hash(sha256_hash, expected_hash) else "mismatched"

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
    del raw_bytes

    try:
        result, artifacts = run_forensic_analysis(
            source_path=stored_path,
            original_filename=original_filename,
            file_size_bytes=file_size_bytes,
            output_dir=output_dir,
            case_prefix=file_token,
            ela_quality=ela_quality,
        )
    except Exception:
        _safe_unlink(upload_dir, stored_filename)
        _safe_unlink(output_dir, f"{file_token}_ela.png")
        _safe_unlink(output_dir, f"{file_token}_heatmap.png")
        _safe_unlink(output_dir, f"{file_token}_copymove.png")
        raise

    case_ref = generate_unique_code("DIF")
    evidence_id = generate_unique_code("EVD")
    report_id = generate_unique_code("RPT")
    now = utc_now_iso()
    db = get_db()

    cursor = db.execute(
        """
        INSERT INTO analyses (
            case_ref, evidence_id, report_id, user_id, case_id, batch_id, uploaded_by_username,
            original_filename, stored_filename, ela_filename, heatmap_filename, copymove_filename,
            sha256_hash, expected_hash, hash_match_status,
            file_size_bytes, image_format, mime_type, width, height, color_mode,
            indicator_score, risk_level, verdict, is_suspicious,
            ela_mean, ela_std, ela_max, ela_p99, ela_block_ratio,
            copymove_matches, copymove_clusters, metadata_flags_count,
            summary_notes, metadata_json, findings_json, indicators_json,
            analysis_stats_json, created_at
        ) VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        """,
        (
            case_ref,
            evidence_id,
            report_id,
            g.user["id"],
            case_id,
            batch_id,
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
        description=f"Evidence '{display_name}' ({fmt}, {width}×{height} px, {file_size_bytes} bytes) ingested.",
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
    if case_id is not None:
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
    db.commit()

    return analysis_id, {
        "id": analysis_id,
        "case_ref": case_ref,
        "evidence_id": evidence_id,
        "report_id": report_id,
        "filename": display_name,
        "format": fmt,
        "width": width,
        "height": height,
        "sha256": sha256_hash,
        "score": result.indicator_score,
        "risk_level": result.risk_level,
        "is_suspicious": result.is_suspicious,
    }


# ==============================================================================
# FEATURE 4: CASE MANAGEMENT SYSTEM
# ==============================================================================
@adv_bp.route("/cases")
@login_required
def cases_list():
    """List, search, and filter investigation cases."""
    db = get_db()
    is_admin = g.user["role"] == "admin"

    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    priority = request.args.get("priority", "").strip()

    clauses: list[str] = []
    params: list[Any] = []
    if not is_admin:
        clauses.append("c.created_by = ?")
        params.append(g.user["id"])
    if q:
        like_q = f"%{q}%"
        clauses.append("(c.case_code LIKE ? OR c.title LIKE ? OR c.description LIKE ? OR u.username LIKE ?)")
        params.extend([like_q, like_q, like_q, like_q])
    if status in CASE_STATUSES:
        clauses.append("c.status = ?")
        params.append(status)
    if priority in CASE_PRIORITIES:
        clauses.append("c.priority = ?")
        params.append(priority)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = db.execute(
        f"""
        SELECT c.*, u.username,
               (SELECT COUNT(*) FROM analyses a WHERE a.case_id = c.id) AS evidence_count,
               (SELECT COUNT(*) FROM analyses a WHERE a.case_id = c.id AND a.is_suspicious = 1) AS suspicious_count
        FROM cases c
        JOIN users u ON u.id = c.created_by
        {where_sql}
        ORDER BY c.updated_at DESC, c.id DESC
        """,
        params,
    ).fetchall()

    return render_template(
        "cases.html",
        cases=rows,
        statuses=CASE_STATUSES,
        priorities=CASE_PRIORITIES,
        filters={"q": q, "status": status, "priority": priority},
    )


@adv_bp.route("/cases/new", methods=("POST",))
@login_required
def create_case():
    """Create a new investigation case with a unique Case ID."""
    title = request.form.get("title", "").strip()[:140]
    description = request.form.get("description", "").strip()[:2000]
    priority = request.form.get("priority", "Medium").strip()
    if priority not in CASE_PRIORITIES:
        priority = "Medium"

    if not title:
        flash("Please provide a title for the investigation case.", "danger")
        return redirect(url_for("adv.cases_list"))

    case_code = generate_unique_code("CASE")
    now = utc_now_iso()
    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO cases (case_code, title, description, status, priority, created_by, created_at, updated_at)
        VALUES (?, ?, ?, 'Open', ?, ?, ?, ?)
        """,
        (case_code, title, description, priority, g.user["id"], now, now),
    )
    case_id = cursor.lastrowid
    db.commit()

    log_activity(
        "CASE_CREATED",
        f"Created investigation case {case_code}: '{title}' (Priority: {priority}).",
        user_id=g.user["id"],
        target_type="case",
        target_id=case_id,
        ip_address=request.remote_addr,
    )
    create_notification(
        user_id=g.user["id"],
        category="info",
        title="New Investigation Case Created",
        message=f"{case_code} — {title} ({priority} priority).",
        link_url=url_for("adv.case_detail", case_id=case_id),
    )
    flash(f"Investigation case {case_code} created successfully.", "success")
    return redirect(url_for("adv.case_detail", case_id=case_id))


@adv_bp.route("/cases/<int:case_id>")
@login_required
def case_detail(case_id: int):
    """Display full investigation case details, linked evidence, notes, and custody trail."""
    db = get_db()
    case = db.execute(
        """
        SELECT c.*, u.username, u.full_name
        FROM cases c
        JOIN users u ON u.id = c.created_by
        WHERE c.id = ?
        """,
        (case_id,),
    ).fetchone()
    if case is None:
        abort(404)
    if not _can_access_owner(case["created_by"]):
        abort(403)

    evidence = db.execute(
        """
        SELECT a.*, u.username
        FROM analyses a
        JOIN users u ON u.id = a.user_id
        WHERE a.case_id = ?
        ORDER BY a.created_at DESC, a.id DESC
        """,
        (case_id,),
    ).fetchall()

    # Unassigned evidence owned by user (or all for admin) available to attach
    if g.user["role"] == "admin":
        available = db.execute(
            "SELECT id, case_ref, evidence_id, original_filename, risk_level FROM analyses "
            "WHERE case_id IS NULL ORDER BY created_at DESC LIMIT 100"
        ).fetchall()
    else:
        available = db.execute(
            "SELECT id, case_ref, evidence_id, original_filename, risk_level FROM analyses "
            "WHERE case_id IS NULL AND user_id = ? ORDER BY created_at DESC LIMIT 100",
            (g.user["id"],),
        ).fetchall()

    notes = db.execute(
        """
        SELECT n.*, u.username, u.full_name
        FROM case_notes n
        LEFT JOIN users u ON u.id = n.user_id
        WHERE n.case_id = ?
        ORDER BY n.created_at DESC, n.id DESC
        """,
        (case_id,),
    ).fetchall()

    comparisons = db.execute(
        "SELECT * FROM comparisons WHERE case_id = ? ORDER BY created_at DESC",
        (case_id,),
    ).fetchall()

    ev_ids = [r["id"] for r in evidence]
    custody_events = []
    if ev_ids:
        placeholders = ",".join("?" for _ in ev_ids)
        custody_events = db.execute(
            f"SELECT * FROM chain_of_custody WHERE analysis_id IN ({placeholders}) ORDER BY created_at DESC, id DESC LIMIT 40",
            ev_ids,
        ).fetchall()

    return render_template(
        "case_detail.html",
        case=case,
        evidence=evidence,
        available=available,
        notes=notes,
        comparisons=comparisons,
        custody_events=custody_events,
        statuses=CASE_STATUSES,
        priorities=CASE_PRIORITIES,
    )


@adv_bp.route("/cases/<int:case_id>/update", methods=("POST",))
@login_required
def update_case(case_id: int):
    """Update case status, priority, title, or description."""
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        abort(404)
    if not _can_access_owner(case["created_by"]):
        abort(403)

    status = request.form.get("status", case["status"]).strip()
    priority = request.form.get("priority", case["priority"]).strip()
    title = request.form.get("title", case["title"]).strip()[:140] or case["title"]
    description = request.form.get("description", case["description"]).strip()[:2000]
    if status not in CASE_STATUSES:
        status = case["status"]
    if priority not in CASE_PRIORITIES:
        priority = case["priority"]

    db.execute(
        "UPDATE cases SET title = ?, description = ?, status = ?, priority = ?, updated_at = ? WHERE id = ?",
        (title, description, status, priority, utc_now_iso(), case_id),
    )
    db.commit()
    log_activity(
        "CASE_UPDATED",
        f"Updated case {case['case_code']} (Status: {status}, Priority: {priority}).",
        user_id=g.user["id"],
        target_type="case",
        target_id=case_id,
        ip_address=request.remote_addr,
    )
    flash(f"Case {case['case_code']} updated.", "success")
    return redirect(url_for("adv.case_detail", case_id=case_id))


@adv_bp.route("/cases/<int:case_id>/notes", methods=("POST",))
@login_required
def add_case_note(case_id: int):
    """Append an investigation note to a case."""
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        abort(404)
    if not _can_access_owner(case["created_by"]):
        abort(403)

    note = request.form.get("note", "").strip()[:2000]
    if not note:
        flash("Investigation note cannot be empty.", "warning")
        return redirect(url_for("adv.case_detail", case_id=case_id))

    now = utc_now_iso()
    db.execute(
        "INSERT INTO case_notes (case_id, user_id, note, created_at) VALUES (?, ?, ?, ?)",
        (case_id, g.user["id"], note, now),
    )
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
    db.commit()
    flash("Investigation note added.", "success")
    return redirect(url_for("adv.case_detail", case_id=case_id))


@adv_bp.route("/cases/<int:case_id>/attach", methods=("POST",))
@login_required
def attach_evidence(case_id: int):
    """Attach an existing analyzed evidence record to a case."""
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        abort(404)
    if not _can_access_owner(case["created_by"]):
        abort(403)

    analysis_id = request.form.get("analysis_id", type=int)
    if not analysis_id:
        flash("Select an evidence item to attach.", "warning")
        return redirect(url_for("adv.case_detail", case_id=case_id))

    ev = db.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if ev is None or not _can_access_owner(ev["user_id"]):
        abort(403)

    db.execute("UPDATE analyses SET case_id = ? WHERE id = ?", (case_id, analysis_id))
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (utc_now_iso(), case_id))
    db.commit()

    record_custody_event(
        evidence_id=ev["evidence_id"] or f"EVD-{ev['case_ref']}",
        analysis_id=analysis_id,
        case_ref=ev["case_ref"],
        user_id=g.user["id"],
        actor_username=g.user["username"],
        event_type="CASE_LINKED",
        description=f"Evidence linked to investigation case {case['case_code']} ('{case['title']}').",
        sha256_hash=ev["sha256_hash"],
        ip_address=request.remote_addr,
    )
    flash(f"Evidence {ev['evidence_id'] or ev['case_ref']} attached to {case['case_code']}.", "success")
    return redirect(url_for("adv.case_detail", case_id=case_id))


@adv_bp.route("/cases/<int:case_id>/detach/<int:analysis_id>", methods=("POST",))
@login_required
def detach_evidence(case_id: int, analysis_id: int):
    """Unlink an evidence item from a case without deleting the evidence or custody log."""
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        abort(404)
    if not _can_access_owner(case["created_by"]):
        abort(403)

    ev = db.execute("SELECT * FROM analyses WHERE id = ? AND case_id = ?", (analysis_id, case_id)).fetchone()
    if ev is None:
        abort(404)

    db.execute("UPDATE analyses SET case_id = NULL WHERE id = ?", (analysis_id,))
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (utc_now_iso(), case_id))
    db.commit()

    record_custody_event(
        evidence_id=ev["evidence_id"] or f"EVD-{ev['case_ref']}",
        analysis_id=analysis_id,
        case_ref=ev["case_ref"],
        user_id=g.user["id"],
        actor_username=g.user["username"],
        event_type="CASE_UNLINKED",
        description=f"Evidence unlinked from investigation case {case['case_code']}.",
        sha256_hash=ev["sha256_hash"],
        ip_address=request.remote_addr,
    )
    flash("Evidence unlinked from case.", "info")
    return redirect(url_for("adv.case_detail", case_id=case_id))


# ==============================================================================
# FEATURE 3: BATCH IMAGE ANALYSIS
# ==============================================================================
@adv_bp.route("/batch", methods=("GET", "POST"))
@login_required
def batch_analysis():
    """Upload multiple images, validate each independently, analyze, and summarize."""
    db = get_db()
    is_admin = g.user["role"] == "admin"
    max_mb = int(current_app.config["MAX_UPLOAD_MB"])

    if is_admin:
        cases = db.execute("SELECT id, case_code, title FROM cases ORDER BY updated_at DESC LIMIT 100").fetchall()
        batches = db.execute(
            "SELECT b.*, u.username FROM batch_jobs b JOIN users u ON u.id = b.user_id ORDER BY b.created_at DESC LIMIT 20"
        ).fetchall()
    else:
        cases = db.execute(
            "SELECT id, case_code, title FROM cases WHERE created_by = ? ORDER BY updated_at DESC LIMIT 100",
            (g.user["id"],),
        ).fetchall()
        batches = db.execute(
            "SELECT b.*, u.username FROM batch_jobs b JOIN users u ON u.id = b.user_id WHERE b.user_id = ? ORDER BY b.created_at DESC LIMIT 20",
            (g.user["id"],),
        ).fetchall()

    if request.method == "POST":
        files = [f for f in request.files.getlist("evidence_images") if f and f.filename]
        if not files:
            flash("Please select one or more JPG, JPEG, or PNG images for batch analysis.", "danger")
            return render_template("batch.html", cases=cases, batches=batches, max_mb=max_mb), 400
        if len(files) > 20:
            flash("Batch limit is 20 images per upload to ensure responsive processing.", "warning")
            return render_template("batch.html", cases=cases, batches=batches, max_mb=max_mb), 400

        case_id = request.form.get("case_id", type=int) or None
        if case_id is not None:
            case_row = db.execute("SELECT id, created_by FROM cases WHERE id = ?", (case_id,)).fetchone()
            if case_row is None or not _can_access_owner(case_row["created_by"]):
                abort(403)

        try:
            ela_quality = int(request.form.get("ela_quality", 90))
        except ValueError:
            ela_quality = 90
        if ela_quality not in (75, 80, 85, 90, 95):
            ela_quality = 90

        batch_ref = generate_unique_code("BAT")
        now = utc_now_iso()
        cur = db.execute(
            """
            INSERT INTO batch_jobs (batch_ref, user_id, case_id, total_files, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (batch_ref, g.user["id"], case_id, len(files), now),
        )
        batch_id = cur.lastrowid
        db.commit()

        succeeded = 0
        failed_items: list[dict[str, str]] = []
        suspicious = 0

        for fobj in files:
            raw_bytes = fobj.read()
            fname = clean_display_filename(fobj.filename)
            try:
                _aid, meta = _persist_single_analysis(
                    raw_bytes,
                    fobj.filename,
                    ela_quality=ela_quality,
                    case_id=case_id,
                    batch_id=batch_id,
                )
                succeeded += 1
                if meta["is_suspicious"]:
                    suspicious += 1
            except FileValidationError as exc:
                failed_items.append({"filename": fname, "error": str(exc)})
            except Exception as exc:
                current_app.logger.exception("Batch item failed (%s): %s", fname, exc)
                failed_items.append({"filename": fname, "error": "Unexpected error during analysis."})

        db.execute(
            """
            UPDATE batch_jobs
            SET succeeded_count = ?, failed_count = ?, suspicious_count = ?, summary_json = ?
            WHERE id = ?
            """,
            (succeeded, len(failed_items), suspicious, json.dumps(failed_items), batch_id),
        )
        db.commit()

        log_activity(
            "BATCH_ANALYZED",
            f"Batch {batch_ref}: {succeeded}/{len(files)} succeeded, {len(failed_items)} rejected, {suspicious} suspicious.",
            user_id=g.user["id"],
            target_type="batch",
            target_id=batch_id,
            ip_address=request.remote_addr,
        )
        create_notification(
            user_id=g.user["id"],
            category="warning" if suspicious > 0 or failed_items else "success",
            title=f"Batch Analysis Complete ({batch_ref})",
            message=f"{succeeded}/{len(files)} analyzed · {suspicious} flagged · {len(failed_items)} rejected.",
            link_url=url_for("adv.batch_detail", batch_id=batch_id),
        )
        flash(
            f"Batch {batch_ref} completed: {succeeded} analyzed, {len(failed_items)} rejected, {suspicious} flagged for review.",
            "success" if not failed_items else "warning",
        )
        return redirect(url_for("adv.batch_detail", batch_id=batch_id))

    return render_template("batch.html", cases=cases, batches=batches, max_mb=max_mb)


@adv_bp.route("/batch/<int:batch_id>")
@login_required
def batch_detail(batch_id: int):
    """Display summary and individual results for a completed batch job."""
    db = get_db()
    batch = db.execute(
        "SELECT b.*, u.username, c.case_code, c.title AS case_title "
        "FROM batch_jobs b JOIN users u ON u.id = b.user_id "
        "LEFT JOIN cases c ON c.id = b.case_id WHERE b.id = ?",
        (batch_id,),
    ).fetchone()
    if batch is None:
        abort(404)
    if not _can_access_owner(batch["user_id"]):
        abort(403)

    analyses = db.execute(
        "SELECT * FROM analyses WHERE batch_id = ? ORDER BY indicator_score DESC, id ASC",
        (batch_id,),
    ).fetchall()
    try:
        failed_items = json.loads(batch["summary_json"] or "[]")
    except json.JSONDecodeError:
        failed_items = []

    return render_template("batch_detail.html", batch=batch, analyses=analyses, failed_items=failed_items)


@adv_bp.route("/batch/<int:batch_id>/pdf")
@login_required
def batch_pdf(batch_id: int):
    """Download the PDF summary report for a batch analysis job."""
    db = get_db()
    batch = db.execute(
        "SELECT b.*, u.username, u.full_name FROM batch_jobs b JOIN users u ON u.id = b.user_id WHERE b.id = ?",
        (batch_id,),
    ).fetchone()
    if batch is None:
        abort(404)
    if not _can_access_owner(batch["user_id"]):
        abort(403)

    analyses = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM analyses WHERE batch_id = ? ORDER BY indicator_score DESC, id ASC",
            (batch_id,),
        ).fetchall()
    ]
    try:
        failed_items = json.loads(batch["summary_json"] or "[]")
    except json.JSONDecodeError:
        failed_items = []

    pdf_bytes = generate_batch_summary_pdf(
        batch=dict(batch),
        analyses=analyses,
        failed_items=failed_items,
        analyst_name=batch["full_name"] or batch["username"],
    )
    log_activity(
        "BATCH_PDF_EXPORTED",
        f"Exported batch summary PDF for {batch['batch_ref']}.",
        user_id=g.user["id"],
        target_type="batch",
        target_id=batch_id,
        ip_address=request.remote_addr,
    )
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{batch['batch_ref']}_batch_report.pdf",
    )


# ==============================================================================
# FEATURE 6: SIDE-BY-SIDE IMAGE COMPARISON
# ==============================================================================
@adv_bp.route("/compare", methods=("GET", "POST"))
@login_required
def compare_images():
    """Upload original & suspected images for side-by-side structural & metadata diff."""
    db = get_db()
    is_admin = g.user["role"] == "admin"
    max_mb = int(current_app.config["MAX_UPLOAD_MB"])

    if is_admin:
        cases = db.execute("SELECT id, case_code, title FROM cases ORDER BY updated_at DESC LIMIT 100").fetchall()
        comparisons = db.execute(
            "SELECT c.*, u.username FROM comparisons c JOIN users u ON u.id = c.user_id ORDER BY c.created_at DESC LIMIT 20"
        ).fetchall()
    else:
        cases = db.execute(
            "SELECT id, case_code, title FROM cases WHERE created_by = ? ORDER BY updated_at DESC LIMIT 100",
            (g.user["id"],),
        ).fetchall()
        comparisons = db.execute(
            "SELECT c.*, u.username FROM comparisons c JOIN users u ON u.id = c.user_id WHERE c.user_id = ? ORDER BY c.created_at DESC LIMIT 20",
            (g.user["id"],),
        ).fetchall()

    if request.method == "POST":
        orig_file = request.files.get("original_image")
        susp_file = request.files.get("suspected_image")
        if not orig_file or not orig_file.filename or not susp_file or not susp_file.filename:
            flash("Please upload both an Original Reference image and a Suspected image.", "danger")
            return render_template("compare.html", cases=cases, comparisons=comparisons, max_mb=max_mb), 400

        case_id = request.form.get("case_id", type=int) or None
        if case_id is not None:
            case_row = db.execute("SELECT id, created_by FROM cases WHERE id = ?", (case_id,)).fetchone()
            if case_row is None or not _can_access_owner(case_row["created_by"]):
                abort(403)

        orig_bytes = orig_file.read()
        susp_bytes = susp_file.read()
        max_bytes = int(current_app.config["MAX_CONTENT_LENGTH"])
        max_px = int(current_app.config["MAX_IMAGE_PIXELS"])

        try:
            o_fmt, _, o_w, o_h, _ = validate_image_upload(orig_bytes, orig_file.filename, max_bytes, max_px)
            s_fmt, _, s_w, s_h, _ = validate_image_upload(susp_bytes, susp_file.filename, max_bytes, max_px)
        except FileValidationError as exc:
            flash(str(exc), "danger")
            return render_template("compare.html", cases=cases, comparisons=comparisons, max_mb=max_mb), 400

        compare_dir = Path(current_app.config["COMPARE_FOLDER"])
        compare_dir.mkdir(parents=True, exist_ok=True)
        token = uuid.uuid4().hex
        o_stored = f"{token}_orig.{'jpg' if o_fmt == 'JPEG' else 'png'}"
        s_stored = f"{token}_susp.{'jpg' if s_fmt == 'JPEG' else 'png'}"
        (compare_dir / o_stored).write_bytes(orig_bytes)
        (compare_dir / s_stored).write_bytes(susp_bytes)

        o_sha = compute_sha256_bytes(orig_bytes)
        s_sha = compute_sha256_bytes(susp_bytes)
        o_size = len(orig_bytes)
        s_size = len(susp_bytes)
        del orig_bytes, susp_bytes
        o_name = clean_display_filename(orig_file.filename)
        s_name = clean_display_filename(susp_file.filename)

        try:
            comp_data, art = run_side_by_side_comparison(
                orig_path=compare_dir / o_stored,
                orig_filename=orig_file.filename,
                orig_size=o_size,
                orig_sha256=o_sha,
                susp_path=compare_dir / s_stored,
                susp_filename=susp_file.filename,
                susp_size=s_size,
                susp_sha256=s_sha,
                output_dir=compare_dir,
                comp_prefix=token,
            )
        except MemoryError:
            import gc
            _safe_unlink(compare_dir, o_stored)
            _safe_unlink(compare_dir, s_stored)
            _safe_unlink(compare_dir, f"{token}_diff.png")
            _safe_unlink(compare_dir, f"{token}_diff_heatmap.png")
            gc.collect()
            flash("Server ran low on memory while comparing these images. Please try smaller images.", "danger")
            return render_template("compare.html", cases=cases, comparisons=comparisons, max_mb=max_mb), 500
        except Exception as exc:
            _safe_unlink(compare_dir, o_stored)
            _safe_unlink(compare_dir, s_stored)
            _safe_unlink(compare_dir, f"{token}_diff.png")
            _safe_unlink(compare_dir, f"{token}_diff_heatmap.png")
            current_app.logger.exception("Comparison failed: %s", exc)
            flash("Unable to complete image comparison. Ensure both images are valid.", "danger")
            return render_template("compare.html", cases=cases, comparisons=comparisons, max_mb=max_mb), 500

        comp_ref = generate_unique_code("CMP")
        cur = db.execute(
            """
            INSERT INTO comparisons (
                comp_ref, user_id, case_id,
                orig_filename, orig_stored, orig_sha256, orig_width, orig_height, orig_format, orig_size_bytes,
                susp_filename, susp_stored, susp_sha256, susp_width, susp_height, susp_format, susp_size_bytes,
                diff_filename, heatmap_filename,
                ssim_score, psnr_db, mse_score, changed_pixel_pct, hashes_identical,
                metrics_json, metadata_diff_json, findings_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                comp_ref, g.user["id"], case_id,
                o_name, o_stored, o_sha, o_w, o_h, o_fmt, o_size,
                s_name, s_stored, s_sha, s_w, s_h, s_fmt, s_size,
                art["diff"], art["heatmap"],
                comp_data["ssim"], comp_data["psnr_db"], comp_data["mse"],
                comp_data["changed_pixel_pct"], 1 if comp_data["hashes_identical"] else 0,
                json.dumps(comp_data),
                json.dumps(comp_data["metadata_diff"]),
                json.dumps(comp_data["findings"]),
                utc_now_iso(),
            ),
        )
        comp_id = cur.lastrowid
        db.commit()

        log_activity(
            "IMAGE_COMPARED",
            f"Comparison {comp_ref}: '{o_name}' vs '{s_name}' (SSIM={comp_data['ssim']:.4f}, Identical={comp_data['hashes_identical']}).",
            user_id=g.user["id"],
            target_type="comparison",
            target_id=comp_id,
            ip_address=request.remote_addr,
        )
        create_notification(
            user_id=g.user["id"],
            category="success" if comp_data["hashes_identical"] else "warning",
            title=f"Comparison Complete ({comp_ref})",
            message=(
                "Files are byte-for-byte identical."
                if comp_data["hashes_identical"]
                else f"Differences found: SSIM={comp_data['ssim']:.4f}, {comp_data['changed_pixel_pct']:.2f}% changed pixels."
            ),
            link_url=url_for("adv.compare_detail", comp_id=comp_id),
        )
        return redirect(url_for("adv.compare_detail", comp_id=comp_id))

    return render_template("compare.html", cases=cases, comparisons=comparisons, max_mb=max_mb)


@adv_bp.route("/compare/<int:comp_id>")
@login_required
def compare_detail(comp_id: int):
    """Display full side-by-side comparison report."""
    db = get_db()
    row = db.execute(
        "SELECT c.*, u.username, cs.case_code, cs.title AS case_title "
        "FROM comparisons c JOIN users u ON u.id = c.user_id "
        "LEFT JOIN cases cs ON cs.id = c.case_id WHERE c.id = ?",
        (comp_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if not _can_access_owner(row["user_id"]):
        abort(403)

    comp = dict(row)
    comp["metrics"] = json.loads(comp["metrics_json"] or "{}")
    comp["metadata_diff"] = json.loads(comp["metadata_diff_json"] or "{}")
    comp["findings"] = json.loads(comp["findings_json"] or "[]")
    return render_template("compare_detail.html", comp=comp)


@adv_bp.route("/compare-media/<int:comp_id>/<kind>")
@login_required
def serve_compare_media(comp_id: int, kind: str):
    """Serve protected comparison images."""
    col_map = {
        "orig": "orig_stored",
        "susp": "susp_stored",
        "diff": "diff_filename",
        "heatmap": "heatmap_filename",
    }
    if kind not in col_map:
        abort(404)
    db = get_db()
    row = db.execute(
        "SELECT user_id, orig_stored, susp_stored, diff_filename, heatmap_filename FROM comparisons WHERE id = ?",
        (comp_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if not _can_access_owner(row["user_id"]):
        abort(403)

    base = Path(current_app.config["COMPARE_FOLDER"]).resolve()
    target = (base / Path(row[col_map[kind]]).name).resolve()
    if target.parent != base or not target.is_file():
        abort(404)
    mime = "image/jpeg" if target.suffix.lower() in (".jpg", ".jpeg") else "image/png"
    resp = send_file(target, mimetype=mime, as_attachment=request.args.get("download") == "1")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@adv_bp.route("/compare/<int:comp_id>/pdf")
@login_required
def compare_pdf(comp_id: int):
    """Download PDF report for a side-by-side comparison."""
    db = get_db()
    row = db.execute(
        "SELECT c.*, u.username, u.full_name FROM comparisons c JOIN users u ON u.id = c.user_id WHERE c.id = ?",
        (comp_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if not _can_access_owner(row["user_id"]):
        abort(403)

    pdf_bytes = generate_comparison_pdf(
        comp=dict(row),
        compare_folder=Path(current_app.config["COMPARE_FOLDER"]),
        analyst_name=row["full_name"] or row["username"],
    )
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{row['comp_ref']}_comparison_report.pdf",
    )


# ==============================================================================
# FEATURE 1: DEDICATED SUSPICIOUS REGION HEATMAP VISUALIZATION
# ==============================================================================
@adv_bp.route("/heatmap/<int:analysis_id>")
@login_required
def heatmap_view(analysis_id: int):
    """Dedicated side-by-side suspicious region heatmap viewer with download support."""
    db = get_db()
    row = db.execute(
        "SELECT a.*, u.username FROM analyses a JOIN users u ON u.id = a.user_id WHERE a.id = ?",
        (analysis_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if not _can_access_owner(row["user_id"]):
        abort(403)

    analysis = deserialize_analysis(row)
    return render_template("heatmap.html", analysis=analysis, limitations=LIMITATIONS_LIST)


# ==============================================================================
# FEATURE 2: CHAIN OF CUSTODY EXPLORER
# ==============================================================================
@adv_bp.route("/custody")
@login_required
def custody_log():
    """Browse the chronological, immutable Chain of Custody audit ledger."""
    db = get_db()
    is_admin = g.user["role"] == "admin"

    q = request.args.get("q", "").strip()
    event_type = request.args.get("event_type", "").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    clauses: list[str] = []
    params: list[Any] = []
    if not is_admin:
        clauses.append("user_id = ?")
        params.append(g.user["id"])
    if q:
        like_q = f"%{q}%"
        clauses.append("(evidence_id LIKE ? OR case_ref LIKE ? OR actor_username LIKE ? OR description LIKE ? OR sha256_hash LIKE ?)")
        params.extend([like_q, like_q, like_q, like_q, like_q])
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if date_from:
        clauses.append("substr(created_at, 1, 10) >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("substr(created_at, 1, 10) <= ?")
        params.append(date_to)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    events = db.execute(
        f"SELECT * FROM chain_of_custody {where_sql} ORDER BY created_at DESC, id DESC LIMIT 200",
        params,
    ).fetchall()

    distinct_types = [
        r[0]
        for r in db.execute("SELECT DISTINCT event_type FROM chain_of_custody ORDER BY event_type").fetchall()
    ]

    return render_template(
        "custody.html",
        events=events,
        distinct_types=distinct_types,
        filters={"q": q, "event_type": event_type, "date_from": date_from, "date_to": date_to},
    )


# ==============================================================================
# FEATURE 9: NOTIFICATION SYSTEM
# ==============================================================================
@adv_bp.route("/notifications")
@login_required
def notifications():
    """List persistent user notifications."""
    db = get_db()
    items = db.execute(
        "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 100",
        (g.user["id"],),
    ).fetchall()
    return render_template("notifications.html", items=items)


@adv_bp.route("/notifications/read-all", methods=("POST",))
@login_required
def mark_all_notifications_read():
    """Mark all notifications for the current user as read."""
    db = get_db()
    db.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (g.user["id"],))
    db.commit()
    flash("All notifications marked as read.", "info")
    return redirect(request.referrer or url_for("adv.notifications"))


@adv_bp.route("/notifications/<int:notif_id>/read", methods=("POST",))
@login_required
def mark_notification_read(notif_id: int):
    """Mark a single notification as read and redirect to its target if safe."""
    db = get_db()
    row = db.execute(
        "SELECT * FROM notifications WHERE id = ? AND user_id = ?",
        (notif_id, g.user["id"]),
    ).fetchone()
    if row is None:
        abort(404)
    db.execute("UPDATE notifications SET is_read = 1 WHERE id = ?", (notif_id,))
    db.commit()
    target = row["link_url"]
    if target and target.startswith("/") and not target.startswith("//"):
        return redirect(target)
    return redirect(url_for("adv.notifications"))
