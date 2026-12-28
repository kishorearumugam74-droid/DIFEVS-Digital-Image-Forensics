"""SQLite database initialization, safe migrations, connection lifecycle, and audit helpers."""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, current_app, g

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst' CHECK (role IN ('analyst', 'admin')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_code TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'In Review', 'Closed', 'Archived')),
    priority TEXT NOT NULL DEFAULT 'Medium' CHECK (priority IN ('Low', 'Medium', 'High', 'Critical')),
    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cases_created_by ON cases(created_by);
CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);

CREATE TABLE IF NOT EXISTS case_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    user_id INTEGER,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_case_notes_case_id ON case_notes(case_id);

CREATE TABLE IF NOT EXISTS batch_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_ref TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    case_id INTEGER,
    total_files INTEGER NOT NULL DEFAULT 0,
    succeeded_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    suspicious_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_ref TEXT NOT NULL UNIQUE,
    evidence_id TEXT,
    report_id TEXT,
    user_id INTEGER NOT NULL,
    case_id INTEGER,
    batch_id INTEGER,
    uploaded_by_username TEXT,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL,
    ela_filename TEXT NOT NULL,
    heatmap_filename TEXT NOT NULL,
    copymove_filename TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    expected_hash TEXT,
    hash_match_status TEXT NOT NULL DEFAULT 'not_provided',
    file_size_bytes INTEGER NOT NULL,
    image_format TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    color_mode TEXT NOT NULL,
    indicator_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('Low', 'Moderate', 'Elevated', 'High')),
    verdict TEXT NOT NULL,
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    ela_mean REAL NOT NULL,
    ela_std REAL NOT NULL,
    ela_max REAL NOT NULL,
    ela_p99 REAL NOT NULL,
    ela_block_ratio REAL NOT NULL,
    copymove_matches INTEGER NOT NULL DEFAULT 0,
    copymove_clusters INTEGER NOT NULL DEFAULT 0,
    metadata_flags_count INTEGER NOT NULL DEFAULT 0,
    summary_notes TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    findings_json TEXT NOT NULL DEFAULT '[]',
    indicators_json TEXT NOT NULL DEFAULT '[]',
    analysis_stats_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_analyses_user_id ON analyses(user_id);
CREATE INDEX IF NOT EXISTS idx_analyses_sha256 ON analyses(sha256_hash);
CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_risk ON analyses(risk_level);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id INTEGER,
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_activity_created_at ON activity_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS verification_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL,
    user_id INTEGER,
    method TEXT NOT NULL CHECK (method IN ('upload_hash', 'file_compare', 'hash_compare', 'disk_integrity')),
    submitted_hash TEXT NOT NULL,
    stored_hash TEXT NOT NULL,
    is_match INTEGER NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (analysis_id) REFERENCES analyses(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS chain_of_custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    analysis_id INTEGER,
    case_ref TEXT NOT NULL,
    user_id INTEGER,
    actor_username TEXT NOT NULL DEFAULT 'system',
    event_type TEXT NOT NULL,
    description TEXT NOT NULL,
    sha256_hash TEXT NOT NULL DEFAULT '',
    ip_address TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_coc_evidence_id ON chain_of_custody(evidence_id);
CREATE INDEX IF NOT EXISTS idx_coc_analysis_id ON chain_of_custody(analysis_id);
CREATE INDEX IF NOT EXISTS idx_coc_case_ref ON chain_of_custody(case_ref);
CREATE INDEX IF NOT EXISTS idx_coc_created_at ON chain_of_custody(created_at DESC);

-- Enforce append-only immutability on historical Chain of Custody records
CREATE TRIGGER IF NOT EXISTS trg_coc_no_update
BEFORE UPDATE ON chain_of_custody
BEGIN
    SELECT RAISE(ABORT, 'Chain of custody records are immutable and cannot be modified.');
END;

CREATE TRIGGER IF NOT EXISTS trg_coc_no_delete
BEFORE DELETE ON chain_of_custody
BEGIN
    SELECT RAISE(ABORT, 'Chain of custody records are immutable and cannot be deleted.');
END;

CREATE TABLE IF NOT EXISTS comparisons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    comp_ref TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    case_id INTEGER,
    orig_filename TEXT NOT NULL,
    orig_stored TEXT NOT NULL,
    orig_sha256 TEXT NOT NULL,
    orig_width INTEGER NOT NULL,
    orig_height INTEGER NOT NULL,
    orig_format TEXT NOT NULL,
    orig_size_bytes INTEGER NOT NULL,
    susp_filename TEXT NOT NULL,
    susp_stored TEXT NOT NULL,
    susp_sha256 TEXT NOT NULL,
    susp_width INTEGER NOT NULL,
    susp_height INTEGER NOT NULL,
    susp_format TEXT NOT NULL,
    susp_size_bytes INTEGER NOT NULL,
    diff_filename TEXT NOT NULL,
    heatmap_filename TEXT NOT NULL,
    ssim_score REAL NOT NULL,
    psnr_db REAL NOT NULL,
    mse_score REAL NOT NULL,
    changed_pixel_pct REAL NOT NULL,
    hashes_identical INTEGER NOT NULL DEFAULT 0,
    metrics_json TEXT NOT NULL DEFAULT '{}',
    metadata_diff_json TEXT NOT NULL DEFAULT '{}',
    findings_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_comparisons_user_id ON comparisons(user_id);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    category TEXT NOT NULL DEFAULT 'info' CHECK (category IN ('info', 'success', 'warning', 'danger')),
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    link_url TEXT NOT NULL DEFAULT '',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_unread ON notifications(user_id, is_read, created_at DESC);
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format without microseconds."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def generate_unique_code(prefix: str) -> str:
    """Generate a human-readable unique identifier such as EVD-20261224-A1B2C3."""
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"{prefix}-{date_part}-{secrets.token_hex(3).upper()}"


def get_db() -> sqlite3.Connection:
    """Return the per-request SQLite connection with row factory and FK checks."""
    if "db" not in g:
        db_path = Path(current_app.config["DATABASE_PATH"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        g.db = conn
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    """Close the SQLite connection at the end of a request context."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _migrate_existing_schema(conn: sqlite3.Connection) -> None:
    """Safely migrate an existing DIFEVS SQLite database without losing any records."""
    existing_cols = {
        row[1] for row in conn.execute("PRAGMA table_info(analyses)").fetchall()
    }
    migrations = [
        ("evidence_id", "ALTER TABLE analyses ADD COLUMN evidence_id TEXT"),
        ("report_id", "ALTER TABLE analyses ADD COLUMN report_id TEXT"),
        ("case_id", "ALTER TABLE analyses ADD COLUMN case_id INTEGER"),
        ("batch_id", "ALTER TABLE analyses ADD COLUMN batch_id INTEGER"),
        ("uploaded_by_username", "ALTER TABLE analyses ADD COLUMN uploaded_by_username TEXT"),
    ]
    for col_name, ddl in migrations:
        if col_name not in existing_cols:
            conn.execute(ddl)

    # Create helpful indexes safely after ensuring columns exist
    conn.execute("CREATE INDEX IF NOT EXISTS idx_analyses_evidence_id ON analyses(evidence_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_analyses_case_id ON analyses(case_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_analyses_batch_id ON analyses(batch_id)")

    # Backfill evidence_id, report_id, and uploaded_by_username for legacy records
    legacy_rows = conn.execute(
        """
        SELECT a.id, a.case_ref, a.user_id, a.sha256_hash, a.original_filename,
               a.created_at, a.evidence_id, a.report_id, a.uploaded_by_username,
               u.username
        FROM analyses a
        LEFT JOIN users u ON u.id = a.user_id
        WHERE a.evidence_id IS NULL OR a.report_id IS NULL OR a.uploaded_by_username IS NULL
        """
    ).fetchall()

    for row in legacy_rows:
        aid, case_ref, _uid, sha256, _fname, created_at, evd_id, rpt_id, up_user, uname = row
        # Derive deterministic IDs from existing case_ref suffix so re-runs stay stable
        suffix = case_ref.replace("DIF-", "") if case_ref else f"{aid:06d}"
        new_evd = evd_id or f"EVD-{suffix}"
        new_rpt = rpt_id or f"RPT-{suffix}"
        new_user = up_user or uname or "unknown"
        conn.execute(
            """
            UPDATE analyses
            SET evidence_id = ?, report_id = ?, uploaded_by_username = ?
            WHERE id = ?
            """,
            (new_evd, new_rpt, new_user, aid),
        )

    # Backfill initial chain_of_custody records for legacy analyses that have none yet
    missing_coc = conn.execute(
        """
        SELECT a.id, a.evidence_id, a.case_ref, a.user_id, a.uploaded_by_username,
               a.original_filename, a.sha256_hash, a.created_at, a.indicator_score, a.risk_level
        FROM analyses a
        WHERE a.evidence_id IS NOT NULL
          AND NOT EXISTS (
              SELECT 1 FROM chain_of_custody c WHERE c.analysis_id = a.id
          )
        """
    ).fetchall()

    for row in missing_coc:
        aid, evd_id, case_ref, uid, actor, fname, sha256, created_at, score, risk = row
        actor_name = actor or "system"
        conn.execute(
            """
            INSERT INTO chain_of_custody
                (evidence_id, analysis_id, case_ref, user_id, actor_username, event_type, description, sha256_hash, created_at)
            VALUES (?, ?, ?, ?, ?, 'EVIDENCE_UPLOADED', ?, ?, ?)
            """,
            (evd_id, aid, case_ref, uid, actor_name, f"Legacy evidence record imported: '{fname}'.", sha256, created_at),
        )
        conn.execute(
            """
            INSERT INTO chain_of_custody
                (evidence_id, analysis_id, case_ref, user_id, actor_username, event_type, description, sha256_hash, created_at)
            VALUES (?, ?, ?, ?, ?, 'ANALYSIS_COMPLETED', ?, ?, ?)
            """,
            (evd_id, aid, case_ref, uid, actor_name, f"Forensic analysis completed (Score {score}/100, Risk: {risk}).", sha256, created_at),
        )

    # Backfill legacy verification_logs into chain_of_custody if missing
    coc_ver_count = conn.execute(
        "SELECT COUNT(*) FROM chain_of_custody WHERE event_type IN ('VERIFICATION_MATCH', 'VERIFICATION_MISMATCH')"
    ).fetchone()[0]
    if coc_ver_count == 0:
        legacy_vers = conn.execute(
            """
            SELECT v.analysis_id, v.user_id, v.method, v.submitted_hash, v.is_match,
                   v.notes, v.created_at, a.evidence_id, a.case_ref, u.username
            FROM verification_logs v
            JOIN analyses a ON a.id = v.analysis_id
            LEFT JOIN users u ON u.id = v.user_id
            ORDER BY v.created_at ASC, v.id ASC
            """
        ).fetchall()
        for v in legacy_vers:
            aid, uid, method, sub_hash, is_match, notes, created_at, evd_id, case_ref, uname = v
            if not evd_id:
                continue
            evt = "VERIFICATION_MATCH" if is_match else "VERIFICATION_MISMATCH"
            status_lbl = "MATCH" if is_match else "MISMATCH"
            conn.execute(
                """
                INSERT INTO chain_of_custody
                    (evidence_id, analysis_id, case_ref, user_id, actor_username, event_type, description, sha256_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evd_id,
                    aid,
                    case_ref,
                    uid,
                    uname or "system",
                    evt,
                    f"Integrity verification ({method}): {status_lbl}. {notes or ''}".strip(),
                    sub_hash,
                    created_at,
                ),
            )


def init_db(app: Flask) -> None:
    """Ensure storage directories, schema, and idempotent migrations exist."""
    for key in ("INSTANCE_DIR", "STORAGE_DIR", "UPLOAD_FOLDER", "OUTPUT_FOLDER", "COMPARE_FOLDER"):
        Path(app.config[key]).mkdir(parents=True, exist_ok=True)

    db_path = Path(app.config["DATABASE_PATH"])
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(db_path), timeout=15.0)
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(SCHEMA_SQL)
        _migrate_existing_schema(conn)
        conn.commit()
    finally:
        conn.close()


def log_activity(
    action: str,
    details: str = "",
    *,
    user_id: int | None = None,
    target_type: str | None = None,
    target_id: int | None = None,
    ip_address: str | None = None,
) -> None:
    """Insert an audit activity record into SQLite."""
    db = get_db()
    db.execute(
        """
        INSERT INTO activity_logs (user_id, action, target_type, target_id, details, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, action, target_type, target_id, details[:500], ip_address, utc_now_iso()),
    )
    db.commit()


def record_custody_event(
    *,
    evidence_id: str,
    case_ref: str,
    event_type: str,
    description: str,
    sha256_hash: str = "",
    analysis_id: int | None = None,
    user_id: int | None = None,
    actor_username: str = "system",
    ip_address: str | None = None,
    commit: bool = True,
) -> None:
    """Append an immutable entry to the Chain of Custody ledger."""
    db = get_db()
    db.execute(
        """
        INSERT INTO chain_of_custody
            (evidence_id, analysis_id, case_ref, user_id, actor_username, event_type,
             description, sha256_hash, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            evidence_id or "UNKNOWN",
            analysis_id,
            case_ref or "UNASSIGNED",
            user_id,
            actor_username or "system",
            event_type[:64],
            description[:500],
            sha256_hash,
            ip_address,
            utc_now_iso(),
        ),
    )
    if commit:
        db.commit()


def create_notification(
    *,
    user_id: int,
    title: str,
    message: str,
    category: str = "info",
    link_url: str = "",
    commit: bool = True,
) -> None:
    """Create a persistent user notification."""
    if category not in ("info", "success", "warning", "danger"):
        category = "info"
    db = get_db()
    db.execute(
        """
        INSERT INTO notifications (user_id, category, title, message, link_url, is_read, created_at)
        VALUES (?, ?, ?, ?, ?, 0, ?)
        """,
        (user_id, category, title[:120], message[:400], link_url[:240], utc_now_iso()),
    )
    if commit:
        db.commit()


def deserialize_analysis(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    """Convert an analyses database row to a rich dictionary with parsed JSON fields."""
    data = dict(row)
    for json_col, target_col, fallback in (
        ("metadata_json", "metadata", {}),
        ("findings_json", "findings", []),
        ("indicators_json", "indicators", []),
        ("analysis_stats_json", "analysis_stats", {}),
    ):
        raw = data.get(json_col) or ""
        try:
            data[target_col] = json.loads(raw) if raw else fallback
        except (TypeError, json.JSONDecodeError):
            data[target_col] = fallback
    return data
