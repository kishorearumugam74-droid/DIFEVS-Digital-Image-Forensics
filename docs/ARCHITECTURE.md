# System Architecture & Database Design
## Digital Image Forgery Detection and Evidence Verification System (DIFEVS)

---

## 1. High-Level Architecture

```mermaid
flowchart TD
    U["Browser (Bootstrap 5 + Chart.js + CSP-Clean JS)"] -->|HTTPS / HTTP + CSRF| F["Flask Application Factory (app/__init__.py)"]
    F --> AUTH["Auth Blueprint (app/auth.py)"]
    F --> MAIN["Core Blueprint (app/routes.py)"]
    F --> ADV["Advanced Blueprint (app/advanced_routes.py)"]

    MAIN --> VAL["Upload Validator & SHA-256 (app/utils.py)"]
    ADV --> VAL
    MAIN --> ENG["Forensic Engine (app/forensic_engine.py)"]
    ADV --> ENG
    ENG --> CV["OpenCV (ORB, DCT, Contours, SSIM)"]
    ENG --> PIL["Pillow (EXIF, Quant Tables, ELA)"]
    ENG --> NP["NumPy (Arrays, MAD Noise, Stats)"]

    MAIN --> PDF["ReportLab PDF Engine (app/pdf_report.py)"]
    ADV --> PDF

    AUTH --> DB["SQLite Database (WAL + Triggers)"]
    MAIN --> DB
    ADV --> DB
    VAL --> FS["Protected Storage (instance/storage/)"]
    ENG --> FS
```

---

## 2. Entity-Relationship Diagram (SQLite Schema)

```mermaid
erDiagram
    users ||--o{ analyses : uploads
    users ||--o{ cases : creates
    users ||--o{ case_notes : writes
    users ||--o{ batch_jobs : runs
    users ||--o{ comparisons : performs
    users ||--o{ verification_logs : executes
    users ||--o{ notifications : receives
    users ||--o{ activity_logs : generates

    cases ||--o{ analyses : groups
    cases ||--o{ case_notes : contains
    cases ||--o{ batch_jobs : tracks
    cases ||--o{ comparisons : links

    batch_jobs ||--o{ analyses : produces
    analyses ||--o{ verification_logs : verified_by
    analyses ||--o{ chain_of_custody : audited_in
```

---

## 3. Storage Security Layout

All uploaded evidence and derived forensic outputs live under `instance/storage/` (outside `app/static/`):
- `instance/storage/uploads/<uuid>.<jpg|png>` — Untouched original bytes (hashed prior to decoding).
- `instance/storage/outputs/<uuid>_{ela,heatmap,copymove}.png` — Derived forensic visualizations.
- `instance/storage/comparisons/<uuid>_{orig,susp,diff,diff_heatmap}.png` — Side-by-side comparison artifacts.

Every image request flows through `/media/<id>/<kind>` or `/compare-media/<id>/<kind>`, verifying session authentication, ownership or admin role, path containment, and setting `X-Content-Type-Options: nosniff`.

---

## 4. Immutable Chain of Custody Design

Historical records in `chain_of_custody` are protected directly at the **database engine level** via two SQLite triggers:
- `trg_coc_no_update`: `BEFORE UPDATE` → `RAISE(ABORT, 'Chain of custody records are immutable and cannot be modified.')`
- `trg_coc_no_delete`: `BEFORE DELETE` → `RAISE(ABORT, 'Chain of custody records are immutable and cannot be deleted.')`

When an admin or owner deletes an active evidence row from `analyses`, a final `EVIDENCE_DELETED` custody entry is appended first, and `chain_of_custody.analysis_id` has no cascading delete so historical records survive intact.

---

## 5. Safe Migration Strategy

On application startup (`init_db`), DIFEVS executes:
1. `CREATE TABLE IF NOT EXISTS` for all core and advanced tables.
2. Column existence checks via `PRAGMA table_info(analyses)` before issuing idempotent `ALTER TABLE ... ADD COLUMN`.
3. Deterministic backfill of `evidence_id`, `report_id`, `uploaded_by_username`, and initial `chain_of_custody` records for legacy rows (never modifying or deleting existing user/admin/analysis/verification rows).
