# Digital Image Forgery Detection and Evidence Verification System (DIFEVS)

A professional, upgraded final-year cybersecurity and digital forensics web application built with **Python, Flask, OpenCV, Pillow, NumPy, SQLite, ReportLab, HTML5, CSS3, JavaScript, and Bootstrap 5**.

> **Important Forensic Disclaimer:** Automated forensic techniques identify *statistical and structural anomalies* — they **cannot** prove authenticity or detect image forgery with 100% accuracy. A SHA-256 hash mismatch proves that file contents differ from a previously recorded baseline; it does not independently prove malicious tampering.

---

## 1. Project Introduction & Problem Statement
Digital images are frequently used as evidence in legal proceedings, journalism, insurance claims, and cyber investigations. Modern editing tools make splicing, copy-move cloning, and metadata alteration accessible to anyone. Investigators need a unified, auditable platform that combines multi-signal image anomaly inspection with cryptographic evidence verification, structured case management, and an immutable Chain of Custody ledger.

## 2. Project Objectives
- Inspect uploaded `JPG`, `JPEG`, and `PNG` images using real OpenCV, Pillow, and NumPy algorithms without inventing fake AI confidence scores.
- Preserve exact cryptographic evidence integrity using **SHA-256** hashing and constant-time comparison.
- Group evidence under structured **Investigation Cases** with notes, statuses, and priorities.
- Maintain an append-only, trigger-protected **Chain of Custody** audit trail.
- Generate clean, court-friendly downloadable **PDF forensic reports** (single evidence, batch summary, and side-by-side comparison).

---

## 3. Complete Feature Set

### Preserved Core Modules
1. User Registration (first registered account atomically becomes `admin`).
2. User Login & CSRF-protected POST Logout (Werkzeug password hashing).
3. Admin Console (user roles, activation controls, global telemetry, record management).
4. Secure Image Upload (extension, size, magic bytes, Pillow `verify()`/`load()`, pixel cap, UUID storage outside `static/`).
5. Image Metadata / EXIF / PNG Chunk Extraction & editing-software / timestamp-drift checks.
6. Error Level Analysis (ELA) with statistical anomaly metrics.
7. OpenCV ORB Copy-Move Forgery Detection with shift-vector clustering.
8. Suspicious Region Visualization (heatmap & contour bounding boxes).
9. SHA-256 Evidence Integrity Verification (upload check, file compare, digest compare, disk re-hash).
10. Analysis History with pagination and ownership isolation.
11. PDF Forensic Report Generation (always reflects the latest **MATCH** green or **MISMATCH** red verification result + audit history).
12. Persistent SQLite Database Integration (`WAL` mode + foreign keys).

### Upgraded Advanced Modules
1. **Suspicious Region Heatmap Studio (`/heatmap/<id>`)** — Side-by-side Original vs `INFERNO` anomaly heatmap, interactive opacity overlay slider, outlier region table, downloadable Heatmap & ELA PNGs, and clear anomaly disclaimer.
2. **Immutable Chain of Custody (`/custody`)** — Tracks Evidence ID, Case Ref, actor, timestamp, SHA-256, and event type across uploads, analyses, verifications, PDF exports, case links, and deletions. Protected against tampering by SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers.
3. **Batch Image Analysis (`/batch`)** — Upload up to 20 images at once; independently validates every file, analyzes valid files, reports rejected files cleanly, links optionally to a case, and exports a **Batch Summary PDF** plus individual reports.
4. **Investigation Case Management (`/cases`)** — Unique `CASE-...` IDs, title, description, priority, status (`Open`, `In Review`, `Closed`, `Archived`), attach/detach multiple evidence items, analyst notes, linked comparisons, case custody trail, and search/filters.
5. **Advanced Evidence Tampering Alerts** — SHA-256 verification logs every check, displays green `MATCH` / red `MISMATCH` cards on both web reports and PDFs, and creates high-priority in-app notifications on mismatch.
6. **Side-by-Side Image Comparison (`/compare`)** — Optional Original vs Suspected comparison measuring exact SHA-256 equality, dimension/format diffs, metadata diffs, **SSIM**, **PSNR**, **MSE**, `% changed pixels`, amplified pixel diff PNG, difference heatmap overlay PNG, and downloadable **Comparison PDF**. *(Original image is never required for single-image analysis.)*
7. **Enhanced Forensics Engine** — Added **JPEG Compression Analysis** (quantization table quality estimation + 8×8 DCT comb ratio) and **Spatial Residual Noise Analysis** (block-level MAD noise variance) alongside ELA, EXIF, and OpenCV ORB copy-move matching.
8. **Advanced Analytics Dashboard (`/dashboard`)** — Live SQLite KPIs (users, analyzed images, suspicious indicators, verified evidence count, cases, comparisons) + 14-day trend, **6-month monthly analysis chart**, **case status chart**, risk breakdown, format breakdown, recent custody events, and activity feed.
9. **Persistent Notification System (`/notifications`)** — Topbar notification bell with unread counter + alerts for uploads, completion, hash mismatches, PDF exports, new cases, batches, and comparisons.
10. **Advanced Search & Filters (`/history`)** — Filter by Evidence ID, Case ID, filename, SHA-256, date range (`From`/`To`), latest verification status (`MATCH`/`MISMATCH`/`Unverified`), case status, suspicious indicator, format, risk level, and username (admin).

---

## 4. Technology Stack
- **Backend:** Python 3.13, Flask 3.1.3, Flask-WTF 1.3.0, Werkzeug 3.1.9
- **Forensics & Imaging:** OpenCV (`opencv-python-headless` 4.14.0.94), Pillow 11.3.0, NumPy 2.5.5
- **Database:** SQLite 3 (WAL mode, safe idempotent migrations, append-only triggers)
- **PDF Reporting:** ReportLab 4.5.1
- **Frontend:** HTML5, CSS3 (dark cybersecurity theme), JavaScript (CSP-clean), Bootstrap 5.3.3, Bootstrap Icons, Chart.js 4.4.4
- **Testing:** pytest 9.2.0

---

## 5. Additional Documentation
- [docs/SRS.md](docs/SRS.md) — Software Requirements Specification
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System Architecture, Security Layout & ER Diagram
- [docs/TESTING.md](docs/TESTING.md) — Testing Matrix & Executed Results
- [docs/VIVA_NOTES.md](docs/VIVA_NOTES.md) — Final-Year Viva Q&A & Live Demo Guide

---

## 6. Installation & Execution (Windows PowerShell)

```powershell
cd C:\Desktop\Digital_Image_Forensics
.\.venv\Scripts\Activate.ps1
python run.py
```

Open your browser at **http://127.0.0.1:5000**

*(If recreating the virtual environment from scratch: `py -3.13 -m venv .venv`, activate it, then run `pip install -r requirements.txt`.)*

### Optional Admin CLI Commands
```powershell
flask --app run init-db
flask --app run create-admin
flask --app run promote-admin existing_username
```

---

## 7. Online Deployment (GitHub + Render Free Tier Demo)

> **Important Ephemeral-Storage Notice:** Render **Free** web services do **not** provide persistent disks. SQLite records (`users`, `analyses`, `cases`, `chain_of_custody`, etc.) and uploaded/generated images **may be lost whenever the service restarts, spins down after inactivity, or redeploys**. Use this deployment **strictly for demonstration with synthetic sample images** (`sample_images/`), never for real private evidence.
> *(For permanent storage later, upgrade to a Render Starter+ Web Service, attach a Persistent Disk at `/var/data`, and set `DATA_DIR=/var/data`.)*

### Pre-Push GitHub Privacy Checklist
Before committing or pushing, ensure these items are **NOT** staged or uploaded (all excluded in `.gitignore`):
- `.venv/`, `__pycache__/`, `.pytest_cache/`
- `.env`, `*.secret`
- `instance/` (local SQLite DB + private uploaded/output/comparison images)
- `backups/` (local database backup)
- `*.db`, `*.db-wal`, `*.db-shm`, `*.sqlite*`, `*.pdf`

### Render Deployment Settings (Free Tier)
1. Push your clean project repository to **GitHub** (private or public).
2. Sign in to [Render](https://render.com) → **New +** → **Blueprint** (auto-reads `render.yaml`) **or Web Service** connected to your GitHub repo.
3. Configuration (already defined in `render.yaml` and `Procfile`):
   - **Runtime:** Python (`PYTHON_VERSION=3.13.1`, pinned via `.python-version`)
   - **Plan:** Free
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120 run:app`
   - **Health Check Path:** `/healthz`
4. Environment Variables:
   - `SECRET_KEY` — auto-generated securely via Render (`generateValue: true`)
   - `FLASK_ENV=production`
   - `FLASK_DEBUG=0`
   - `SESSION_COOKIE_SECURE=1`
   - `ENABLE_PROXY_FIX=1`
   - `MAX_UPLOAD_MB=16`
   - `DATA_DIR=/tmp/difevs_data` *(local Windows dev leaves `DATA_DIR` unset so `instance/` stays unchanged)*
5. **First-Run Admin Setup:** Because your local database is excluded from GitHub, the online instance starts fresh. **Immediately** open your Render URL, go to `/register`, and create your own admin account (the first registered user becomes `admin`).

---

## 8. Application Screens
- **Dashboard** (`/dashboard`) — KPIs, daily/monthly/case/risk/format charts, recent evidence & custody feeds.
- **Analyze Image** (`/analyze`) — Drag-and-drop upload, preview, optional SHA-256 & case assignment.
- **Batch Analysis** (`/batch`) — Multi-image upload, mixed validation summary, batch PDF export.
- **Side-by-Side Compare** (`/compare`) — Original vs Suspected diff, SSIM/PSNR/MSE, metadata diff, PDF.
- **Heatmap Studio** (`/heatmap/<id>`) — Original vs Anomaly Heatmap, opacity slider, PNG download.
- **Forensic Report** (`/report/<id>`) — Full evidence report, latest MATCH/MISMATCH card, JPEG/Noise metrics, custody trail, PDF download.
- **Evidence Verification** (`/verify`) — File or SHA-256 digest comparison with audit log.
- **Case Management** (`/cases`) — Create/filter cases, attach evidence, notes, custody trail.
- **Chain of Custody** (`/custody`) — Immutable append-only audit ledger explorer.
- **Notifications** (`/notifications`) — Alerts center with read/dismiss controls.
- **Analysis History** (`/history`) — Multi-filter search across all records.
- **Admin Console** (`/admin`) — User controls, system telemetry, record management, audit log.

---

## 9. Running Automated Tests
```powershell
pytest -v
```
Verified result: **20 passed, 0 failed, 0 warnings** (see [docs/TESTING.md](docs/TESTING.md)).

---

## 10. Limitations & Future Enhancements
**Limitations:**
- Automated forensic techniques highlight anomalies only and cannot guarantee 100% detection accuracy.
- JPEG-based ELA and DCT compression analysis are not directly applicable to lossless PNGs.
- Copy-move detection can miss smooth or heavily scaled/rotated clones and can flag naturally repetitive textures.
- Metadata can be stripped or modified; SHA-256 mismatch proves byte difference, not malicious intent.

**Future Enhancements:**
- Deep-learning manipulation localization (e.g., Noiseprint / TruFor CNN models trained on CASIA/CoMoFoD).
- C2PA Content Credentials verification.
- Dense patch / rotation-invariant copy-move detection.
- Containerized PostgreSQL deployment with asynchronous task queues for very large batches.

## 11. Conclusion
The upgraded DIFEVS platform provides an integrated, secure, database-backed digital image forensics workflow — combining real multi-method image analysis, cryptographic integrity verification, investigation case management, immutable Chain of Custody tracking, analytics, and downloadable PDF reporting in a responsive dark cybersecurity interface.
