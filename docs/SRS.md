# Software Requirements Specification (SRS)
## Digital Image Forgery Detection and Evidence Verification System (DIFEVS)

**Version:** 2.0 (Upgraded Major Project Edition)  
**Platform:** Windows / Cross-Platform Python 3.13 + Flask + SQLite

---

## 1. Purpose & Scope
DIFEVS is a cybersecurity and digital forensics decision-support web application designed to help investigators, analysts, and students inspect digital images (`JPG`, `JPEG`, `PNG`) for statistical and structural manipulation indicators, verify cryptographic evidence integrity via SHA-256, manage investigation cases, preserve an immutable Chain of Custody ledger, and export structured PDF forensic reports.

> Automated forensic techniques highlight *anomalies*, not definitive proof of forgery or authenticity.

---

## 2. Functional Requirements

| ID | Module | Description | Priority |
|---|---|---|---|
| FR-01 | Authentication | User registration, login, CSRF-protected POST logout, Werkzeug password hashing | High |
| FR-02 | RBAC | Role-based permissions separating `admin` and `analyst` accounts; atomic first-user admin | High |
| FR-03 | Secure Upload | Accept JPG/JPEG/PNG; validate extension, size, magic bytes, Pillow `verify()`/`load()`, pixel cap | High |
| FR-04 | ELA Analysis | Compute JPEG re-compression error metrics, visual ELA map, and block-level outlier ratio | High |
| FR-05 | Heatmap | Generate smoothed `INFERNO` suspicious-region heatmap with contour boxes & PNG download | High |
| FR-06 | Copy-Move | Detect duplicated textured regions using OpenCV ORB keypoints & shift-vector clustering | High |
| FR-07 | Metadata | Extract EXIF, GPS decimal coords, PNG text chunks, editing software tags, timestamp drift | High |
| FR-08 | Compression & Noise | Estimate JPEG quality, DCT comb periodicity ratio, and spatial MAD residual noise variance | High |
| FR-09 | Evidence Verification | SHA-256 hash generation, upload check, file/hash compare, MATCH/MISMATCH alerts, disk re-hash | High |
| FR-10 | Case Management | Create cases with unique IDs, attach/detach evidence, notes, status/priority tracking, search | High |
| FR-11 | Batch Analysis | Upload up to 20 images, validate independently, analyze valid files, batch summary PDF | Medium |
| FR-12 | Side-by-Side Compare | Compare optional Original vs Suspected images (SHA-256, SSIM, PSNR, MSE, metadata diff, heatmap PDF) | Medium |
| FR-13 | Chain of Custody | Append-only chronological audit trail protected by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers | High |
| FR-14 | Notifications | Persistent user alerts for uploads, completion, hash mismatches, PDF exports, cases, batches | Medium |
| FR-15 | Search & Filters | Filter history by Evidence ID, Case ID, filename, date range, verification status, risk, format, user | High |
| FR-16 | PDF Reporting | Generate downloadable single-evidence, batch-summary, and comparison PDF reports via ReportLab | High |
| FR-17 | Analytics Dashboard | Live SQLite KPIs, daily & monthly charts, case status chart, risk & format breakdowns | High |
| FR-18 | Admin Console | User activation/deactivation, role promotion/demotion, global telemetry, record management | High |

---

## 3. Non-Functional Requirements

- **Security:** CSRF tokens on all state-changing POST forms, parameterized SQL queries everywhere, UUID server-side filenames stored outside `static/`, strict Content Security Policy (zero inline JS), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, constant-time `hmac.compare_digest` for hash comparisons, open-redirect protection.
- **Data Integrity & Persistence:** SQLite with `WAL` mode, foreign key enforcement, safe idempotent migrations, and immutable Chain of Custody triggers.
- **Usability:** Responsive dark cybersecurity interface built with Bootstrap 5 and Chart.js.
- **Reliability:** Graceful validation errors, custom `403`/`404`/`413`/`500` error pages, decompression-bomb protection (`MAX_IMAGE_PIXELS = 40M`).
- **Portability:** Runs natively on Windows PowerShell using a standard Python 3.13 virtual environment.

---

## 4. Constraints & Limitations
- Automated detection cannot guarantee 100% accuracy.
- JPEG-based ELA and DCT compression metrics are not directly applicable to lossless PNGs.
- Copy-move detection can trigger false positives on naturally repetitive textures (tiles, bricks, foliage, text) or miss smooth/heavily transformed clones.
- A SHA-256 mismatch proves the file bytes differ from the recorded baseline; it does not independently prove malicious tampering.
