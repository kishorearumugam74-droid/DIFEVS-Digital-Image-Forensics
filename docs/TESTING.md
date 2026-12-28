# Testing Documentation & Executed Results
## Digital Image Forgery Detection and Evidence Verification System (DIFEVS)

---

## 1. Test Environment
- **OS:** Windows
- **Python:** 3.13.17 (`.venv`)
- **Test Framework:** `pytest 9.2.0`
- **Command:** `pytest -v`
- **Latest Execution Result:** **19 passed, 0 failed, 0 warnings** (`52.30s`)

---

## 2. Test Coverage Matrix

| # | Requirement / Scenario | Automated Test / Verification | Status |
|---|---|---|---|
| 1 | User Registration & First-User Admin | `test_auth.py::test_first_user_becomes_admin_and_second_is_analyst` | PASS |
| 2 | Weak Password & Duplicate Email Rejection | `test_auth.py::test_rejects_weak_password_and_duplicate_email` | PASS |
| 3 | User Login, Logout & Protected Redirects | `test_auth.py::test_login_logout_and_protected_redirect` | PASS |
| 4 | Open-Redirect Protection | `test_auth.py::test_open_redirect_protection_on_login` | PASS |
| 5 | Role Permissions (RBAC) | `test_auth.py::test_analyst_cannot_access_admin_console` | PASS |
| 6 | Valid JPEG/PNG & Invalid/Disguised Upload | `test_forensics.py::test_validation_*`, `test_routes.py::test_upload_rejects_*` | PASS |
| 7 | ELA, Metadata, Copy-Move & Indicator Scoring | `test_forensics.py::test_forensic_engine_detects_copymove_and_spliced_indicators` | PASS |
| 8 | JPEG Compression & Spatial Noise Analysis | `test_advanced.py::test_jpeg_compression_and_noise_metrics_included` | PASS |
| 9 | SHA-256 MATCH & MISMATCH + PDF Color Styling | `test_forensics.py::test_sha256_and_pdf_report_generation` | PASS |
| 10 | End-to-End Upload, Report, Media, Verify (MATCH/MISMATCH) & PDF Update | `test_routes.py::test_full_upload_report_pdf_media_and_verify_flow` | PASS |
| 11 | Record Ownership Isolation & Admin Management | `test_routes.py::test_record_isolation_between_users_and_admin_access` | PASS |
| 12 | Real Backup SQLite Migration Preservation | `test_advanced.py::test_real_backup_database_migration_preserves_all_records` | PASS |
| 13 | Chain of Custody SQLite Immutability Triggers | `test_advanced.py::test_chain_of_custody_is_immutable` | PASS |
| 14 | Case Management CRUD, Notes, Attach/Detach & RBAC | `test_advanced.py::test_cases_notes_attach_detach_and_isolation` | PASS |
| 15 | Batch Image Analysis (Mixed Valid/Invalid + Batch PDF) | `test_advanced.py::test_batch_analysis_handles_mixed_valid_and_invalid_files` | PASS |
| 16 | Side-by-Side Comparison (Identical + Forged + Diff Heatmap + PDF) | `test_advanced.py::test_side_by_side_comparison_identical_and_modified` | PASS |
| 17 | Heatmap Studio, Download PNG, Custody, Notifications & Advanced Filters | `test_advanced.py::test_heatmap_download_custody_notifications_and_advanced_filters` | PASS |

---

## 3. Manual Testing Checklist (Recommended Before Viva)
1. Start the app with `python run.py` and verify your admin account logs in cleanly.
2. Confirm all previously stored analyses appear in **Analysis History** with generated `EVD-...` IDs and intact PDF reports.
3. Open **Dashboard** to confirm all live KPI cards, 14-day/6-month charts, and Case Status chart render cleanly with real SQLite counts.
4. Create an Investigation Case, attach or upload evidence, add a note, and export the single-evidence PDF report (confirm Case ID, Evidence ID, Report ID, JPEG/Noise metrics, Heatmap, Verification green/red card, and Chain of Custody trail).
5. Trigger a hash mismatch on `/verify`, confirm the notification bell badge increments and the report/PDF switch to the red **MISMATCH** section, then verify with the matching hash and confirm it switches back to green **MATCH** while keeping the earlier mismatch in Audit History.
6. Test **Batch Analysis** (`/batch`) with 2 valid images and 1 invalid renamed file; download the **Batch Summary PDF**.
7. Test **Side-by-Side Comparison** (`/compare`) with `sample_authentic.jpg` vs `sample_copymove_forged.jpg`; download the **Comparison PDF**.

---

## 4. Known Testing Notes
- The agent sandbox blocks binding a local TCP socket (`WinError 10013`), so HTTP/route testing was executed thoroughly using Flask's WSGI `test_client()` rather than an external live browser session inside the sandbox. Running `python run.py` locally in Windows PowerShell serves the app at `http://127.0.0.1:5000`.
