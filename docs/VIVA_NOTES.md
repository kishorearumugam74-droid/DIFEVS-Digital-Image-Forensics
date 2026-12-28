# Final-Year Viva Preparation Notes
## Digital Image Forgery Detection and Evidence Verification System (DIFEVS)

### 1. Project Pitch (30 Seconds)
> DIFEVS is a full-stack cybersecurity and digital forensics web platform built with Python, Flask, OpenCV, Pillow, NumPy, SQLite, and ReportLab. It lets investigators upload images, inspect statistical manipulation indicators (ELA, suspicious-region heatmaps, ORB copy-move clustering, JPEG quantization/DCT analysis, spatial noise variance, and EXIF metadata), manage investigation cases with an immutable Chain of Custody ledger, verify bit-level integrity with SHA-256, compare original vs suspected images side-by-side, and export comprehensive PDF forensic reports.

### 2. Likely Viva Questions & Strong Answers

**Q1. Can your system detect image forgery with 100% accuracy?**  
**A:** No. No automated forensic tool can guarantee 100% accuracy. DIFEVS is explicitly designed as a *decision-support tool* that surfaces statistical and structural anomalies (ELA spikes, cloned ORB clusters, noise variance, editing metadata) and explains limitations clearly on both the UI and exported PDF reports.

**Q2. How does Error Level Analysis (ELA) work?**  
**A:** The image is re-compressed at a known JPEG quality (default Q90) in memory. We compute the per-pixel absolute difference `|original - resaved|` in NumPy. Because regions saved at different compression histories reach error-level equilibrium at different rates, spliced/edited areas can show brighter or outlier 16×16/block error ratios relative to the image median. It is most informative on JPEG files and less decisive on lossless PNGs or heavily re-saved social-media images.

**Q3. How does your copy-move forgery detection reduce false positives?**  
**A:** We extract up to 4,500 ORB keypoints, match descriptors using `BFMatcher(NORM_HAMMING)` with `knnMatch`, exclude self-matches and spatially adjacent keypoints within a minimum radius, apply Lowe's ratio test and a strict Hamming distance cutoff (`<= 30`), and cluster pairs by quantized translation shift vectors `(dx, dy)`. True cloned patches create parallel clusters; scattered texture matches trigger a repetitive-texture caution flag instead of blind claims.

**Q4. Why do you hash raw uploaded bytes BEFORE opening the image with Pillow?**  
**A:** Decoding and re-encoding changes byte representation (headers, compression tables, EXIF order). Hashing the untouched raw uploaded bytes immediately produces the exact cryptographic baseline SHA-256 digest used for chain-of-custody verification.

**Q5. What does a SHA-256 MISMATCH prove — and what does it NOT prove?**  
**A:** A mismatch proves the candidate file's binary contents differ from the previously recorded baseline hash (even by a single bit). It does *not* independently prove malicious tampering — benign actions like re-saving, resizing, or metadata stripping also alter the SHA-256 hash.

**Q6. How do you enforce Chain of Custody immutability?**  
**A:** In addition to app-level append-only code, SQLite database triggers (`trg_coc_no_update` and `trg_coc_no_delete`) abort any `UPDATE` or `DELETE` attempt against historical `chain_of_custody` rows. Even if an analysis file is later deleted, an `EVIDENCE_DELETED` event is appended first and historical custody rows remain intact.

**Q7. How did you secure file uploads against malicious payloads?**  
**A:** Five layers: (1) extension whitelist (`jpg/jpeg/png`), (2) byte size limit (`16 MB`), (3) magic-byte signature verification (`FF D8 FF` / `89 50 4E 47`), (4) Pillow `verify()` + `load()` with `MAX_IMAGE_PIXELS` decompression-bomb cap, and (5) random UUID storage outside `static/` served through an authenticated, role-checked route with `X-Content-Type-Options: nosniff`.

**Q8. How did you upgrade the database without losing existing data?**  
**A:** First we created a consistent online SQLite backup (`backups/pre_upgrade_20261224/forensics.db`). Then `_migrate_existing_schema()` checks `PRAGMA table_info(analyses)` before issuing idempotent `ALTER TABLE ADD COLUMN` statements and deterministically backfills `evidence_id`, `report_id`, and `chain_of_custody` rows while leaving existing users, admin accounts, analyses, and verification records completely intact.

**Q9. How is Side-by-Side Comparison useful when single-image analysis already exists?**  
**A:** Single-image analysis works without any original reference (the normal real-world case). When an investigator *does* possess a suspected original reference, Side-by-Side Comparison adds exact SHA-256 comparison, metadata diffs, pixel difference heatmaps, and quantitative structural similarity (**SSIM**, **PSNR**, **MSE**).

**Q10. What are the key limitations and future enhancements?**  
**A:** Limitations include ELA sensitivity to re-compression, ORB copy-move limitations on smooth/heavily scaled clones, and easy metadata stripping. Future work includes deep-learning manipulation localization (e.g., TruFor/Noiseprint CNNs trained on benchmark datasets like CASIA/CoMoFoD), SIFT/SURF/dense patch matching for rotated/scaled clones, C2PA Content Credentials verification, and Dockerized PostgreSQL deployment.

### 3. Recommended Live Demo Flow (5–7 Minutes)
1. **Login & Dashboard** — Highlight live SQLite KPIs, 14-day/6-month charts, Case Status chart, and notification bell.
2. **Create an Investigation Case** — Create a High-priority case on `/cases` (`CASE-...`).
3. **Upload & Analyze** — Upload `sample_copymove_forged.jpg` into the case; show live preview, ELA, Heatmap Studio (download PNG), ORB Copy-Move clusters, JPEG/Noise metrics, and Chain of Custody log.
4. **Batch Analysis** — Upload `sample_authentic.jpg` + `sample_spliced_edited.jpg` + a renamed invalid text file to show independent validation & Batch Summary PDF export.
5. **Side-by-Side Compare** — Compare `sample_authentic.jpg` vs `sample_copymove_forged.jpg` to show SSIM/PSNR/pixel-diff heatmap & Comparison PDF.
6. **Evidence Verification (MISMATCH → MATCH)** — Trigger a hash mismatch alert (show red card, notification bell, updated red PDF report), then verify with exact hash (show green card, updated green PDF report preserving the prior mismatch in Audit History!).
7. **Chain of Custody & Admin Console** — Show immutable ledger filtering, advanced history search/filters, and user/record management.
