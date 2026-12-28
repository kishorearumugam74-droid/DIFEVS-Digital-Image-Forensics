"""Generate downloadable forensic analysis PDF reports using ReportLab."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Image as RLImage,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.forensic_engine import LIMITATIONS_LIST
from app.utils import format_bytes, format_timestamp

NAVY = colors.HexColor("#0B1220")
SLATE = colors.HexColor("#1E293B")
BORDER = colors.HexColor("#CBD5E1")
MUTED = colors.HexColor("#475569")
CYAN = colors.HexColor("#0284C7")
BG_LIGHT = colors.HexColor("#F1F5F9")
DANGER = colors.HexColor("#B91C1C")
DANGER_BG = colors.HexColor("#FEF2F2")
DANGER_HEADER_BG = colors.HexColor("#DC2626")
WARNING = colors.HexColor("#B45309")
SUCCESS = colors.HexColor("#047857")
SUCCESS_BG = colors.HexColor("#ECFDF5")
SUCCESS_HEADER_BG = colors.HexColor("#059669")


def _safe_text(val: Any) -> str:
    """Escape XML special characters for ReportLab Paragraph safety."""
    text = str(val if val is not None else "—")
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _risk_color(risk_level: str) -> colors.Color:
    return {
        "High": DANGER,
        "Elevated": colors.HexColor("#C2410C"),
        "Moderate": WARNING,
        "Low": SUCCESS,
    }.get(risk_level, SLATE)


def _scaled_image(path: Path, max_w: float, max_h: float) -> RLImage | None:
    """Load an image into a ReportLab Image flowable using a bounded thumbnail to save RAM."""
    if not path.is_file():
        return None
    try:
        with PILImage.open(path) as im:
            im.draft("RGB", (1200, 1200))
            im.load()
            rgb = im.convert("RGB")
            rgb.thumbnail((1200, 1200), PILImage.Resampling.LANCZOS)
            w, h = rgb.size
            buf = io.BytesIO()
            rgb.save(buf, format="JPEG", quality=86)
            rgb.close()
            buf.seek(0)
        ratio = min(max_w / max(w, 1), max_h / max(h, 1))
        rl_img = RLImage(buf, width=w * ratio, height=h * ratio)
        rl_img.hAlign = "CENTER"
        return rl_img
    except Exception:
        return None


def _draw_footer(canvas, doc) -> None:
    """Render header accent bar and page footer on each PDF page."""
    canvas.saveState()
    width, height = A4
    canvas.setFillColor(CYAN)
    canvas.rect(0, height - 4 * mm, width, 4 * mm, stroke=0, fill=1)

    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(16 * mm, 13 * mm, width - 16 * mm, 13 * mm)

    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(
        16 * mm,
        8.5 * mm,
        "Digital Image Forgery Detection & Evidence Verification System — Automated Forensic Report",
    )
    canvas.drawRightString(width - 16 * mm, 8.5 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _format_method_label(method: str | None) -> str:
    """Convert stored verification method code into readable display text."""
    return {
        "upload_hash": "Upload Hash Check",
        "file_compare": "Candidate File Compare",
        "hash_compare": "SHA-256 Digest Compare",
        "disk_integrity": "Disk Storage Integrity",
    }.get(method or "", (method or "—").replace("_", " ").title())


def generate_pdf_report(
    analysis: dict[str, Any],
    analyst_name: str,
    upload_folder: Path,
    output_folder: Path,
    disk_integrity_ok: bool | None = None,
    latest_verification: dict[str, Any] | None = None,
    verifications: list[dict[str, Any]] | None = None,
    custody_events: list[dict[str, Any]] | None = None,
    case_info: dict[str, Any] | None = None,
) -> bytes:
    """Build and return the complete forensic PDF report as raw bytes."""
    verifications_list = list(verifications or [])
    custody_list = list(custody_events or [])
    if latest_verification is None and verifications_list:
        latest_verification = verifications_list[0]
    evidence_id = analysis.get("evidence_id") or f"EVD-{analysis.get('case_ref', 'UNKNOWN')}"
    report_id = analysis.get("report_id") or f"RPT-{analysis.get('case_ref', 'UNKNOWN')}"
    case_label = (
        f"{case_info['case_code']} ({case_info['title']})"
        if case_info
        else analysis.get("case_ref", "—")
    )
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"Forensic Report - {analysis.get('case_ref', '')}",
        author="Digital Image Forgery Detection & Evidence Verification System",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=18,
        textColor=NAVY,
        alignment=0,
        spaceAfter=2,
    )
    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=MUTED,
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        textColor=NAVY,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=8.8,
        leading=12.5,
        textColor=SLATE,
    )
    small_style = ParagraphStyle(
        "Small",
        parent=styles["Normal"],
        fontSize=7.8,
        leading=10.5,
        textColor=MUTED,
    )
    mono_style = ParagraphStyle(
        "Mono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=10,
        textColor=NAVY,
    )

    story: list[Any] = []
    usable_w = A4[0] - 32 * mm

    # Title banner
    story.append(Paragraph("DIGITAL IMAGE FORENSIC ANALYSIS REPORT", title_style))
    story.append(
        Paragraph(
            f"Report ID: <b>{_safe_text(report_id)}</b> &nbsp;|&nbsp; "
            f"Evidence ID: <b>{_safe_text(evidence_id)}</b> &nbsp;|&nbsp; "
            f"Case: <b>{_safe_text(case_label)}</b><br/>"
            f"Generated for: <b>{_safe_text(analyst_name)}</b> &nbsp;|&nbsp; "
            f"Analyzed: {_safe_text(format_timestamp(analysis['created_at']))}",
            subtitle_style,
        )
    )
    story.append(HRFlowable(width="100%", thickness=1, color=CYAN, spaceAfter=8))

    # Verdict callout box
    risk_level = analysis.get("risk_level", "Low")
    r_color = _risk_color(risk_level)
    verdict_tbl = Table(
        [
            [
                Paragraph(
                    f"<font color='white'><b>VERDICT: {_safe_text(analysis['verdict']).upper()}</b></font><br/>"
                    f"<font color='#E2E8F0' size='8'>{_safe_text(analysis.get('summary_notes', ''))}</font>",
                    body_style,
                ),
                Paragraph(
                    f"<font color='white' size='16'><b>{int(analysis['indicator_score'])}/100</b></font><br/>"
                    f"<font color='#E2E8F0' size='8'>Risk: <b>{_safe_text(risk_level)}</b></font>",
                    ParagraphStyle("VRight", parent=body_style, alignment=1),
                ),
            ]
        ],
        colWidths=[usable_w * 0.74, usable_w * 0.26],
    )
    verdict_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), NAVY),
                ("BACKGROUND", (1, 0), (1, 0), r_color),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(verdict_tbl)
    story.append(Spacer(1, 8))

    # Evidence Summary & Hash Verification
    story.append(Paragraph("1. Evidence Details & Integrity Verification", h2_style))
    hash_status_map = {
        "matched": "MATCHED — Expected SHA-256 confirmed",
        "mismatched": "MISMATCH — Differs from expected SHA-256",
        "not_provided": "No reference hash supplied at upload",
    }
    disk_status = (
        "VERIFIED (Stored file matches DB hash)"
        if disk_integrity_ok is True
        else ("ALERT (Stored file hash mismatch!)" if disk_integrity_ok is False else "Not checked")
    )

    info_rows = [
        ["Original Filename", _safe_text(analysis["original_filename"]), "Image Format", _safe_text(analysis["image_format"])],
        ["Evidence ID", _safe_text(evidence_id), "Report ID", _safe_text(report_id)],
        ["Dimensions", f"{analysis['width']} × {analysis['height']} px", "Color Mode", _safe_text(analysis["color_mode"])],
        ["File Size", format_bytes(analysis["file_size_bytes"]), "MIME Type", _safe_text(analysis["mime_type"])],
        ["Upload Hash Check", _safe_text(hash_status_map.get(analysis["hash_match_status"], "—")), "Storage Integrity", _safe_text(disk_status)],
        ["Baseline SHA-256", Paragraph(_safe_text(analysis["sha256_hash"]), mono_style), "", ""],
    ]
    info_tbl = Table(info_rows, colWidths=[usable_w * 0.20, usable_w * 0.34, usable_w * 0.19, usable_w * 0.27])
    info_tbl.setStyle(
        TableStyle(
            [
                ("SPAN", (1, 5), (3, 5)),
                ("BACKGROUND", (0, 0), (0, -1), BG_LIGHT),
                ("BACKGROUND", (2, 0), (2, 4), BG_LIGHT),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, 4), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("TEXTCOLOR", (0, 0), (-1, -1), SLATE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
            ]
        )
    )
    story.append(info_tbl)
    story.append(Spacer(1, 8))

    # Latest Evidence Integrity Verification Callout (Green for MATCH, Red for MISMATCH)
    h3_style = ParagraphStyle(
        "SectionH3",
        parent=styles["Heading3"],
        fontName="Helvetica-Bold",
        fontSize=9.8,
        textColor=NAVY,
        spaceBefore=6,
        spaceAfter=4,
    )
    if latest_verification is not None:
        is_match = bool(latest_verification.get("is_match"))
        v_border = SUCCESS if is_match else DANGER
        v_bg = SUCCESS_BG if is_match else DANGER_BG
        v_hdr_bg = SUCCESS_HEADER_BG if is_match else DANGER_HEADER_BG
        v_status_text = "MATCH" if is_match else "MISMATCH"
        v_headline = (
            "LATEST EVIDENCE INTEGRITY VERIFICATION — MATCH (VERIFIED)"
            if is_match
            else "LATEST EVIDENCE INTEGRITY VERIFICATION — MISMATCH (INTEGRITY ALERT)"
        )
        v_time = format_timestamp(latest_verification.get("created_at"))
        v_method = _format_method_label(latest_verification.get("method"))
        v_user = latest_verification.get("username") or "System"
        v_notes = latest_verification.get("notes") or "—"
        baseline_hash = latest_verification.get("stored_hash") or analysis["sha256_hash"]
        candidate_hash = latest_verification.get("submitted_hash") or "—"

        v_rows = [
            [
                Paragraph(f"<font color='white'><b>{_safe_text(v_headline)}</b></font>", body_style),
                Paragraph(
                    f"<font color='white'><b>{_safe_text(v_status_text)}</b></font>",
                    ParagraphStyle("VStatusHdr", parent=body_style, alignment=1),
                ),
            ],
            [
                Paragraph(
                    f"<b>Case ID:</b> {_safe_text(analysis['case_ref'])} &nbsp;|&nbsp; "
                    f"<b>Verified At:</b> {_safe_text(v_time)} &nbsp;|&nbsp; "
                    f"<b>Method:</b> {_safe_text(v_method)}<br/>"
                    f"<b>Verified By:</b> {_safe_text(v_user)} &nbsp;|&nbsp; "
                    f"<b>Details:</b> {_safe_text(v_notes)}",
                    small_style,
                ),
                "",
            ],
            [
                Paragraph(
                    f"<b>SHA-256 Baseline Hash:</b><br/>"
                    f"<font name='Courier' size='7.2' color='#0B1220'>{_safe_text(baseline_hash)}</font>",
                    body_style,
                ),
                "",
            ],
            [
                Paragraph(
                    f"<b>Submitted Candidate SHA-256 Hash:</b><br/>"
                    f"<font name='Courier' size='7.2' color='{'#047857' if is_match else '#B91C1C'}'>{_safe_text(candidate_hash)}</font>",
                    body_style,
                ),
                "",
            ],
        ]
        v_tbl = Table(v_rows, colWidths=[usable_w * 0.80, usable_w * 0.20])
        v_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), v_hdr_bg),
                    ("BACKGROUND", (0, 1), (-1, -1), v_bg),
                    ("SPAN", (0, 1), (1, 1)),
                    ("SPAN", (0, 2), (1, 2)),
                    ("SPAN", (0, 3), (1, 3)),
                    ("BOX", (0, 0), (-1, -1), 1.0, v_border),
                    ("LINEBELOW", (0, 0), (-1, 0), 0.75, v_border),
                    ("LINEBELOW", (0, 1), (-1, 2), 0.35, v_border),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(v_tbl)
    else:
        no_v_tbl = Table(
            [
                [
                    Paragraph(
                        f"<b>Latest Evidence Integrity Verification — Case {_safe_text(analysis['case_ref'])}</b><br/>"
                        "No standalone evidence verification checks have been submitted for this case yet. "
                        "Use the Evidence Verification module to compare a candidate file or SHA-256 digest against the baseline above.",
                        small_style,
                    )
                ]
            ],
            colWidths=[usable_w],
        )
        no_v_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), BG_LIGHT),
                    ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(no_v_tbl)

    # Verification Audit History
    if verifications_list:
        story.append(Spacer(1, 4))
        story.append(Paragraph("Verification Audit History", h3_style))
        audit_rows = [["Date & Time (UTC)", "Method", "Status", "Submitted Candidate SHA-256", "Checked By / Notes"]]
        audit_style_cmds: list[tuple[Any, ...]] = [
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 7.5),
            ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN", (2, 0), (2, -1), "CENTER"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ]
        for row_idx, v in enumerate(verifications_list[:20], start=1):
            v_ok = bool(v.get("is_match"))
            status_lbl = "MATCH" if v_ok else "MISMATCH"
            status_hex = "#047857" if v_ok else "#B91C1C"
            row_bg = SUCCESS_BG if v_ok else DANGER_BG
            audit_rows.append(
                [
                    Paragraph(_safe_text(format_timestamp(v.get("created_at"))), ParagraphStyle("AudTs", parent=small_style, fontSize=6.8, leading=8.5)),
                    Paragraph(_safe_text(_format_method_label(v.get("method"))), ParagraphStyle("AudM", parent=small_style, fontSize=6.8, leading=8.5)),
                    Paragraph(
                        f"<font color='{status_hex}'><b>{status_lbl}</b></font>",
                        ParagraphStyle("AudSt", parent=small_style, fontSize=7.0, leading=8.5, alignment=1),
                    ),
                    Paragraph(
                        f"<font name='Courier' size='6.4'>{_safe_text(v.get('submitted_hash') or '—')}</font>",
                        ParagraphStyle("AudHash", parent=small_style, fontSize=6.4, leading=8.0, wordWrap="CJK"),
                    ),
                    Paragraph(
                        f"<b>{_safe_text(v.get('username') or 'System')}</b><br/>{_safe_text(v.get('notes') or '—')}",
                        ParagraphStyle("AudNote", parent=small_style, fontSize=6.6, leading=8.2),
                    ),
                ]
            )
            audit_style_cmds.append(("BACKGROUND", (0, row_idx), (-1, row_idx), row_bg))

        audit_tbl = Table(
            audit_rows,
            colWidths=[usable_w * 0.18, usable_w * 0.15, usable_w * 0.11, usable_w * 0.35, usable_w * 0.21],
            repeatRows=1,
        )
        audit_tbl.setStyle(TableStyle(audit_style_cmds))
        story.append(audit_tbl)

    # Indicator Score Breakdown
    story.append(Paragraph("2. Forensic Indicator Breakdown", h2_style))
    ind_rows = [["Indicator", "Measured Value", "Points", "Status"]]
    for ind in analysis.get("indicators", []):
        ind_rows.append(
            [
                _safe_text(ind.get("name")),
                _safe_text(ind.get("value")),
                f"{ind.get('points', 0)} / {ind.get('max_points', 0)}",
                _safe_text(str(ind.get("status", "normal")).upper()),
            ]
        )
    ind_tbl = Table(ind_rows, colWidths=[usable_w * 0.32, usable_w * 0.40, usable_w * 0.14, usable_w * 0.14])
    ind_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ALIGN", (2, 0), (3, -1), "CENTER"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
            ]
        )
    )
    story.append(ind_tbl)

    # Start visual evidence cleanly on next page so images remain large and sharp
    story.append(PageBreak())
    story.append(Paragraph("3. Visual Forensic Outputs", h2_style))
    img_w = (usable_w - 8 * mm) / 2.0
    img_h = 64 * mm

    orig_img = _scaled_image(upload_folder / analysis["stored_filename"], img_w, img_h)
    ela_img = _scaled_image(output_folder / analysis["ela_filename"], img_w, img_h)
    heat_img = _scaled_image(output_folder / analysis["heatmap_filename"], img_w, img_h)
    cm_img = _scaled_image(output_folder / analysis["copymove_filename"], img_w, img_h)

    def img_cell(img_obj: RLImage | None, caption: str) -> list[Any]:
        content: list[Any] = [img_obj if img_obj else Paragraph("<i>Image unavailable</i>", small_style)]
        content.append(Spacer(1, 2))
        content.append(Paragraph(f"<b>{_safe_text(caption)}</b>", ParagraphStyle("Cap", parent=small_style, alignment=1)))
        return content

    vis_grid = Table(
        [
            [img_cell(orig_img, "Original Evidence Image"), img_cell(ela_img, "Error Level Analysis (ELA)")],
            [img_cell(heat_img, "Suspicious Region Heatmap Overlay"), img_cell(cm_img, "ORB Copy-Move Feature Matches")],
        ],
        colWidths=[usable_w / 2.0, usable_w / 2.0],
    )
    vis_grid.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(vis_grid)

    # Flow detailed findings naturally after Visual Outputs (breaks automatically if needed)
    story.append(Spacer(1, 6))
    story.append(Paragraph("4. Detailed Findings & Suspicious Indicators", h2_style))
    finding_rows = [["Severity", "Category", "Finding & Explanation"]]
    for f in analysis.get("findings", []):
        sev = str(f.get("severity", "info")).upper()
        title = _safe_text(f.get("title", ""))
        detail = _safe_text(f.get("detail", ""))
        finding_rows.append(
            [
                Paragraph(f"<b>{sev}</b>", small_style),
                Paragraph(_safe_text(f.get("category", "")), small_style),
                Paragraph(f"<b>{title}</b><br/>{detail}", small_style),
            ]
        )
    f_tbl = Table(finding_rows, colWidths=[usable_w * 0.13, usable_w * 0.15, usable_w * 0.72], repeatRows=1)
    f_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(f_tbl)

    # Quantitative metrics summary
    story.append(Paragraph("5. Quantitative Forensic Metrics", h2_style))
    stats_obj = analysis.get("analysis_stats", {})
    cm_stats = stats_obj.get("copymove", {})
    jpeg_stats = stats_obj.get("jpeg_compression", {})
    noise_stats = stats_obj.get("noise_analysis", {})
    jpeg_q = f"~Q{jpeg_stats.get('estimated_quality')}" if jpeg_stats.get("estimated_quality") else "N/A"
    dct_comb = f"{jpeg_stats.get('dct_comb_ratio'):.2f}" if jpeg_stats.get("dct_comb_ratio") is not None else "N/A"
    noise_sig = f"{noise_stats.get('global_median_sigma'):.2f}" if noise_stats.get("global_median_sigma") is not None else "N/A"
    noise_rat = f"{noise_stats.get('noise_ratio'):.2f}×" if noise_stats.get("noise_ratio") is not None else "N/A"

    metrics_rows = [
        ["ELA Mean Error", f"{analysis['ela_mean']:.3f}", "ELA Std Dev", f"{analysis['ela_std']:.3f}"],
        ["ELA Max / 99th %ile", f"{analysis['ela_max']:.2f} / {analysis['ela_p99']:.2f}", "ELA Block Max/Median", f"{analysis['ela_block_ratio']:.2f}×"],
        ["ORB Keypoints", str(cm_stats.get("keypoints_detected", "—")), "Raw Distant Matches", str(cm_stats.get("raw_matches", "—"))],
        ["Copy-Move Clusters", str(analysis["copymove_clusters"]), "Clustered Match Pairs", str(analysis["copymove_matches"])],
        ["Est. JPEG Quality", jpeg_q, "DCT Comb Ratio", dct_comb],
        ["Median Noise σ", noise_sig, "Noise Max/Median", noise_rat],
    ]
    m_tbl = Table(metrics_rows, colWidths=[usable_w * 0.25, usable_w * 0.25, usable_w * 0.25, usable_w * 0.25])
    m_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), BG_LIGHT),
                ("BACKGROUND", (2, 0), (2, -1), BG_LIGHT),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(m_tbl)

    # Extracted metadata table
    story.append(Paragraph("6. Extracted Image Metadata (EXIF / PNG Chunks)", h2_style))
    meta = analysis.get("metadata", {})
    combined_meta: list[tuple[str, str]] = []
    for k, v in (meta.get("exif") or {}).items():
        combined_meta.append((f"EXIF: {k}", str(v)))
    for k, v in (meta.get("png_info") or {}).items():
        combined_meta.append((f"PNG: {k}", str(v)))
    if meta.get("gps"):
        combined_meta.insert(0, ("GPS Coordinates", str(meta["gps"])))

    if combined_meta:
        meta_rows = [["Field", "Value"]]
        for k, v in combined_meta[:38]:
            meta_rows.append([Paragraph(_safe_text(k), small_style), Paragraph(_safe_text(v), small_style)])
        meta_tbl = Table(meta_rows, colWidths=[usable_w * 0.34, usable_w * 0.66], repeatRows=1)
        meta_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8),
                    ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                ]
            )
        )
        story.append(meta_tbl)
    else:
        story.append(
            Paragraph(
                "No embedded EXIF or PNG text metadata fields were present in this file.",
                body_style,
            )
        )

    # Chain of Custody Audit Trail
    story.append(Spacer(1, 8))
    story.append(Paragraph("7. Chain of Custody History (Immutable Audit Trail)", h2_style))
    if custody_list:
        coc_rows = [["Timestamp (UTC)", "Event", "Actor", "Description & SHA-256"]]
        for ev in custody_list[:25]:
            ev_sha = (ev.get("sha256_hash") or "")[:16]
            sha_note = f"<br/><font name='Courier' size='6.2' color='#475569'>SHA-256: {_safe_text(ev_sha)}…</font>" if ev_sha else ""
            coc_rows.append(
                [
                    Paragraph(_safe_text(format_timestamp(ev.get("created_at"))), ParagraphStyle("CocTs", parent=small_style, fontSize=6.8, leading=8.5)),
                    Paragraph(f"<b>{_safe_text(str(ev.get('event_type', '')).replace('_', ' '))}</b>", ParagraphStyle("CocEv", parent=small_style, fontSize=6.8, leading=8.5)),
                    Paragraph(_safe_text(ev.get("actor_username") or "system"), ParagraphStyle("CocAct", parent=small_style, fontSize=6.8, leading=8.5)),
                    Paragraph(f"{_safe_text(ev.get('description', ''))}{sha_note}", ParagraphStyle("CocDesc", parent=small_style, fontSize=6.8, leading=8.5)),
                ]
            )
        coc_tbl = Table(coc_rows, colWidths=[usable_w * 0.19, usable_w * 0.21, usable_w * 0.12, usable_w * 0.48], repeatRows=1)
        coc_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                ]
            )
        )
        story.append(coc_tbl)
    else:
        story.append(Paragraph("No Chain of Custody events recorded yet for this evidence item.", body_style))

    # Forensic Limitations & Final Findings
    story.append(Spacer(1, 10))
    story.append(Paragraph("8. Forensic Limitations, Final Findings & Disclaimer", h2_style))
    story.append(
        Paragraph(
            f"<b>Final Automated Summary:</b> {_safe_text(analysis.get('verdict', '—'))} "
            f"(Indicator Score: {int(analysis['indicator_score'])}/100, Risk Level: {_safe_text(risk_level)}). "
            f"{_safe_text(analysis.get('summary_notes', ''))}",
            body_style,
        )
    )
    story.append(Spacer(1, 6))
    lim_items = "".join(f"• {_safe_text(item)}<br/>" for item in LIMITATIONS_LIST)
    lim_items += (
        "• A SHA-256 hash mismatch confirms the compared file bytes differ from the previously recorded baseline; "
        "it does not independently prove malicious tampering.<br/>"
    )
    disc_tbl = Table(
        [[Paragraph(f"<b>IMPORTANT FORENSIC NOTICE:</b><br/>{lim_items}", small_style)]],
        colWidths=[usable_w],
    )
    disc_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FEF3C7")),
                ("BOX", (0, 0), (-1, -1), 0.75, WARNING),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(disc_tbl)

    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    buffer.seek(0)
    return buffer.getvalue()


def generate_batch_summary_pdf(
    batch: dict[str, Any],
    analyses: list[dict[str, Any]],
    failed_items: list[dict[str, str]],
    analyst_name: str,
) -> bytes:
    """Generate a downloadable PDF summary report for a batch analysis job."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"Batch Forensic Report - {batch['batch_ref']}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("BT", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=17, textColor=NAVY, alignment=0)
    h2_style = ParagraphStyle("BH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=NAVY, spaceBefore=10, spaceAfter=5)
    body_style = ParagraphStyle("BB", parent=styles["Normal"], fontSize=8.5, leading=12, textColor=SLATE)
    small_style = ParagraphStyle("BS", parent=styles["Normal"], fontSize=7.4, leading=9.8, textColor=MUTED)
    usable_w = A4[0] - 32 * mm

    story: list[Any] = [
        Paragraph("BATCH IMAGE FORENSIC SUMMARY REPORT", title_style),
        Paragraph(
            f"Batch Reference: <b>{_safe_text(batch['batch_ref'])}</b> &nbsp;|&nbsp; "
            f"Analyst: <b>{_safe_text(analyst_name)}</b> &nbsp;|&nbsp; "
            f"Created: {_safe_text(format_timestamp(batch['created_at']))}",
            small_style,
        ),
        HRFlowable(width="100%", thickness=1, color=CYAN, spaceAfter=8),
    ]

    sum_tbl = Table(
        [
            ["Total Uploaded", "Succeeded", "Failed Validation", "Suspicious Flagged"],
            [str(batch["total_files"]), str(batch["succeeded_count"]), str(batch["failed_count"]), str(batch["suspicious_count"])],
        ],
        colWidths=[usable_w / 4.0] * 4,
    )
    sum_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 13),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("BACKGROUND", (0, 1), (-1, 1), BG_LIGHT),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(sum_tbl)

    story.append(Paragraph("Individual Analysis Results", h2_style))
    if analyses:
        rows = [["Evidence ID", "Filename", "Format / Size", "Score", "Risk", "SHA-256 (Prefix)"]]
        for a in analyses:
            rows.append(
                [
                    Paragraph(_safe_text(a.get("evidence_id") or a.get("case_ref")), small_style),
                    Paragraph(_safe_text(a.get("original_filename")), small_style),
                    f"{a.get('image_format')} {a.get('width')}×{a.get('height')}",
                    f"{a.get('indicator_score')}/100",
                    _safe_text(a.get("risk_level")),
                    Paragraph(f"<font name='Courier' size='6.8'>{_safe_text((a.get('sha256_hash') or '')[:16])}…</font>", small_style),
                ]
            )
        t = Table(rows, colWidths=[usable_w * 0.20, usable_w * 0.24, usable_w * 0.16, usable_w * 0.10, usable_w * 0.11, usable_w * 0.19], repeatRows=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(t)
    else:
        story.append(Paragraph("No images succeeded validation in this batch.", body_style))

    if failed_items:
        story.append(Paragraph("Rejected / Failed Files", h2_style))
        frows = [["Filename", "Reason"]]
        for fi in failed_items:
            frows.append([Paragraph(_safe_text(fi.get("filename")), small_style), Paragraph(_safe_text(fi.get("error")), small_style)])
        ft = Table(frows, colWidths=[usable_w * 0.32, usable_w * 0.68], repeatRows=1)
        ft.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), DANGER_HEADER_BG),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                    ("BACKGROUND", (0, 1), (-1, -1), DANGER_BG),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ft)

    story.append(Spacer(1, 10))
    story.append(
        Paragraph(
            "<b>Note:</b> Automated batch scores reflect statistical anomalies, not confirmed forgery. "
            "Export each evidence item's individual PDF report for full ELA, heatmap, copy-move, and Chain of Custody details.",
            small_style,
        )
    )
    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    buffer.seek(0)
    return buffer.getvalue()


def generate_comparison_pdf(
    comp: dict[str, Any],
    compare_folder: Path,
    analyst_name: str,
) -> bytes:
    """Generate a downloadable PDF report for a Side-by-Side Image Comparison."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"Comparison Report - {comp['comp_ref']}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("CT", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=17, textColor=NAVY, alignment=0)
    h2_style = ParagraphStyle("CH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=NAVY, spaceBefore=10, spaceAfter=5)
    body_style = ParagraphStyle("CB", parent=styles["Normal"], fontSize=8.5, leading=12, textColor=SLATE)
    small_style = ParagraphStyle("CS", parent=styles["Normal"], fontSize=7.4, leading=9.8, textColor=MUTED)
    usable_w = A4[0] - 32 * mm

    identical = bool(comp.get("hashes_identical"))
    story: list[Any] = [
        Paragraph("SIDE-BY-SIDE IMAGE COMPARISON REPORT", title_style),
        Paragraph(
            f"Comparison ID: <b>{_safe_text(comp['comp_ref'])}</b> &nbsp;|&nbsp; "
            f"Analyst: <b>{_safe_text(analyst_name)}</b> &nbsp;|&nbsp; "
            f"Created: {_safe_text(format_timestamp(comp['created_at']))}",
            small_style,
        ),
        HRFlowable(width="100%", thickness=1, color=CYAN, spaceAfter=8),
    ]

    banner_bg = SUCCESS_HEADER_BG if identical else DANGER_HEADER_BG
    banner_text = "IDENTICAL FILES — EXACT SHA-256 MATCH" if identical else "DIFFERENCES DETECTED — SHA-256 HASHES DIFFER"
    b_tbl = Table([[Paragraph(f"<font color='white'><b>{banner_text}</b></font>", body_style)]], colWidths=[usable_w])
    b_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), banner_bg), ("PADDING", (0, 0), (-1, -1), 8)]))
    story.append(b_tbl)
    story.append(Spacer(1, 6))

    meta_rows = [
        ["Property", "Original Reference", "Suspected Image"],
        ["Filename", _safe_text(comp["orig_filename"]), _safe_text(comp["susp_filename"])],
        ["Format / Dimensions", f"{comp['orig_format']} · {comp['orig_width']}×{comp['orig_height']} px", f"{comp['susp_format']} · {comp['susp_width']}×{comp['susp_height']} px"],
        ["File Size", format_bytes(comp["orig_size_bytes"]), format_bytes(comp["susp_size_bytes"])],
        ["SHA-256", Paragraph(f"<font name='Courier' size='6.4'>{_safe_text(comp['orig_sha256'])}</font>", small_style), Paragraph(f"<font name='Courier' size='6.4'>{_safe_text(comp['susp_sha256'])}</font>", small_style)],
    ]
    mt = Table(meta_rows, colWidths=[usable_w * 0.22, usable_w * 0.39, usable_w * 0.39])
    mt.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BACKGROUND", (0, 1), (0, -1), BG_LIGHT),
                ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(mt)

    story.append(Paragraph("Structural Similarity Metrics", h2_style))
    st = Table(
        [
            ["SSIM Score", "PSNR (dB)", "MSE", "Changed Pixels (>8/255)"],
            [f"{comp['ssim_score']:.4f}", f"{comp['psnr_db']:.2f} dB", f"{comp['mse_score']:.3f}", f"{comp['changed_pixel_pct']:.2f}%"],
        ],
        colWidths=[usable_w / 4.0] * 4,
    )
    st.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("BACKGROUND", (0, 1), (-1, 1), BG_LIGHT),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(st)

    story.append(Paragraph("Side-by-Side Visual Comparison", h2_style))
    img_w = (usable_w - 8 * mm) / 2.0
    img_h = 56 * mm
    imgs = [
        (_scaled_image(compare_folder / comp["orig_stored"], img_w, img_h), "Original Reference"),
        (_scaled_image(compare_folder / comp["susp_stored"], img_w, img_h), "Suspected Image"),
        (_scaled_image(compare_folder / comp["diff_filename"], img_w, img_h), "Amplified Pixel Difference"),
        (_scaled_image(compare_folder / comp["heatmap_filename"], img_w, img_h), "Difference Heatmap Overlay"),
    ]
    def _cell(obj, cap):
        return [obj if obj else Paragraph("<i>Unavailable</i>", small_style), Spacer(1, 2), Paragraph(f"<b>{cap}</b>", ParagraphStyle("CC", parent=small_style, alignment=1))]

    vg = Table([[_cell(*imgs[0]), _cell(*imgs[1])], [_cell(*imgs[2]), _cell(*imgs[3])]], colWidths=[usable_w / 2.0] * 2)
    vg.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, BORDER), ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("PADDING", (0, 0), (-1, -1), 5)]))
    story.append(vg)

    story.append(Spacer(1, 8))
    story.append(
        Paragraph(
            "<b>Interpretation Notice:</b> Pixel and hash differences indicate that the two files are not identical; "
            "they can arise from editing, resizing, re-compression, or metadata changes and do not independently prove malicious tampering.",
            small_style,
        )
    )
    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    buffer.seek(0)
    return buffer.getvalue()
