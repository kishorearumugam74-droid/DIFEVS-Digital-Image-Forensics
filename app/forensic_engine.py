"""Core digital image forensics analysis engine using OpenCV, Pillow, and NumPy.

Implements:
- Error Level Analysis (ELA) with statistical anomaly metrics
- Suspicious region heatmap & contour bounding-box visualization
- Copy-move forgery detection using OpenCV ORB feature matching and shift-vector clustering
- Image metadata / EXIF / PNG chunk extraction and editing-software checks
- Dimensions, format, compression, and extension-consistency analysis
- Transparent, explainable composite indicator scoring (never claims 100% accuracy)
"""

from __future__ import annotations

import gc
import io
import math
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from PIL import ExifTags, Image, ImageOps

EDITING_SOFTWARE_SIGNATURES = [
    ("adobe photoshop", "Adobe Photoshop"),
    ("photoshop", "Adobe Photoshop"),
    ("gimp", "GIMP"),
    ("lightroom", "Adobe Lightroom"),
    ("affinity photo", "Affinity Photo"),
    ("canva", "Canva"),
    ("snapseed", "Snapseed"),
    ("picsart", "PicsArt"),
    ("paint.net", "Paint.NET"),
    ("coreldraw", "CorelDRAW"),
    ("pixelmator", "Pixelmator"),
    ("fotor", "Fotor"),
    ("faceapp", "FaceApp"),
    ("meitu", "Meitu"),
    ("midjourney", "AI Image Generator (Midjourney)"),
    ("dall-e", "AI Image Generator (DALL-E)"),
    ("stable diffusion", "AI Image Generator (Stable Diffusion)"),
    ("firefly", "AI Image Generator (Adobe Firefly)"),
    ("comfyui", "AI Image Generator (ComfyUI)"),
    ("automatic1111", "AI Image Generator (Automatic1111)"),
    ("imagemagick", "ImageMagick"),
    ("ffmpeg", "FFmpeg"),
]

SENSITIVE_MAX_STR_LEN = 240

LIMITATIONS_LIST = [
    "Automated forensic methods identify statistical and structural anomalies, NOT definitive proof of manipulation or authenticity.",
    "Error Level Analysis (ELA) is most informative on JPEG images saved at consistent quality. Lossless PNG files, screenshots, and images re-saved multiple times (e.g., via social media or messaging apps) can produce misleading ELA patterns.",
    "Copy-move detection using ORB features works best on cloned regions with distinct texture. Smooth regions, heavily rotated/resized clones, or very small splices may evade detection.",
    "Images containing naturally repetitive textures (bricks, tiles, foliage, text, fences) can trigger false-positive copy-move matches.",
    "EXIF and container metadata can be easily stripped, altered, or legitimately removed by cameras, browsers, or messaging platforms. Missing metadata alone does not prove forgery.",
    "All findings should be corroborated by a qualified digital forensics examiner, original source files, and chain-of-custody records.",
]


@dataclass
class ForensicResult:
    """Structured result returned by run_forensic_analysis()."""

    image_format: str
    width: int
    height: int
    color_mode: str
    indicator_score: int
    risk_level: str
    verdict: str
    is_suspicious: bool
    ela_mean: float
    ela_std: float
    ela_max: float
    ela_p99: float
    ela_block_ratio: float
    copymove_matches: int
    copymove_clusters: int
    metadata_flags_count: int
    summary_notes: str
    metadata: dict[str, Any] = field(default_factory=dict)
    findings: list[dict[str, str]] = field(default_factory=list)
    indicators: list[dict[str, Any]] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


def _to_rgb_array(pil_img: Image.Image) -> np.ndarray:
    """Convert any PIL image safely into an RGB uint8 NumPy array."""
    oriented = ImageOps.exif_transpose(pil_img)
    if oriented.mode in ("RGBA", "LA") or (oriented.mode == "P" and "transparency" in oriented.info):
        rgba = oriented.convert("RGBA")
        background = Image.new("RGB", rgba.size, (128, 128, 128))
        background.paste(rgba, mask=rgba.split()[-1])
        return np.asarray(background, dtype=np.uint8)
    return np.asarray(oriented.convert("RGB"), dtype=np.uint8)


def _safe_exif_value(value: Any) -> str:
    """Convert arbitrary EXIF values to readable, length-bounded strings."""
    if isinstance(value, bytes):
        if len(value) > 64:
            return f"<binary data, {len(value)} bytes>"
        try:
            decoded = value.decode("utf-8", errors="replace").strip("\x00 ")
            return decoded[:SENSITIVE_MAX_STR_LEN] or f"<binary {len(value)} bytes>"
        except Exception:
            return f"<binary data, {len(value)} bytes>"
    if isinstance(value, (tuple, list)):
        if len(value) > 12:
            return f"[{len(value)} items]"
        return ", ".join(_safe_exif_value(v) for v in value)[:SENSITIVE_MAX_STR_LEN]
    text = str(value).strip("\x00 ")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    if len(text) > SENSITIVE_MAX_STR_LEN:
        return text[:SENSITIVE_MAX_STR_LEN] + "…"
    return text


def _rational_to_float(val: Any) -> float:
    """Convert Pillow IFDRational or tuple (num, den) to float."""
    try:
        return float(val)
    except (TypeError, ValueError, ZeroDivisionError):
        if isinstance(val, tuple) and len(val) == 2 and val[1]:
            return float(val[0]) / float(val[1])
        return 0.0


def _decode_gps(gps_ifd: dict[Any, Any]) -> str | None:
    """Convert GPSInfo IFD into a human-readable decimal coordinate string."""
    try:
        named = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}
        lat = named.get("GPSLatitude")
        lat_ref = named.get("GPSLatitudeRef", "N")
        lon = named.get("GPSLongitude")
        lon_ref = named.get("GPSLongitudeRef", "E")
        if not (lat and lon and len(lat) == 3 and len(lon) == 3):
            return None

        def dms_to_deg(dms: Any) -> float:
            return (
                _rational_to_float(dms[0])
                + _rational_to_float(dms[1]) / 60.0
                + _rational_to_float(dms[2]) / 3600.0
            )

        lat_deg = dms_to_deg(lat) * (-1 if str(lat_ref).upper().startswith("S") else 1)
        lon_deg = dms_to_deg(lon) * (-1 if str(lon_ref).upper().startswith("W") else 1)
        return f"{lat_deg:.6f}, {lon_deg:.6f}"
    except Exception:
        return None


def extract_metadata(
    pil_img: Image.Image,
    original_filename: str,
    file_size_bytes: int,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Extract structured metadata, EXIF fields, PNG chunks, and forensic flags."""
    fmt = (pil_img.format or "UNKNOWN").upper()
    width, height = pil_img.size
    ext = Path(original_filename).suffix.lower().lstrip(".")

    metadata: dict[str, Any] = {
        "file_info": {
            "Format": fmt,
            "MIME Type": "image/jpeg" if fmt == "JPEG" else "image/png",
            "Original Extension": f".{ext}" if ext else "none",
            "Dimensions": f"{width} × {height} px",
            "Megapixels": f"{(width * height) / 1_000_000:.2f} MP",
            "Aspect Ratio": f"{width / max(height, 1):.2f}:1",
            "Color Mode": pil_img.mode,
            "Bytes per Pixel": f"{file_size_bytes / max(width * height, 1):.3f}",
            "File Size (bytes)": str(file_size_bytes),
        },
        "exif": {},
        "png_info": {},
        "gps": None,
        "software_detected": [],
        "timestamps": {},
        "has_exif": False,
        "extension_mismatch": False,
    }

    flags: list[dict[str, str]] = []

    # Extension vs actual container format mismatch
    expected_ext = {"JPEG": {"jpg", "jpeg"}, "PNG": {"png"}}.get(fmt, set())
    if ext and expected_ext and ext not in expected_ext:
        metadata["extension_mismatch"] = True
        flags.append(
            {
                "severity": "warning",
                "category": "Format",
                "title": "File extension mismatch",
                "detail": (
                    f"Filename ends in '.{ext}', but the decoded image container is {fmt}. "
                    "Files may be renamed accidentally or to obscure their true origin."
                ),
            }
        )

    # EXIF extraction (works on JPEG and some PNGs with eXIf chunk)
    exif_dict: dict[str, str] = {}
    exif_raw = None
    try:
        exif_obj = pil_img.getexif()
        if exif_obj and len(exif_obj) > 0:
            metadata["has_exif"] = True
            exif_raw = dict(exif_obj)
            # Also extract ExifIFD (0x8769) and GPSInfo (0x8825) if present
            try:
                sub_ifd = exif_obj.get_ifd(0x8769)
                if sub_ifd:
                    for k, v in sub_ifd.items():
                        exif_raw.setdefault(k, v)
            except Exception:
                pass
            try:
                gps_ifd = exif_obj.get_ifd(0x8825)
                if gps_ifd:
                    gps_str = _decode_gps(gps_ifd)
                    if gps_str:
                        metadata["gps"] = gps_str
            except Exception:
                pass
    except Exception:
        exif_raw = None

    if exif_raw:
        for tag_id, value in exif_raw.items():
            tag_name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
            if tag_name in ("GPSInfo", "MakerNote", "PrintImageMatching", "UserComment"):
                if tag_name == "UserComment":
                    exif_dict[tag_name] = _safe_exif_value(value)
                continue
            exif_dict[str(tag_name)] = _safe_exif_value(value)

    # Limit displayed tags while preserving key forensic ones
    metadata["exif"] = dict(sorted(exif_dict.items()))

    # Extract PNG text metadata chunks
    png_info: dict[str, str] = {}
    if fmt == "PNG" and pil_img.info:
        skip_keys = {"icc_profile", "exif", "xmp"}
        for k, v in pil_img.info.items():
            if str(k).lower() in skip_keys:
                if str(k).lower() == "xmp":
                    png_info["XMP Present"] = "Yes"
                elif str(k).lower() == "icc_profile":
                    png_info["ICC Profile"] = f"Present ({len(v)} bytes)" if isinstance(v, (bytes, bytearray)) else "Present"
                continue
            png_info[str(k)] = _safe_exif_value(v)
    metadata["png_info"] = png_info

    # Check JPEG quantization/subsampling & ICC metadata
    if fmt == "JPEG" and pil_img.info:
        if "icc_profile" in pil_img.info:
            metadata["file_info"]["ICC Profile"] = f"Present ({len(pil_img.info['icc_profile'])} bytes)"
        if "jfif_density" in pil_img.info:
            metadata["file_info"]["JFIF Density"] = str(pil_img.info["jfif_density"])
        if "progressive" in pil_img.info:
            metadata["file_info"]["Progressive JPEG"] = "Yes"

    # Combine searchable text for editing software signatures
    search_blob_parts = [
        exif_dict.get("Software", ""),
        exif_dict.get("ProcessingSoftware", ""),
        exif_dict.get("Artist", ""),
        exif_dict.get("ImageDescription", ""),
        exif_dict.get("UserComment", ""),
        " ".join(f"{k}:{v}" for k, v in png_info.items()),
    ]
    # Also scan XMP bytes lightly if present (safe ASCII substring scan)
    xmp_bytes = pil_img.info.get("xmp") if pil_img.info else None
    if isinstance(xmp_bytes, (bytes, bytearray)):
        search_blob_parts.append(xmp_bytes[:16384].decode("latin-1", errors="ignore"))
        metadata["file_info"]["XMP Metadata"] = f"Present ({len(xmp_bytes)} bytes)"

    search_blob = " ".join(search_blob_parts).lower()
    detected_sw: list[str] = []
    for needle, label in EDITING_SOFTWARE_SIGNATURES:
        if needle in search_blob and label not in detected_sw:
            detected_sw.append(label)
    metadata["software_detected"] = detected_sw

    if detected_sw:
        flags.append(
            {
                "severity": "warning",
                "category": "Metadata",
                "title": "Editing / post-processing software signature detected",
                "detail": (
                    f"Metadata references: {', '.join(detected_sw)}. "
                    "Note that legitimate editing tools can also appear on benign photos (resizing, cropping, color correction)."
                ),
            }
        )

    # Check timestamp inconsistencies
    dt_mod = exif_dict.get("DateTime")
    dt_orig = exif_dict.get("DateTimeOriginal")
    dt_dig = exif_dict.get("DateTimeDigitized")
    for label, val in (
        ("DateTime (Modified)", dt_mod),
        ("DateTimeOriginal (Captured)", dt_orig),
        ("DateTimeDigitized", dt_dig),
    ):
        if val:
            metadata["timestamps"][label] = val

    if dt_mod and dt_orig and dt_mod != dt_orig:
        flags.append(
            {
                "severity": "warning",
                "category": "Metadata",
                "title": "EXIF timestamp mismatch",
                "detail": (
                    f"DateTimeOriginal ({dt_orig}) differs from DateTime ({dt_mod}), "
                    "which commonly indicates the file was re-saved or modified after capture."
                ),
            }
        )

    if metadata["gps"]:
        flags.append(
            {
                "severity": "info",
                "category": "Metadata",
                "title": "Embedded GPS coordinates present",
                "detail": f"Location metadata found: {metadata['gps']} (handle carefully for privacy).",
            }
        )

    if not metadata["has_exif"] and fmt == "JPEG":
        flags.append(
            {
                "severity": "info",
                "category": "Metadata",
                "title": "No EXIF metadata embedded",
                "detail": (
                    "The JPEG contains no EXIF metadata. This can happen when metadata is stripped "
                    "by social media/messaging platforms, privacy tools, or image editors."
                ),
            }
        )

    return metadata, flags


def _resize_for_vis(arr: np.ndarray, max_dim: int | None = None) -> tuple[np.ndarray, float]:
    """Downscale a copy ONLY for visualization rendering; returns (resized_arr, scale)."""
    if max_dim is None:
        max_dim = int(os.environ.get("MAX_VIS_DIM", "1400"))
    h, w = arr.shape[:2]
    largest = max(h, w)
    if largest <= max_dim:
        return arr, 1.0
    scale = max_dim / float(largest)
    new_w = max(16, int(round(w * scale)))
    new_h = max(16, int(round(h * scale)))
    return cv2.resize(arr, (new_w, new_h), interpolation=cv2.INTER_AREA), scale


def _histogram_percentile(hist: np.ndarray, total: int, pct: float) -> float:
    """Compute approximate percentile in O(256) memory from a 256-bin uint8 histogram."""
    if total <= 0:
        return 0.0
    target = (pct / 100.0) * total
    cumsum = np.cumsum(hist)
    idx = int(np.searchsorted(cumsum, target))
    return float(min(255, max(0, idx)))


def _save_png(arr: np.ndarray, path: Path) -> None:
    """Save an RGB uint8 NumPy array to PNG with balanced memory/speed compression."""
    img = Image.fromarray(arr)
    try:
        img.save(path, format="PNG", compress_level=6)
    finally:
        img.close()


def run_ela(
    rgb: np.ndarray,
    quality: int = 90,
) -> tuple[np.ndarray, np.ndarray, dict[str, Any]]:
    """Run Error Level Analysis on full-resolution pixels using memory-safe uint8/strip math.

    The input array is never modified. Full-resolution statistical ELA metrics are
    computed exactly while visualization overlays are capped to MAX_VIS_DIM for low RAM.
    """
    h, w = rgb.shape[:2]

    # Re-compress original full-res image at known JPEG quality
    buf = io.BytesIO()
    orig_pil = Image.fromarray(rgb)
    try:
        orig_pil.save(buf, format="JPEG", quality=quality)
    finally:
        orig_pil.close()
    del orig_pil

    buf.seek(0)
    with Image.open(buf) as resaved_pil:
        resaved_rgb = np.asarray(resaved_pil.convert("RGB"), dtype=np.uint8)
    buf.close()
    del buf

    # uint8 absolute difference (4x smaller than float32, exact for 8-bit pixels)
    diff_u8 = cv2.absdiff(rgb, resaved_rgb)
    del resaved_rgb

    # Compute exact global ELA statistics & block means strip-by-strip (minimal extra RAM)
    block_size = max(16, min(48, min(h, w) // 16))
    bh = max(1, h // block_size)
    bw = max(1, w // block_size)
    blocks = np.zeros((bh, bw), dtype=np.float64)
    block_counts = np.zeros((bh, bw), dtype=np.float64)

    total_px = h * w
    sum_err = 0.0
    sum_sq = 0.0
    max_err = 0.0
    hist = np.zeros(256, dtype=np.int64)

    strip_h = max(block_size, (512 // block_size) * block_size)
    for y0 in range(0, h, strip_h):
        y1 = min(h, y0 + strip_h)
        strip = diff_u8[y0:y1]
        # Exact mean across RGB channels in float32 for this small strip only
        sg = np.mean(strip, axis=2, dtype=np.float32)
        sum_err += float(np.sum(sg, dtype=np.float64))
        sum_sq += float(np.sum(sg.astype(np.float64) ** 2))
        s_max = float(np.max(sg))
        if s_max > max_err:
            max_err = s_max
        sg_u8 = np.rint(sg).astype(np.uint8)
        hist += np.bincount(sg_u8.ravel(), minlength=256)[:256]

        # Accumulate full-resolution block averages
        by_end = min(bh * block_size, y1)
        if y0 < by_end:
            sub = sg[: by_end - y0, : bw * block_size]
            sub_bh = sub.shape[0] // block_size
            if sub_bh > 0:
                b0 = y0 // block_size
                b_means = (
                    sub[: sub_bh * block_size]
                    .reshape(sub_bh, block_size, bw, block_size)
                    .mean(axis=(1, 3))
                )
                blocks[b0 : b0 + sub_bh] += b_means
                block_counts[b0 : b0 + sub_bh] += 1.0
        del sg, sg_u8

    mean_err = sum_err / max(total_px, 1)
    variance = max(0.0, (sum_sq / max(total_px, 1)) - mean_err * mean_err)
    std_err = math.sqrt(variance)
    p95 = _histogram_percentile(hist, total_px, 95.0)
    p99 = _histogram_percentile(hist, total_px, 99.0)

    high_thresh = int(min(255, math.ceil(max(12.0, mean_err + 3.0 * std_err))))
    high_err_ratio = (float(np.sum(hist[high_thresh:])) / max(total_px, 1)) * 100.0

    blocks = np.divide(blocks, np.maximum(block_counts, 1.0))
    block_median = float(np.median(blocks))
    block_mean = float(np.mean(blocks))
    block_std = float(np.std(blocks))
    block_max = float(np.max(blocks))
    block_p90 = float(np.percentile(blocks, 90))
    block_ratio = block_max / max(block_median, 0.85)
    block_cv = block_std / max(block_mean, 0.25)

    # Render enhanced ELA visualization on bounded display canvas (avoids giant 12MP float32 arrays)
    scale = min(30.0, 255.0 / max(p99 * 1.15, 8.0))
    diff_vis_src, vis_scale = _resize_for_vis(diff_u8)
    ela_vis = cv2.convertScaleAbs(diff_vis_src, alpha=scale)
    del diff_u8
    if diff_vis_src is not ela_vis:
        del diff_vis_src

    # Render suspicious region heatmap overlay on bounded display canvas
    base_vis, _ = _resize_for_vis(rgb)
    vh, vw = base_vis.shape[:2]
    z_blocks = (blocks - block_median) / max(block_std, 0.65)
    z_norm = np.clip((z_blocks - 0.5) / 4.0, 0.0, 1.0).astype(np.float32)
    z_map = cv2.resize(z_norm, (vw, vh), interpolation=cv2.INTER_CUBIC)
    z_map = cv2.GaussianBlur(z_map, (0, 0), sigmaX=max(2.5, (block_size * vis_scale) * 0.25))
    z_map_u8 = np.clip(z_map * 255.0, 0, 255).astype(np.uint8)

    heatmap_bgr = cv2.applyColorMap(z_map_u8, cv2.COLORMAP_INFERNO)
    heatmap_rgb = cv2.cvtColor(heatmap_bgr, cv2.COLOR_BGR2RGB)
    del heatmap_bgr

    alpha = np.clip(z_map * 0.72, 0.0, 0.72)[..., np.newaxis]
    overlay = np.clip(
        base_vis.astype(np.float32) * 0.78 * (1.0 - alpha) + heatmap_rgb.astype(np.float32) * alpha,
        0,
        255,
    ).astype(np.uint8)
    del heatmap_rgb, alpha
    if base_vis is not rgb:
        del base_vis

    # Extract top anomalous bounding boxes where z-score >= 2.2
    thresh_val = int(np.clip(((2.2 - 0.5) / 4.0) * 255.0, 90, 200))
    _, mask = cv2.threshold(z_map_u8, thresh_val, 255, cv2.THRESH_BINARY)
    k_sz = max(5, int((block_size * vis_scale) // 3))
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (k_sz, k_sz))
    mask = cv2.morphologyEx(mask, cv2.MORPH_CLOSE, kernel)
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    del mask, z_map_u8

    inv_vis = 1.0 / max(vis_scale, 1e-6)
    min_area = max(120, int(vh * vw * 0.004))
    suspicious_boxes: list[dict[str, int | float]] = []
    overlay_bgr = cv2.cvtColor(overlay, cv2.COLOR_RGB2BGR)
    del overlay

    for idx, cnt in enumerate(sorted(contours, key=cv2.contourArea, reverse=True), start=1):
        area = cv2.contourArea(cnt)
        if area < min_area:
            continue
        vx, vy, vbw, vbh = cv2.boundingRect(cnt)
        peak_z = float(np.max(z_map[vy : vy + vbh, vx : vx + vbw]) * 4.0 + 0.5)
        # Store bounding box in ORIGINAL full-resolution coordinates
        suspicious_boxes.append(
            {
                "x": int(round(vx * inv_vis)),
                "y": int(round(vy * inv_vis)),
                "w": int(round(vbw * inv_vis)),
                "h": int(round(vbh * inv_vis)),
                "area_pct": round((area / float(vh * vw)) * 100.0, 2),
                "peak_z": round(peak_z, 2),
            }
        )
        color = (0, 215, 255) if peak_z < 3.2 else (68, 68, 255)
        cv2.rectangle(overlay_bgr, (vx, vy), (vx + vbw, vy + vbh), color, max(2, min(4, min(vh, vw) // 250)))
        label = f"R{len(suspicious_boxes)} ({peak_z:.1f}s)"
        ty = max(18, vy - 6)
        fscale = max(0.45, min(0.8, min(vh, vw) / 900.0))
        cv2.putText(overlay_bgr, label, (vx + 2, ty), cv2.FONT_HERSHEY_SIMPLEX, fscale, (0, 0, 0), 3, cv2.LINE_AA)
        cv2.putText(overlay_bgr, label, (vx + 2, ty), cv2.FONT_HERSHEY_SIMPLEX, fscale, color, 1, cv2.LINE_AA)
        if len(suspicious_boxes) >= 8:
            break

    del z_map
    overlay_annotated = cv2.cvtColor(overlay_bgr, cv2.COLOR_BGR2RGB)
    del overlay_bgr

    metrics = {
        "quality_used": quality,
        "scale_factor": round(scale, 2),
        "mean": round(mean_err, 3),
        "std": round(std_err, 3),
        "max": round(max_err, 3),
        "p95": round(p95, 3),
        "p99": round(p99, 3),
        "block_size": block_size,
        "block_median": round(block_median, 3),
        "block_p90": round(block_p90, 3),
        "block_max": round(block_max, 3),
        "block_ratio": round(block_ratio, 3),
        "block_cv": round(block_cv, 3),
        "high_error_pixel_pct": round(high_err_ratio, 3),
        "suspicious_regions": suspicious_boxes,
        "suspicious_regions_count": len(suspicious_boxes),
    }
    return ela_vis, overlay_annotated, metrics


def run_copy_move_detection(
    rgb: np.ndarray,
    max_dim: int = 1280,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Detect potential copy-move forged regions using ORB feature matching and shift-vector clustering."""
    orig_h, orig_w = rgb.shape[:2]
    scale = 1.0
    if max(orig_h, orig_w) > max_dim:
        scale = max_dim / float(max(orig_h, orig_w))
        work_w = max(16, int(round(orig_w * scale)))
        work_h = max(16, int(round(orig_h * scale)))
        work_rgb = cv2.resize(rgb, (work_w, work_h), interpolation=cv2.INTER_AREA)
    else:
        work_rgb = rgb.copy()
        work_h, work_w = orig_h, orig_w

    gray = cv2.cvtColor(work_rgb, cv2.COLOR_RGB2GRAY)

    # Detect ORB keypoints and binary descriptors
    orb = cv2.ORB_create(nfeatures=4500, scaleFactor=1.2, nlevels=8, fastThreshold=12)
    keypoints, descriptors = orb.detectAndCompute(gray, None)
    del gray

    # Prepare bounded visualization canvas (never clone multiple 12MP RGB buffers!)
    vis_rgb_base, vis_scale = _resize_for_vis(rgb)
    if vis_rgb_base is rgb:
        vis_bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    else:
        vis_bgr = cv2.cvtColor(vis_rgb_base, cv2.COLOR_RGB2BGR)
        del vis_rgb_base

    if descriptors is None or keypoints is None or len(keypoints) < 20:
        out_rgb = cv2.cvtColor(vis_bgr, cv2.COLOR_BGR2RGB)
        del vis_bgr
        return out_rgb, {
            "keypoints_detected": len(keypoints) if keypoints is not None else 0,
            "raw_matches": 0,
            "clustered_matches": 0,
            "clusters_found": 0,
            "clusters": [],
            "repetitive_texture_warning": False,
            "note": "Insufficient distinct keypoints detected for reliable ORB copy-move matching.",
        }

    # Spatial exclusion prevents matching a feature with itself or its immediate neighborhood
    min_spatial_dist = max(24.0, min(work_w, work_h) * 0.045)
    matcher = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
    knn_matches = matcher.knnMatch(descriptors, descriptors, k=5)

    candidate_pairs: list[tuple[tuple[float, float], tuple[float, float], float]] = []
    seen_pairs: set[tuple[int, int]] = set()

    for match_group in knn_matches:
        # Filter out self-matches and spatially adjacent matches
        valid = []
        for m in match_group:
            if m.queryIdx == m.trainIdx:
                continue
            p1 = keypoints[m.queryIdx].pt
            p2 = keypoints[m.trainIdx].pt
            spatial_dist = math.hypot(p1[0] - p2[0], p1[1] - p2[1])
            if spatial_dist >= min_spatial_dist:
                valid.append(m)
        if not valid:
            continue

        best = valid[0]
        # Require strong Hamming similarity
        if best.distance > 30:
            continue
        # Ratio test against next distant match when available
        if len(valid) >= 2 and best.distance > 0.74 * valid[1].distance:
            continue

        pair_key = (min(best.queryIdx, best.trainIdx), max(best.queryIdx, best.trainIdx))
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)

        p1 = keypoints[pair_key[0]].pt
        p2 = keypoints[pair_key[1]].pt
        candidate_pairs.append((p1, p2, float(best.distance)))

    # Cluster matches by quantized shift vector (dx, dy)
    # Canonicalize direction so (p1->p2) and (p2->p1) land in the same cluster
    bin_size = max(10.0, min(work_w, work_h) * 0.018)
    bins: dict[tuple[int, int], list[tuple[tuple[float, float], tuple[float, float], float]]] = defaultdict(list)

    for p1, p2, dist in candidate_pairs:
        dx = p2[0] - p1[0]
        dy = p2[1] - p1[1]
        if dx < 0 or (abs(dx) < 1e-6 and dy < 0):
            dx, dy = -dx, -dy
            p1, p2 = p2, p1
        bin_key = (int(round(dx / bin_size)), int(round(dy / bin_size)))
        bins[bin_key].append((p1, p2, dist))

    # Merge neighboring shift bins (3x3) to handle slight sub-pixel / compression drift
    min_cluster_size = 9
    accepted_clusters: list[dict[str, Any]] = []
    used_bins: set[tuple[int, int]] = set()

    sorted_bins = sorted(bins.items(), key=lambda kv: len(kv[1]), reverse=True)
    for key, members in sorted_bins:
        if key in used_bins:
            continue
        group_pairs = list(members)
        local_keys = [key]
        for ddx in (-1, 0, 1):
            for ddy in (-1, 0, 1):
                if ddx == 0 and ddy == 0:
                    continue
                nkey = (key[0] + ddx, key[1] + ddy)
                if nkey in bins and nkey not in used_bins:
                    group_pairs.extend(bins[nkey])
                    local_keys.append(nkey)

        if len(group_pairs) < min_cluster_size:
            continue

        # Ensure points span a real region rather than one degenerate pixel edge
        src_pts = np.array([p[0] for p in group_pairs], dtype=np.float32)
        dst_pts = np.array([p[1] for p in group_pairs], dtype=np.float32)
        src_spread = float(np.std(src_pts[:, 0]) + np.std(src_pts[:, 1]))
        dst_spread = float(np.std(dst_pts[:, 0]) + np.std(dst_pts[:, 1]))
        if src_spread < 10.0 or dst_spread < 10.0:
            continue

        # Compute translation vector stats
        shifts = dst_pts - src_pts
        shift_std = float(np.std(shifts[:, 0]) + np.std(shifts[:, 1]))
        if shift_std > bin_size * 2.6:
            continue

        for lk in local_keys:
            used_bins.add(lk)

        inv = 1.0 / scale
        avg_shift = (float(np.mean(shifts[:, 0]) * inv), float(np.mean(shifts[:, 1]) * inv))
        avg_dist = float(np.mean([p[2] for p in group_pairs]))

        accepted_clusters.append(
            {
                "match_count": len(group_pairs),
                "avg_hamming_dist": round(avg_dist, 2),
                "shift_dx": round(avg_shift[0], 1),
                "shift_dy": round(avg_shift[1], 1),
                "shift_px": round(math.hypot(avg_shift[0], avg_shift[1]), 1),
                "src_box": [
                    int(np.min(src_pts[:, 0]) * inv),
                    int(np.min(src_pts[:, 1]) * inv),
                    int(np.max(src_pts[:, 0]) * inv),
                    int(np.max(src_pts[:, 1]) * inv),
                ],
                "dst_box": [
                    int(np.min(dst_pts[:, 0]) * inv),
                    int(np.min(dst_pts[:, 1]) * inv),
                    int(np.max(dst_pts[:, 0]) * inv),
                    int(np.max(dst_pts[:, 1]) * inv),
                ],
                "_pairs": group_pairs,
            }
        )
        if len(accepted_clusters) >= 6:
            break

    # Draw matches on bounded visualization canvas while keeping coordinates exact in cluster dict
    palette_bgr = [
        (68, 68, 255),   # Crimson
        (0, 191, 255),   # Amber
        (255, 200, 0),   # Cyan
        (180, 105, 255), # Pink
        (80, 220, 120),  # Green
        (255, 140, 100), # Periwinkle
    ]

    total_clustered = 0
    inv = 1.0 / scale
    vis_h, vis_w = vis_bgr.shape[:2]
    to_vis = vis_scale * inv  # map work coords -> visualization canvas coords
    line_thickness = max(1, min(2, min(vis_w, vis_h) // 600))
    radius = max(3, min(6, min(vis_w, vis_h) // 180))

    # Slightly darken base image when clusters exist so lines pop clearly
    if accepted_clusters:
        vis_bgr = cv2.convertScaleAbs(vis_bgr, alpha=0.72)

    overlay_boxes = vis_bgr.copy() if accepted_clusters else None
    for c_idx, cluster in enumerate(accepted_clusters):
        color = palette_bgr[c_idx % len(palette_bgr)]
        pairs = cluster.pop("_pairs")
        total_clustered += len(pairs)

        # Highlight approximate source/destination bounding regions on visualization canvas
        sx1, sy1, sx2, sy2 = [int(round(v * vis_scale)) for v in cluster["src_box"]]
        dx1, dy1, dx2, dy2 = [int(round(v * vis_scale)) for v in cluster["dst_box"]]
        if overlay_boxes is not None:
            cv2.rectangle(overlay_boxes, (sx1, sy1), (sx2, sy2), color, -1)
            cv2.rectangle(overlay_boxes, (dx1, dy1), (dx2, dy2), color, -1)
        cv2.rectangle(vis_bgr, (sx1, sy1), (sx2, sy2), color, max(2, line_thickness + 1))
        cv2.rectangle(vis_bgr, (dx1, dy1), (dx2, dy2), color, max(2, line_thickness + 1))

        # Draw connecting lines (capped for visual clarity if huge cluster)
        step = max(1, len(pairs) // 60)
        for p1, p2, _ in pairs[::step]:
            pt1 = (int(round(p1[0] * to_vis)), int(round(p1[1] * to_vis)))
            pt2 = (int(round(p2[0] * to_vis)), int(round(p2[1] * to_vis)))
            cv2.line(vis_bgr, pt1, pt2, color, line_thickness, cv2.LINE_AA)
            cv2.circle(vis_bgr, pt1, radius, (255, 255, 255), 1, cv2.LINE_AA)
            cv2.circle(vis_bgr, pt2, radius, color, -1, cv2.LINE_AA)

    if overlay_boxes is not None:
        vis_bgr = cv2.addWeighted(overlay_boxes, 0.16, vis_bgr, 0.84, 0)
        del overlay_boxes
    else:
        # Show faint detected keypoints so analyst sees coverage
        kp_sample = keypoints[:: max(1, len(keypoints) // 400)]
        for kp in kp_sample:
            pt = (int(round(kp.pt[0] * to_vis)), int(round(kp.pt[1] * to_vis)))
            cv2.circle(vis_bgr, pt, max(2, radius - 2), (220, 210, 60), 1, cv2.LINE_AA)

    kp_count = len(keypoints)
    del work_rgb, descriptors, keypoints
    out_rgb = cv2.cvtColor(vis_bgr, cv2.COLOR_BGR2RGB)
    del vis_bgr

    # Heuristic warning if many scattered matches suggest naturally repetitive textures
    repetitive_warning = len(candidate_pairs) > 220 and len(accepted_clusters) >= 3

    return out_rgb, {
        "keypoints_detected": kp_count,
        "raw_matches": len(candidate_pairs),
        "clustered_matches": total_clustered,
        "clusters_found": len(accepted_clusters),
        "clusters": accepted_clusters,
        "repetitive_texture_warning": repetitive_warning,
        "min_spatial_distance_px": round(min_spatial_dist * inv, 1),
        "note": (
            f"Detected {len(accepted_clusters)} geometrically consistent matching cluster(s) "
            f"({total_clustered} paired keypoints)."
            if accepted_clusters
            else "No geometrically consistent copy-move clusters exceeded the threshold."
        ),
    }


def _compute_assessment(
    fmt: str,
    ela_metrics: dict[str, Any],
    cm_metrics: dict[str, Any],
    metadata: dict[str, Any],
    metadata_flags: list[dict[str, str]],
) -> tuple[int, str, str, bool, list[dict[str, Any]], list[dict[str, str]], str]:
    """Compute transparent indicator score, risk level, verdict, and detailed findings."""
    indicators: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = list(metadata_flags)
    score = 0

    is_lossless_png = fmt == "PNG"
    block_ratio = float(ela_metrics["block_ratio"])
    block_cv = float(ela_metrics["block_cv"])
    std_err = float(ela_metrics["std"])
    reg_count = int(ela_metrics["suspicious_regions_count"])
    cm_clusters = int(cm_metrics["clusters_found"])
    cm_matches = int(cm_metrics["clustered_matches"])

    # 1. ELA Local Block Anomaly (weighted slightly lower on PNG due to lossless caveats)
    ela_points = 0
    if block_ratio >= 4.2 and reg_count >= 1:
        ela_points = 26 if not is_lossless_png else 14
        findings.append(
            {
                "severity": "danger" if not is_lossless_png else "warning",
                "category": "ELA",
                "title": "Localized Error Level Analysis anomaly",
                "detail": (
                    f"Maximum 16-block ELA error is {block_ratio:.2f}× the image median "
                    f"with {reg_count} outlier region(s) flagged. Localized ELA spikes can indicate "
                    "spliced content or regions saved at a different compression level."
                ),
            }
        )
    elif block_ratio >= 2.8 and reg_count >= 1:
        ela_points = 15 if not is_lossless_png else 8
        findings.append(
            {
                "severity": "warning",
                "category": "ELA",
                "title": "Moderate ELA variance across regions",
                "detail": (
                    f"Block error ratio is {block_ratio:.2f}× median (CV={block_cv:.2f}). "
                    "High-contrast edges, text overlays, or mixed compression can produce similar patterns."
                ),
            }
        )
    else:
        findings.append(
            {
                "severity": "ok",
                "category": "ELA",
                "title": "Relatively uniform ELA distribution",
                "detail": (
                    f"Block error ratio ({block_ratio:.2f}× median, std={std_err:.2f}) did not show "
                    "extreme localized compression anomalies."
                ),
            }
        )

    if is_lossless_png:
        findings.append(
            {
                "severity": "info",
                "category": "ELA",
                "title": "Lossless PNG limitation noted",
                "detail": (
                    "This file is a lossless PNG. JPEG-based ELA has reduced diagnostic weight on PNGs "
                    "because high-frequency sharp edges naturally produce elevated re-compression error."
                ),
            }
        )

    indicators.append(
        {
            "name": "ELA Block Anomaly",
            "value": f"{block_ratio:.2f}× median ({reg_count} regions)",
            "points": ela_points,
            "max_points": 26,
            "status": "flagged" if ela_points >= 20 else ("review" if ela_points >= 8 else "normal"),
        }
    )
    score += ela_points

    # 2. ELA Overall Error Spread
    spread_points = 0
    if block_cv >= 1.15 and std_err >= 2.2:
        spread_points = 12 if not is_lossless_png else 6
    elif block_cv >= 0.85 and std_err >= 1.6:
        spread_points = 6 if not is_lossless_png else 3
    indicators.append(
        {
            "name": "ELA Spatial Variance",
            "value": f"CV {block_cv:.2f} | std {std_err:.2f}",
            "points": spread_points,
            "max_points": 12,
            "status": "flagged" if spread_points >= 10 else ("review" if spread_points >= 3 else "normal"),
        }
    )
    score += spread_points

    # 3. Copy-Move Detection
    cm_points = 0
    if cm_clusters >= 1 and cm_matches >= 14:
        cm_points = 38 if not cm_metrics["repetitive_texture_warning"] else 24
        findings.append(
            {
                "severity": "danger",
                "category": "Copy-Move",
                "title": "Consistent copy-move feature clusters detected",
                "detail": (
                    f"OpenCV ORB matching identified {cm_clusters} geometrically consistent cluster(s) "
                    f"spanning {cm_matches} keypoint pairs with parallel translation vectors. "
                    "Inspect the Copy-Move Matches tab to verify whether regions are duplicated."
                ),
            }
        )
    elif cm_clusters >= 1:
        cm_points = 22 if not cm_metrics["repetitive_texture_warning"] else 14
        findings.append(
            {
                "severity": "warning",
                "category": "Copy-Move",
                "title": "Potential duplicated feature cluster found",
                "detail": (
                    f"Found {cm_clusters} cluster(s) ({cm_matches} keypoint pairs). "
                    "Manual visual inspection is required to rule out naturally repeating structures."
                ),
            }
        )
    else:
        findings.append(
            {
                "severity": "ok",
                "category": "Copy-Move",
                "title": "No copy-move feature clusters flagged",
                "detail": (
                    f"Analyzed {cm_metrics['keypoints_detected']} ORB keypoints "
                    f"({cm_metrics['raw_matches']} distant matches) with no consistent translation clusters."
                ),
            }
        )

    if cm_metrics.get("repetitive_texture_warning"):
        findings.append(
            {
                "severity": "info",
                "category": "Copy-Move",
                "title": "Repetitive texture caution",
                "detail": (
                    "The image contains many repeating visual features (e.g., patterns, tiles, foliage, or text), "
                    "which can increase false-positive matches in automated copy-move detection."
                ),
            }
        )

    indicators.append(
        {
            "name": "Copy-Move Feature Clusters",
            "value": f"{cm_clusters} cluster(s) | {cm_matches} pairs",
            "points": cm_points,
            "max_points": 38,
            "status": "flagged" if cm_points >= 24 else ("review" if cm_points >= 14 else "normal"),
        }
    )
    score += cm_points

    # 4. Metadata & Software indicators
    sw_points = 14 if metadata.get("software_detected") else 0
    ts_mismatch = any("timestamp mismatch" in f["title"].lower() for f in metadata_flags)
    ts_points = 6 if ts_mismatch else 0
    ext_points = 4 if metadata.get("extension_mismatch") else 0

    meta_total = min(24, sw_points + ts_points + ext_points)
    indicators.append(
        {
            "name": "Metadata & Provenance Flags",
            "value": (
                ", ".join(metadata["software_detected"])
                if metadata.get("software_detected")
                else ("Timestamp mismatch" if ts_mismatch else ("Extension mismatch" if ext_points else "No red flags"))
            ),
            "points": meta_total,
            "max_points": 24,
            "status": "flagged" if meta_total >= 14 else ("review" if meta_total >= 4 else "normal"),
        }
    )
    score += meta_total

    score = max(0, min(100, int(round(score))))

    if score >= 55:
        risk_level = "High"
        verdict = "Suspicious Indicators Found"
        is_suspicious = True
        summary = (
            "Multiple forensic indicators warrant detailed manual investigation. "
            "Review the ELA heatmap, copy-move clusters, and metadata provenance carefully."
        )
    elif score >= 35:
        risk_level = "Elevated"
        verdict = "Suspicious Indicators Found"
        is_suspicious = True
        summary = (
            "Elevated anomaly indicators detected in one or more forensic checks. "
            "Manual visual review and source verification are recommended."
        )
    elif score >= 18:
        risk_level = "Moderate"
        verdict = "Review Recommended"
        is_suspicious = False
        summary = (
            "Minor or moderate indicators were observed (such as editing metadata or compression variance). "
            "These can occur in legitimately processed images as well as edited ones."
        )
    else:
        risk_level = "Low"
        verdict = "No Strong Indicators"
        is_suspicious = False
        summary = (
            "No strong automated forgery indicators were detected by ELA, copy-move matching, or metadata checks. "
            "Note that this does NOT guarantee the image is authentic."
        )

    return score, risk_level, verdict, is_suspicious, indicators, findings, summary


def analyze_jpeg_compression(pil_img: Image.Image, rgb: np.ndarray) -> dict[str, Any]:
    """Analyze JPEG quantization tables and DCT coefficient periodicity indicators.

    Never claims definitive proof of double compression; reports measured values only.
    """
    fmt = (pil_img.format or "UNKNOWN").upper()
    if fmt != "JPEG":
        return {
            "applicable": False,
            "format": fmt,
            "estimated_quality": None,
            "has_quant_tables": False,
            "table_count": 0,
            "subsampling": "N/A (lossless / non-JPEG)",
            "progressive": False,
            "dct_comb_ratio": None,
            "double_compression_hint": False,
            "note": (
                f"Image format is {fmt}. JPEG quantization tables and double-compression "
                "DCT artifacts are only directly observable on JPEG files."
            ),
        }

    # Standard IJG Q=50 luminance quantization matrix (row-major 8x8)
    std_luma_q50 = np.array(
        [
            [16, 11, 10, 16, 24, 40, 51, 61],
            [12, 12, 14, 19, 26, 58, 60, 55],
            [14, 13, 16, 24, 40, 57, 69, 56],
            [14, 17, 22, 29, 51, 87, 80, 62],
            [18, 22, 37, 56, 68, 109, 103, 77],
            [24, 35, 55, 64, 81, 104, 113, 92],
            [49, 64, 78, 87, 103, 121, 120, 101],
            [72, 92, 95, 98, 112, 100, 103, 99],
        ],
        dtype=np.float32,
    )

    quant = getattr(pil_img, "quantization", None) or {}
    table_count = len(quant)
    estimated_quality: int | None = None
    if 0 in quant and len(quant[0]) == 64:
        q_obs = np.array(quant[0], dtype=np.float32).reshape((8, 8))
        # Find IJG quality 1..100 minimizing mean absolute difference against observed table
        best_q = 75
        best_err = float("inf")
        for q in range(1, 101):
            scale = 5000.0 / q if q < 50 else 200.0 - 2.0 * q
            q_cand = np.clip(np.floor((std_luma_q50 * scale + 50.0) / 100.0), 1, 255)
            err = float(np.mean(np.abs(q_obs - q_cand)))
            if err < best_err:
                best_err = err
                best_q = q
        estimated_quality = best_q

    # Estimate subsampling from Pillow's JPEG metadata when available
    subsampling_code = pil_img.info.get("subsampling")
    subsampling_map = {0: "4:4:4 (No chroma subsampling)", 1: "4:2:2", 2: "4:2:0 (Standard)"}
    subsampling = subsampling_map.get(subsampling_code, "Standard / Unspecified")
    progressive = bool(pil_img.info.get("progressive", 0))

    # Light 8x8 DCT AC histogram periodicity check (uint8 full gray; cast only tiny 8x8 patches)
    gray_u8 = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    h, w = gray_u8.shape
    step_y = max(8, ((h // 8) // 24) * 8)
    step_x = max(8, ((w // 8) // 24) * 8)
    ac_vals: list[float] = []
    for y in range(0, h - 7, step_y):
        for x in range(0, w - 7, step_x):
            patch = gray_u8[y : y + 8, x : x + 8].astype(np.float32) - 128.0
            dct_blk = cv2.dct(patch)
            ac_vals.append(float(dct_blk[0, 1]))
            ac_vals.append(float(dct_blk[1, 0]))
    del gray_u8
    arr_ac = np.round(np.array(ac_vals, dtype=np.float32)).astype(np.int32)
    arr_ac = arr_ac[(arr_ac >= -40) & (arr_ac <= 40) & (arr_ac != 0)]
    comb_ratio = 1.0
    if len(arr_ac) >= 120:
        hist, _ = np.histogram(arr_ac, bins=np.arange(-40, 42))
        nz_even = float(np.sum(hist[::2]))
        nz_odd = float(np.sum(hist[1::2]))
        if nz_even + nz_odd > 0:
            comb_ratio = round(max(nz_even, nz_odd) / max(min(nz_even, nz_odd), 1.0), 3)

    double_hint = comb_ratio >= 1.55 and (estimated_quality is not None and estimated_quality >= 70)
    note = (
        f"Estimated JPEG luminance quality ≈ Q{estimated_quality} ({table_count} quantization table(s)). "
        if estimated_quality is not None
        else "Quantization table not available for quality estimation. "
    )
    if double_hint:
        note += (
            f"Elevated DCT coefficient histogram asymmetry (ratio={comb_ratio:.2f}) can occur after "
            "re-saving at a different quality, though sharp graphics or resizing may produce similar ratios."
        )
    else:
        note += f"DCT coefficient periodicity ratio is {comb_ratio:.2f} (within typical single-compression range)."

    return {
        "applicable": True,
        "format": fmt,
        "estimated_quality": estimated_quality,
        "has_quant_tables": table_count > 0,
        "table_count": table_count,
        "subsampling": subsampling,
        "progressive": progressive,
        "dct_comb_ratio": comb_ratio,
        "double_compression_hint": double_hint,
        "note": note,
    }


def analyze_noise_patterns(rgb: np.ndarray) -> dict[str, Any]:
    """Estimate high-frequency residual noise variance across full-resolution spatial blocks.

    Processed strip-by-strip in uint8 (exact |gray - medianBlur(gray, 3)|) to keep RAM tiny.
    """
    gray_u8 = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    h, w = gray_u8.shape

    block_size = max(24, min(64, min(h, w) // 12))
    bh = max(1, h // block_size)
    bw = max(1, w // block_size)
    block_noise = np.zeros((bh, bw), dtype=np.float32)

    strip_blocks = max(1, 384 // block_size)
    strip_h = strip_blocks * block_size
    for b0 in range(0, bh, strip_blocks):
        b1 = min(bh, b0 + strip_blocks)
        y0 = b0 * block_size
        y1 = b1 * block_size
        # Include 1px halo so 3x3 medianBlur matches full-frame output identically
        pad_top = 1 if y0 > 0 else 0
        pad_bot = 1 if y1 < h else 0
        g_strip = gray_u8[y0 - pad_top : y1 + pad_bot, : bw * block_size]
        s_strip = cv2.medianBlur(g_strip, 3)
        diff_strip = cv2.absdiff(g_strip, s_strip)
        valid = diff_strip[pad_top : diff_strip.shape[0] - pad_bot]
        sub_bh = b1 - b0
        blocks = valid.reshape(sub_bh, block_size, bw, block_size)
        block_noise[b0:b1] = 1.4826 * np.median(blocks, axis=(1, 3))
        del g_strip, s_strip, diff_strip, valid, blocks
    del gray_u8

    global_median = float(np.median(block_noise))
    global_mean = float(np.mean(block_noise))
    global_std = float(np.std(block_noise))
    max_noise = float(np.max(block_noise))
    noise_cv = global_std / max(global_mean, 0.25)
    noise_ratio = max_noise / max(global_median, 0.65)

    outlier_blocks = int(np.sum(np.abs(block_noise - global_median) > max(1.8, 2.8 * global_std)))
    total_blocks = int(bh * bw)
    outlier_pct = round((outlier_blocks / max(total_blocks, 1)) * 100.0, 2)
    noise_anomaly_hint = noise_ratio >= 3.8 and outlier_pct >= 2.5

    note = (
        f"Median residual noise σ={global_median:.2f}, max/median ratio={noise_ratio:.2f}×, "
        f"outlier blocks={outlier_blocks}/{total_blocks} ({outlier_pct:.1f}%). "
    )
    if noise_anomaly_hint:
        note += (
            "Significant local noise inconsistency detected across blocks. This can occur in spliced regions, "
            "localized blur/retouching, or natural depth-of-field bokeh/flat backgrounds."
        )
    else:
        note += "Spatial residual noise distribution appears relatively consistent."

    return {
        "block_size": block_size,
        "total_blocks": total_blocks,
        "global_median_sigma": round(global_median, 3),
        "global_mean_sigma": round(global_mean, 3),
        "global_std_sigma": round(global_std, 3),
        "max_sigma": round(max_noise, 3),
        "noise_cv": round(noise_cv, 3),
        "noise_ratio": round(noise_ratio, 3),
        "outlier_blocks": outlier_blocks,
        "outlier_pct": outlier_pct,
        "anomaly_hint": noise_anomaly_hint,
        "note": note,
    }


def _compute_ssim(gray_a: np.ndarray, gray_b: np.ndarray) -> float:
    """Compute mean Structural Similarity Index (SSIM) using float32 OpenCV Gaussian windows."""
    a = gray_a.astype(np.float32)
    b = gray_b.astype(np.float32)
    c1 = np.float32((0.01 * 255.0) ** 2)
    c2 = np.float32((0.03 * 255.0) ** 2)

    mu_a = cv2.GaussianBlur(a, (11, 11), 1.5)
    mu_b = cv2.GaussianBlur(b, (11, 11), 1.5)
    mu_a2 = mu_a * mu_a
    mu_b2 = mu_b * mu_b
    mu_ab = mu_a * mu_b

    sigma_a2 = cv2.GaussianBlur(a * a, (11, 11), 1.5) - mu_a2
    sigma_b2 = cv2.GaussianBlur(b * b, (11, 11), 1.5) - mu_b2
    sigma_ab = cv2.GaussianBlur(a * b, (11, 11), 1.5) - mu_ab

    num = (2.0 * mu_ab + c1) * (2.0 * sigma_ab + c2)
    den = (mu_a2 + mu_b2 + c1) * (sigma_a2 + sigma_b2 + c2)
    ssim_val = float(np.clip(np.mean(num / np.maximum(den, 1e-6)), -1.0, 1.0))
    del a, b, mu_a, mu_b, mu_a2, mu_b2, mu_ab, sigma_a2, sigma_b2, sigma_ab, num, den
    return ssim_val


def _flat_metadata_map(meta: dict[str, Any]) -> dict[str, str]:
    """Flatten extracted metadata dictionary for clean key-by-key diffing."""
    flat: dict[str, str] = {}
    for k, v in (meta.get("file_info") or {}).items():
        flat[f"File: {k}"] = str(v)
    if meta.get("gps"):
        flat["GPS Coordinates"] = str(meta["gps"])
    for k, v in (meta.get("exif") or {}).items():
        flat[f"EXIF: {k}"] = str(v)
    for k, v in (meta.get("png_info") or {}).items():
        flat[f"PNG: {k}"] = str(v)
    return flat


def run_side_by_side_comparison(
    orig_path: Path,
    orig_filename: str,
    orig_size: int,
    orig_sha256: str,
    susp_path: Path,
    susp_filename: str,
    susp_size: int,
    susp_sha256: str,
    output_dir: Path,
    comp_prefix: str,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Compare an original reference image against a suspected image using OpenCV/Pillow/NumPy."""
    output_dir.mkdir(parents=True, exist_ok=True)

    with Image.open(orig_path) as im_o:
        im_o.load()
        o_fmt = (im_o.format or "UNKNOWN").upper()
        o_w, o_h = im_o.size
        o_meta, _ = extract_metadata(im_o, orig_filename, orig_size)
        o_rgb = _to_rgb_array(im_o)

    with Image.open(susp_path) as im_s:
        im_s.load()
        s_fmt = (im_s.format or "UNKNOWN").upper()
        s_w, s_h = im_s.size
        s_meta, _ = extract_metadata(im_s, susp_filename, susp_size)
        s_rgb = _to_rgb_array(im_s)

    hashes_identical = orig_sha256.lower() == susp_sha256.lower()
    dims_match = (o_w == s_w and o_h == s_h)

    # Align suspected image onto original canvas size ONLY for structural pixel diff
    target_h, target_w = o_rgb.shape[:2]
    if s_rgb.shape[:2] != (target_h, target_w):
        s_aligned = cv2.resize(s_rgb, (target_w, target_h), interpolation=cv2.INTER_AREA)
        del s_rgb
    else:
        s_aligned = s_rgb

    # Full-resolution pixel diff stats via uint8 cv2.absdiff (4x lower RAM than float32)
    diff_u8 = cv2.absdiff(o_rgb, s_aligned)
    total_vals = target_h * target_w * 3
    total_px = target_h * target_w
    sum_sq = 0.0
    sum_diff_px = 0.0
    changed_px = 0
    max_diff = 0.0
    hist = np.zeros(256, dtype=np.int64)

    for y0 in range(0, target_h, 512):
        y1 = min(target_h, y0 + 512)
        sd = diff_u8[y0:y1]
        sum_sq += float(np.sum(sd.astype(np.float64) ** 2))
        sg = np.mean(sd, axis=2, dtype=np.float32)
        sum_diff_px += float(np.sum(sg, dtype=np.float64))
        s_max = float(np.max(sg))
        if s_max > max_diff:
            max_diff = s_max
        changed_px += int(np.sum(sg > 8.0))
        hist += np.bincount(np.rint(sg).astype(np.uint8).ravel(), minlength=256)[:256]
        del sg

    mse = sum_sq / max(total_vals, 1)
    psnr = 100.0 if mse < 1e-6 else float(min(99.99, 20.0 * math.log10(255.0 / math.sqrt(mse))))
    mean_diff = sum_diff_px / max(total_px, 1)
    changed_pixel_pct = (changed_px / max(total_px, 1)) * 100.0
    p995 = max(_histogram_percentile(hist, total_px, 99.5), 15.0)

    # Compute SSIM & visual outputs on bounded canvas (<= MAX_VIS_DIM) to avoid 512MB OOM
    o_vis, vis_scale = _resize_for_vis(o_rgb)
    s_vis, _ = _resize_for_vis(s_aligned)
    d_vis_src, _ = _resize_for_vis(diff_u8)
    del o_rgb, s_aligned, diff_u8

    o_gray = cv2.cvtColor(o_vis, cv2.COLOR_RGB2GRAY)
    s_gray = cv2.cvtColor(s_vis, cv2.COLOR_RGB2GRAY)
    ssim = _compute_ssim(o_gray, s_gray)
    del o_gray, s_gray, o_vis

    # Amplified difference visualization
    scale = 1.0 if max_diff > 180 else min(12.0, 255.0 / max(max_diff, 16.0))
    diff_vis = cv2.convertScaleAbs(d_vis_src, alpha=scale)
    diff_fname = f"{comp_prefix}_diff.png"
    _save_png(diff_vis, output_dir / diff_fname)
    del diff_vis

    # Difference heatmap overlay + changed-region bounding boxes
    diff_gray_v = np.mean(d_vis_src, axis=2, dtype=np.float32)
    del d_vis_src
    norm_diff = np.clip(diff_gray_v / p995, 0.0, 1.0)
    heat_u8 = np.clip(norm_diff * 255.0, 0, 255).astype(np.uint8)
    heat_bgr = cv2.applyColorMap(heat_u8, cv2.COLORMAP_INFERNO)
    heat_rgb = cv2.cvtColor(heat_bgr, cv2.COLOR_BGR2RGB)
    del heat_bgr, heat_u8
    alpha = np.clip(norm_diff * 0.78, 0.0, 0.78)[..., np.newaxis]
    del norm_diff
    overlay = np.clip(s_vis.astype(np.float32) * 0.75 * (1.0 - alpha) + heat_rgb.astype(np.float32) * alpha, 0, 255).astype(np.uint8)
    del heat_rgb, alpha, s_vis

    vh, vw = overlay.shape[:2]
    changed_mask_v = (diff_gray_v > 8.0).astype(np.uint8) * 255
    del diff_gray_v
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (7, 7))
    clean_mask = cv2.morphologyEx(changed_mask_v, cv2.MORPH_CLOSE, kernel)
    contours, _ = cv2.findContours(clean_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    del changed_mask_v, clean_mask

    inv_vis = 1.0 / max(vis_scale, 1e-6)
    min_area = max(80, int(vh * vw * 0.002))
    changed_boxes: list[dict[str, int | float]] = []
    overlay_bgr = cv2.cvtColor(overlay, cv2.COLOR_RGB2BGR)
    del overlay
    for idx, cnt in enumerate(sorted(contours, key=cv2.contourArea, reverse=True)[:8], start=1):
        area = cv2.contourArea(cnt)
        if area < min_area:
            continue
        x, y, bw, bh = cv2.boundingRect(cnt)
        changed_boxes.append({
            "x": int(round(x * inv_vis)),
            "y": int(round(y * inv_vis)),
            "w": int(round(bw * inv_vis)),
            "h": int(round(bh * inv_vis)),
            "area_pct": round((area / float(vh * vw)) * 100.0, 2),
        })
        cv2.rectangle(overlay_bgr, (x, y), (x + bw, y + bh), (68, 68, 255), max(2, min(4, min(vw, vh) // 250)))
        cv2.putText(
            overlay_bgr,
            f"D{idx}",
            (x + 2, max(16, y - 4)),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.55,
            (0, 230, 255),
            2,
            cv2.LINE_AA,
        )
    overlay_out = cv2.cvtColor(overlay_bgr, cv2.COLOR_BGR2RGB)
    del overlay_bgr

    heat_fname = f"{comp_prefix}_diff_heatmap.png"
    _save_png(overlay_out, output_dir / heat_fname)
    del overlay_out
    gc.collect()

    # Metadata diff
    o_flat = _flat_metadata_map(o_meta)
    s_flat = _flat_metadata_map(s_meta)
    all_keys = sorted(set(o_flat.keys()) | set(s_flat.keys()))
    meta_diff: dict[str, list[dict[str, str]]] = {"changed": [], "added": [], "removed": []}
    for k in all_keys:
        if k in o_flat and k in s_flat:
            if o_flat[k] != s_flat[k]:
                meta_diff["changed"].append({"field": k, "original": o_flat[k], "suspected": s_flat[k]})
        elif k in s_flat:
            meta_diff["added"].append({"field": k, "value": s_flat[k]})
        else:
            meta_diff["removed"].append({"field": k, "value": o_flat[k]})

    findings: list[dict[str, str]] = []
    if hashes_identical:
        findings.append({
            "severity": "ok",
            "title": "Exact byte-for-byte SHA-256 match",
            "detail": "Both uploaded files share the identical SHA-256 digest and pixel contents.",
        })
    else:
        findings.append({
            "severity": "warning",
            "title": "SHA-256 digests differ",
            "detail": (
                "The binary contents of the two files differ. This can result from editing, cropping, "
                "re-compression, or metadata changes — it does not by itself prove malicious intent."
            ),
        })
    if not dims_match:
        findings.append({
            "severity": "warning",
            "title": "Image dimensions differ",
            "detail": f"Original is {o_w}×{o_h} px while suspected image is {s_w}×{s_h} px (suspected resized to match for diff).",
        })
    if changed_pixel_pct > 0.5:
        findings.append({
            "severity": "danger" if changed_pixel_pct > 10.0 or ssim < 0.90 else "warning",
            "title": "Localized visual differences detected",
            "detail": (
                f"{changed_pixel_pct:.2f}% of pixels differ by >8/255 intensity levels (SSIM={ssim:.4f}, PSNR={psnr:.2f} dB) "
                f"across {len(changed_boxes)} highlighted region(s)."
            ),
        })
    elif not hashes_identical:
        findings.append({
            "severity": "info",
            "title": "Minimal visual pixel change",
            "detail": (
                f"Files differ at the byte level, but visual similarity is very high (SSIM={ssim:.4f}, changed pixels={changed_pixel_pct:.2f}%). "
                "Differences may be metadata-only or light re-compression."
            ),
        })
    if meta_diff["changed"] or meta_diff["added"] or meta_diff["removed"]:
        findings.append({
            "severity": "info",
            "title": "Metadata differences found",
            "detail": (
                f"{len(meta_diff['changed'])} changed, {len(meta_diff['added'])} added, and "
                f"{len(meta_diff['removed'])} removed metadata field(s)."
            ),
        })

    comparison_data = {
        "orig_format": o_fmt,
        "orig_width": o_w,
        "orig_height": o_h,
        "susp_format": s_fmt,
        "susp_width": s_w,
        "susp_height": s_h,
        "hashes_identical": hashes_identical,
        "dims_match": dims_match,
        "ssim": round(ssim, 4),
        "psnr_db": round(psnr, 2),
        "mse": round(mse, 3),
        "mean_diff": round(mean_diff, 3),
        "max_diff": round(max_diff, 2),
        "changed_pixel_pct": round(changed_pixel_pct, 3),
        "diff_scale_factor": round(scale, 2),
        "changed_regions": changed_boxes,
        "metadata_diff": meta_diff,
        "findings": findings,
    }
    return comparison_data, {"diff": diff_fname, "heatmap": heat_fname}


def run_forensic_analysis(
    source_path: Path,
    original_filename: str,
    file_size_bytes: int,
    output_dir: Path,
    case_prefix: str,
    ela_quality: int = 90,
) -> tuple[ForensicResult, dict[str, str]]:
    """Run full forensic pipeline on a stored image and save visualization artifacts.

    Returns:
        (ForensicResult, {"ela": filename, "heatmap": filename, "copymove": filename})
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    # Stage 1: Extract metadata, format, and JPEG compression profile, then close Pillow handle
    with Image.open(source_path) as pil_img:
        pil_img.load()
        fmt = (pil_img.format or "UNKNOWN").upper()
        width, height = pil_img.size
        color_mode = pil_img.mode
        metadata, metadata_flags = extract_metadata(pil_img, original_filename, file_size_bytes)
        rgb = _to_rgb_array(pil_img)
        jpeg_metrics = analyze_jpeg_compression(pil_img, rgb)

    ela_fname = f"{case_prefix}_ela.png"
    heatmap_fname = f"{case_prefix}_heatmap.png"
    copymove_fname = f"{case_prefix}_copymove.png"

    # Stage 2: Run ELA sequentially, save PNGs immediately, and free arrays before next step
    ela_vis, heatmap_vis, ela_metrics = run_ela(rgb, quality=ela_quality)
    _save_png(ela_vis, output_dir / ela_fname)
    del ela_vis
    _save_png(heatmap_vis, output_dir / heatmap_fname)
    del heatmap_vis
    gc.collect()

    # Stage 3: Run OpenCV ORB copy-move detection, save PNG immediately, and free array
    copymove_vis, cm_metrics = run_copy_move_detection(rgb)
    _save_png(copymove_vis, output_dir / copymove_fname)
    del copymove_vis
    gc.collect()

    # Stage 4: Run spatial residual noise consistency analysis and release full-res rgb
    noise_metrics = analyze_noise_patterns(rgb)
    del rgb
    gc.collect()

    # Transparent composite scoring (preserves existing baseline weights)
    score, risk_level, verdict, is_suspicious, indicators, findings, summary = _compute_assessment(
        fmt, ela_metrics, cm_metrics, metadata, metadata_flags
    )

    # Append informational / anomaly findings from JPEG Compression & Noise Analysis
    if jpeg_metrics.get("applicable"):
        findings.append(
            {
                "severity": "warning" if jpeg_metrics.get("double_compression_hint") else "info",
                "category": "Compression",
                "title": (
                    "Possible double-compression DCT indicator"
                    if jpeg_metrics.get("double_compression_hint")
                    else f"JPEG compression profile (~Q{jpeg_metrics.get('estimated_quality') or '?'})"
                ),
                "detail": str(jpeg_metrics.get("note", "")),
            }
        )
    else:
        findings.append(
            {
                "severity": "info",
                "category": "Compression",
                "title": f"Non-JPEG container ({fmt})",
                "detail": str(jpeg_metrics.get("note", "")),
            }
        )

    findings.append(
        {
            "severity": "warning" if noise_metrics.get("anomaly_hint") else "ok",
            "category": "Noise",
            "title": (
                "Localized residual noise variance detected"
                if noise_metrics.get("anomaly_hint")
                else "Consistent spatial noise pattern"
            ),
            "detail": str(noise_metrics.get("note", "")),
        }
    )

    stats = {
        "ela": ela_metrics,
        "copymove": cm_metrics,
        "jpeg_compression": jpeg_metrics,
        "noise_analysis": noise_metrics,
        "limitations": LIMITATIONS_LIST,
    }

    metadata_flags_count = sum(
        1 for f in metadata_flags if f.get("severity") in ("warning", "danger")
    )

    result = ForensicResult(
        image_format=fmt,
        width=width,
        height=height,
        color_mode=color_mode,
        indicator_score=score,
        risk_level=risk_level,
        verdict=verdict,
        is_suspicious=is_suspicious,
        ela_mean=float(ela_metrics["mean"]),
        ela_std=float(ela_metrics["std"]),
        ela_max=float(ela_metrics["max"]),
        ela_p99=float(ela_metrics["p99"]),
        ela_block_ratio=float(ela_metrics["block_ratio"]),
        copymove_matches=int(cm_metrics["clustered_matches"]),
        copymove_clusters=int(cm_metrics["clusters_found"]),
        metadata_flags_count=metadata_flags_count,
        summary_notes=summary,
        metadata=metadata,
        findings=findings,
        indicators=indicators,
        stats=stats,
    )
    artifact_names = {
        "ela": ela_fname,
        "heatmap": heatmap_fname,
        "copymove": copymove_fname,
    }
    return result, artifact_names
