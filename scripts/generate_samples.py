"""Generate deterministic synthetic sample images for manual and automated forensic testing.

Creates four test fixtures inside sample_images/:
1. sample_authentic.jpg        - Clean uniform JPEG scene (baseline low indicator score)
2. sample_copymove_forged.jpg  - Contains a clearly cloned textured patch (triggers OpenCV ORB clusters)
3. sample_spliced_edited.jpg   - Contains a re-compressed/spliced patch + Adobe Photoshop EXIF tag + timestamp drift
4. sample_clean.png            - Clean lossless PNG graphic with benign metadata
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, PngImagePlugin

OUT_DIR = Path(__file__).resolve().parent.parent / "sample_images"


def _make_textured_scene(width: int = 800, height: int = 560, seed: int = 42) -> Image.Image:
    """Create a realistic, non-repeating organic textured scene suitable for ORB & ELA testing."""
    rng = np.random.default_rng(seed)

    # Smooth sky-to-ground gradient with subtle organic low-frequency variation
    yy, xx = np.mgrid[0:height, 0:width]
    r = np.clip(42 + (yy / height) * 80 + 18 * np.sin(xx / 95.0) + 10 * np.cos(yy / 70.0), 0, 255)
    g = np.clip(62 + (yy / height) * 68 + 14 * np.cos(xx / 80.0) + 8 * np.sin((xx + yy) / 110.0), 0, 255)
    b = np.clip(102 + (1.0 - yy / height) * 95 + 12 * np.sin(yy / 65.0), 0, 255)
    # Natural camera sensor-like noise across whole frame for consistent baseline ELA
    noise = rng.normal(0, 6.5, size=(height, width, 3))
    arr = np.clip(np.stack([r, g, b], axis=2) + noise, 0, 255).astype(np.uint8)

    img = Image.fromarray(arr)
    draw = ImageDraw.Draw(img)

    # Soft rolling hills & varied non-repeating organic shapes (no uniform window grids)
    hill_colors = [(44, 72, 68), (52, 86, 78), (38, 60, 56)]
    for h_idx, h_col in enumerate(hill_colors):
        pts = [(0, height)]
        base_y = 260 + h_idx * 55
        for x in range(0, width + 20, 20):
            y = base_y + int(32 * np.sin(x / (110.0 + h_idx * 35.0) + h_idx * 1.9)) + int(rng.integers(-6, 7))
            pts.append((x, y))
        pts.append((width, height))
        draw.polygon(pts, fill=h_col)

    # Unique distant varied landmarks (different shapes, sizes, rotations)
    draw.ellipse([540, 72, 628, 160], fill=(235, 224, 195))
    draw.polygon([(60, 290), (145, 195), (230, 290)], fill=(78, 92, 114))
    draw.polygon([(205, 310), (315, 175), (415, 310)], fill=(66, 78, 102))

    # Re-add fine uniform grain so edges & smooth sky behave naturally under JPEG compression
    grained = np.asarray(img, dtype=np.float32) + rng.normal(0, 4.0, size=(height, width, 3))
    img = Image.fromarray(np.clip(grained, 0, 255).astype(np.uint8))
    draw = ImageDraw.Draw(img)

    # Unique foreground textured badge/object (the object cloned in sample_copymove_forged.jpg)
    draw.rounded_rectangle([120, 360, 290, 470], radius=10, fill=(215, 78, 65), outline=(255, 245, 220), width=3)
    draw.ellipse([145, 382, 205, 442], fill=(245, 205, 65), outline=(30, 25, 20), width=3)
    draw.polygon([(220, 442), (248, 384), (274, 442)], fill=(40, 195, 165), outline=(255, 255, 255))
    draw.line([135, 456, 275, 456], fill=(255, 255, 255), width=3)

    # Deterministic unique micro-texture inside the badge (strong distinct ORB keypoints)
    for k in range(36):
        px = int(130 + rng.integers(0, 150))
        py = int(370 + rng.integers(0, 90))
        sz = int(rng.integers(3, 6))
        col = (int(rng.integers(180, 255)), int(rng.integers(180, 255)), int(rng.integers(180, 255))) if k % 2 else (25, 25, 35)
        draw.rectangle([px, py, px + sz, py + sz], fill=col)

    return img


def generate_all(output_dir: Path = OUT_DIR) -> dict[str, Path]:
    """Generate all sample test images and write a SHA256SUMS.txt manifest."""
    output_dir.mkdir(parents=True, exist_ok=True)
    created: dict[str, Path] = {}

    # 1. Authentic uniform JPEG
    base = _make_textured_scene(seed=101)
    auth_path = output_dir / "sample_authentic.jpg"
    exif_auth = Image.Exif()
    exif_auth[271] = "SampleCamera"
    exif_auth[272] = "SC-2000"
    exif_auth[305] = "SC-2000 Firmware 1.4"
    exif_auth[306] = "2026:10:15 09:30:00"
    exif_auth[36867] = "2026:10:15 09:30:00"
    base.save(auth_path, format="JPEG", quality=92, exif=exif_auth.tobytes())
    created["authentic"] = auth_path

    # 2. Copy-move forged JPEG (clone the high-texture badge to another area)
    cm_img = base.copy()
    patch = cm_img.crop((116, 356, 294, 474))
    cm_img.paste(patch, (485, 345))
    cm_path = output_dir / "sample_copymove_forged.jpg"
    cm_img.save(cm_path, format="JPEG", quality=90)
    created["copymove"] = cm_path

    # 3. Spliced & metadata-edited JPEG (high-frequency patch pasted onto low-quality JPEG + Photoshop tag)
    import io
    low_buf = io.BytesIO()
    base.save(low_buf, format="JPEG", quality=45)
    low_buf.seek(0)
    recomp = Image.open(low_buf).convert("RGB")
    rng = np.random.default_rng(7)
    splice_arr = rng.integers(0, 255, size=(130, 170, 3), dtype=np.uint8)
    splice_patch = Image.fromarray(splice_arr)
    sd = ImageDraw.Draw(splice_patch)
    sd.rectangle([6, 6, 164, 124], outline=(255, 255, 255), width=3)
    sd.text((22, 54), "SPLICED AREA", fill=(255, 240, 80))
    recomp.paste(splice_patch, (320, 180))

    exif_edit = Image.Exif()
    exif_edit[271] = "SampleCamera"
    exif_edit[305] = "Adobe Photoshop 26.0 (Windows)"
    exif_edit[36867] = "2026:10:15 09:30:00"
    exif_edit[306] = "2026:11:02 18:45:12"
    splice_path = output_dir / "sample_spliced_edited.jpg"
    recomp.save(splice_path, format="JPEG", quality=98, exif=exif_edit.tobytes())
    created["spliced"] = splice_path

    # 4. Clean PNG graphic
    png_img = _make_textured_scene(width=640, height=440, seed=202)
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Title", "Clean PNG Forensic Baseline")
    meta.add_text("Author", "DIFEVS Test Suite")
    png_path = output_dir / "sample_clean.png"
    png_img.save(png_path, format="PNG", pnginfo=meta)
    created["png"] = png_path

    # Write SHA256SUMS.txt manifest for easy hash verification testing
    manifest_lines = []
    for path in sorted(created.values()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest_lines.append(f"{digest}  {path.name}")
    (output_dir / "SHA256SUMS.txt").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    return created


if __name__ == "__main__":
    files = generate_all()
    print(f"Generated {len(files)} sample images in {OUT_DIR}:")
    for label, path in files.items():
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        print(f"  [{label:10s}] {path.name}  SHA-256: {digest}")
