from __future__ import annotations

from .optional_deps import Image

import collections
import math
import os
from typing import Any, Dict

from .core_utilities import read_file
from .exif_extractor import extract_exif
from .optional_deps import PIL_AVAILABLE

def steg_detect(filepath: str) -> Dict:
    result: Dict[str, Any] = {}

    if not PIL_AVAILABLE:
        result["error"] = "Pillow not installed — run: pip install Pillow"
        return result

    try:
        img = Image.open(filepath)
    except Exception as e:
        return {"error": f"Cannot open image: {e}"}

    result["format"]      = img.format
    result["mode"]        = img.mode
    result["dimensions"]  = f"{img.width} × {img.height}"
    result["total_pixels"] = img.width * img.height

    # ── 1. LSB analysis ──────────────────────────────────────────────────────
    if img.mode in ("RGB", "RGBA"):
        rgb = img.convert("RGB")
        pixels = list(rgb.getdata())

        r_lsb = [px[0] & 1 for px in pixels]
        g_lsb = [px[1] & 1 for px in pixels]
        b_lsb = [px[2] & 1 for px in pixels]

        def bit_entropy(bits):
            if not bits:
                return 0.0
            ones = sum(bits)
            zeros = len(bits) - ones
            t = len(bits)
            if ones == 0 or zeros == 0:
                return 0.0
            return -(ones / t * math.log2(ones / t) + zeros / t * math.log2(zeros / t))

        re_bits = bit_entropy(r_lsb)
        ge_bits = bit_entropy(g_lsb)
        be_bits = bit_entropy(b_lsb)

        result["lsb_entropy_R"] = round(re_bits, 4)
        result["lsb_entropy_G"] = round(ge_bits, 4)
        result["lsb_entropy_B"] = round(be_bits, 4)
        avg_lsb = (re_bits + ge_bits + be_bits) / 3
        result["lsb_avg_entropy"] = round(avg_lsb, 4)

        if avg_lsb > 0.95:
            result["lsb_verdict"] = "HIGH suspicion — LSB entropy near maximum; possible hidden payload"
            result["lsb_risk"]    = "HIGH"
        elif avg_lsb > 0.85:
            result["lsb_verdict"] = "MODERATE suspicion — LSB distribution unusually uniform"
            result["lsb_risk"]    = "MODERATE"
        else:
            result["lsb_verdict"] = "Low suspicion — LSB distribution appears natural"
            result["lsb_risk"]    = "LOW"

    # ── 2. Chi-square analysis on byte values ────────────────────────────────
    data = read_file(filepath)
    if data:
        counts   = collections.Counter(data)
        expected = len(data) / 256.0
        if expected > 0:
            chi2 = sum((counts.get(i, 0) - expected) ** 2 / expected for i in range(256))
            result["chi2_statistic"]  = round(chi2, 2)
            result["chi2_verdict"]    = (
                "Suspiciously uniform byte distribution (possible encryption/steg)"
                if chi2 < 250 else "Normal byte distribution"
            )

    # ── 3. EXIF anomalies ────────────────────────────────────────────────────
    exif = extract_exif(filepath)
    if "error" not in exif:
        unusual = []
        for k, v in exif.items():
            if isinstance(v, bytes) and len(v) > 512:
                unusual.append(f"Large EXIF field '{k}' ({len(v)} bytes)")
        if unusual:
            result["exif_anomalies"] = unusual

    # ── 4. Image size vs file size ratio ─────────────────────────────────────
    try:
        file_size  = os.path.getsize(filepath)
        pixel_size = img.width * img.height * len(img.mode)
        ratio      = file_size / max(pixel_size, 1)
        result["size_ratio"]  = round(ratio, 4)
        if ratio > 2.0 and img.format == "PNG":
            result["size_anomaly"] = f"File is {ratio:.1f}× expected pixel data size"
    except Exception:
        pass

    return result
