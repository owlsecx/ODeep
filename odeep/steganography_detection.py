from __future__ import annotations

import collections
import math
import os
from typing import Any, Dict, Optional, Tuple

from .exif_extractor import exif_anomalies
from .optional_deps import Image, PIL_AVAILABLE

# formats that keep every pixel value; hidden bits do not survive the others
_LOSSLESS = {"PNG", "BMP", "TIFF", "GIF", "PPM", "TGA", "ICO"}

def _unevenness(counts: Dict[int, int], shift: int) -> Tuple[float, int]:
    """How far the counts of the value pairs (0,1),(2,3)… are from equal, as
    chi-square per pair: 1 is pure chance. shift=1 takes (1,2),(3,4)…"""
    total, pairs = 0.0, 0
    for low in range(shift, 255, 2):
        a, b = counts.get(low, 0), counts.get(low + 1, 0)
        if a + b >= 20:
            total += (a - b) ** 2 / (a + b)
            pairs += 1
    return (total / pairs if pairs else 0.0), pairs

def _hidden_part(values: bytes) -> Optional[str]:
    """Writing data into the lowest bits makes the two values of each pair
    equally frequent, and leaves the pairs in between unequal. A photo has
    both unequal, noise and even gradients have both equal."""
    for share, name in ((1, "the whole image"), (2, "the first half"), (4, "the first quarter"), (16, "the first sixteenth")):
        counts = collections.Counter(values[:len(values) // share])
        ratio, pairs = _unevenness(counts, 0)
        # a plain area has few pairs; then only large counts say something
        if not pairs or pairs < 10 and max(counts.values()) < 2000:
            continue
        between, _ = _unevenness(counts, 1)
        spread = 4 * math.sqrt(2 / pairs)
        if abs(ratio - 1) <= spread and between > 3 + 2 * spread:
            return name
    return None

def steg_detect(filepath: str) -> Dict:
    result: Dict[str, Any] = {}

    if not PIL_AVAILABLE:
        result["error"] = "Pillow not installed — run: pip install Pillow"
        return result

    try:
        with Image.open(filepath) as img:
            img.load()
    except Exception as e:                      # damaged pictures raise many kinds
        return {"error": f"Cannot open image: {e}"}

    result["format"]      = img.format
    result["mode"]        = img.mode
    result["dimensions"]  = f"{img.width} × {img.height}"
    result["total_pixels"] = img.width * img.height

    # ── 1. Lowest bits of the pixels ──
    if img.format not in _LOSSLESS:
        result["lsb_verdict"] = f"Not checked — {img.format} does not keep pixel values, data is hidden there in other ways"
        result["lsb_risk"]    = "NONE"
    elif img.mode not in ("RGB", "RGBA", "L", "LA"):
        result["lsb_verdict"] = f"Not checked — the pixels are of the kind {img.mode}, not plain colour values"
        result["lsb_risk"]    = "NONE"
    else:
        bands = img.getbands()
        raw   = img.tobytes()
        found: Dict[str, str] = {}
        for i, band in enumerate(bands):
            if band != "A":
                values = raw[i::len(bands)]
                ones   = sum(n for v, n in collections.Counter(values).items() if v & 1)
                result[f"lsb_ones_{band}"] = f"{ones / len(values) * 100:.2f}%"
                part = _hidden_part(values)
                if part:
                    found[band] = part
        if found:
            where = ", ".join(f"{band}: {part}" for band, part in found.items())
            several = len(found) * 2 > len([b for b in bands if b != "A"])
            result["lsb_risk"]    = "HIGH" if several else "MODERATE"
            result["lsb_verdict"] = f"{result['lsb_risk']} suspicion — value pairs are equally frequent as after writing data into the lowest bits ({where})"
        else:
            result["lsb_verdict"] = "No sign of data written into the lowest bits (data spread thinly over the image does not show)"
            result["lsb_risk"]    = "LOW"

    # ── 2. EXIF anomalies ──
    unusual = exif_anomalies(filepath)
    if unusual:
        result["exif_anomalies"] = unusual

    # ── 3. Image size vs file size ratio ──
    ratio = os.path.getsize(filepath) / max(img.width * img.height * len(img.getbands()), 1)
    result["size_ratio"] = round(ratio, 4)
    if ratio > 2.0 and img.format == "PNG" and os.path.getsize(filepath) > 65536:
        result["size_anomaly"] = f"File is {ratio:.1f}× expected pixel data size"

    return result
