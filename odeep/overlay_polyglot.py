from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .archive_inspector import inspect_archive
from .constants import TOOL_NAME, VERSION
from .core_utilities import entropy, read_file
from .entropy_map import entropy_map, entropy_summary
from .exif_extractor import extract_exif
from .file_carving import file_carving
from .hash_functions import hash_bytes
from .hash_verification import compute_all_hashes
from .memory_forensics import vol_like_memory
from .mime_type_detection import MAGIC_SIGNATURES, detect_filetype
from .regex_pattern_search import multi_pattern_scan
from .spinner import Spinner
from .steganography_detection import steg_detect
from .string_extractor import extract_strings
from .timeline_analysis import timeline_analysis

def _logical_end(data: bytes) -> Tuple[Optional[int], str]:
    """Return (offset_of_logical_end, container_type) for known container types."""
    if data[:3] == b"\xff\xd8\xff":
        pos = data.rfind(b"\xff\xd9")
        if pos != -1:
            return pos + 2, "JPEG"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        pos = data.rfind(b"IEND\xae\x42\x60\x82")
        if pos != -1:
            return pos + 8, "PNG"
    if data[:4] == b"GIF8":
        pos = data.rfind(b"\x00\x3b")
        if pos != -1:
            return pos + 2, "GIF"
    if data[:5] == b"%PDF-":
        pos = data.rfind(b"%%EOF")
        if pos != -1:
            end = pos + 5
            # absorb a trailing CR/LF that legitimately belongs to the PDF
            while end < len(data) and data[end] in (0x0d, 0x0a):
                end += 1
            return end, "PDF"
    if data[:4] == b"PK\x03\x04":
        pos = data.rfind(b"PK\x05\x06")
        if pos != -1 and pos + 22 <= len(data):
            comment_len = int.from_bytes(data[pos + 20:pos + 22], "little")
            return pos + 22 + comment_len, "ZIP"
    return None, ""


def overlay_analysis(filepath: str) -> Dict[str, Any]:
    data = read_file(filepath)
    if not data:
        return {"error": "Cannot read file"}

    end, ctype = _logical_end(data)
    result: Dict[str, Any] = {
        "file_size":      len(data),
        "container_type": ctype or "unsupported/unknown",
    }
    if end is None:
        result["message"] = (
            "No known container end-marker found "
            "(supported: JPEG, PNG, GIF, PDF, ZIP)."
        )
        return result

    result["logical_size"] = end
    overlay = data[end:]
    result["overlay_size"] = len(overlay)

    if not overlay:
        result["verdict"] = "No overlay / appended data detected"
        return result

    # Identify the appended payload by signature
    sub = None
    for sig_bytes, offset, ftype, _ext in MAGIC_SIGNATURES:
        if overlay[offset:offset + len(sig_bytes)] == sig_bytes:
            sub = ftype
            break

    result["overlay_entropy"]       = round(entropy(overlay), 4)
    result["overlay_detected_type"] = sub or "unknown / raw bytes"
    result["overlay_md5"]           = hash_bytes(overlay, "md5")
    result["overlay_preview_hex"]   = overlay[:64].hex(" ")
    result["overlay_preview_ascii"] = "".join(
        chr(b) if 32 <= b <= 126 else "." for b in overlay[:64]
    )
    result["verdict"] = (
        f"APPENDED DATA DETECTED — {len(overlay)} byte(s) after logical {ctype} end"
    )
    result["suspicious"] = True
    return result


def auto_deep_analyze(filepath: str) -> Dict[str, Any]:
    results: Dict[str, Any] = {}

    results["scan_time"]   = datetime.now().isoformat()
    results["tool"]        = f"{TOOL_NAME} v{VERSION}"
    results["target"]      = str(Path(filepath).resolve())

    with Spinner("Computing hashes…"):
        results["hashes"] = compute_all_hashes(filepath)

    with Spinner("Timeline & metadata…"):
        results["timeline"] = timeline_analysis(filepath)

    with Spinner("Entropy analysis…"):
        emap = entropy_map(filepath, 4096)
        results["entropy_summary"] = entropy_summary(emap)
        results["entropy_high_blocks"] = [
            b for b in emap if b.get("entropy", 0) > 7.0
        ][:10]

    with Spinner("Multi-pattern scan…"):
        results["patterns"] = multi_pattern_scan(filepath)

    with Spinner("String extraction…"):
        strs = extract_strings(filepath, min_len=6, unique=True)
        results["strings_total"]  = len(strs)
        results["strings_sample"] = strs[:80]

    with Spinner("File carving…"):
        carved = file_carving(filepath)
        results["carved"] = carved

    with Spinner("Steganography detection…"):
        ft = detect_filetype(filepath)
        if any(k in ft.get("detected", "").lower() for k in ("image", "jpeg", "png", "gif", "bmp", "tiff")):
            results["steganography"] = steg_detect(filepath)
        else:
            results["steganography"] = {"skipped": "Not an image file"}

    with Spinner("EXIF extraction…"):
        exif = extract_exif(filepath)
        results["exif"] = exif

    with Spinner("Archive inspection…"):
        results["archive"] = inspect_archive(filepath)

    with Spinner("Memory-like forensics…"):
        results["memory"] = vol_like_memory(filepath)

    with Spinner("Overlay / polyglot detection…"):
        results["overlay"] = overlay_analysis(filepath)

    # ── Risk scoring ──────────────────────────────────────────────────────────
    risk_score = 0
    risk_notes = []

    e_sum = results.get("entropy_summary", {})
    if e_sum.get("high_blocks", 0) > 3:
        risk_score += 30
        risk_notes.append(f"{e_sum['high_blocks']} high-entropy blocks (possible encrypted/packed data)")

    steg = results.get("steganography", {})
    if steg.get("lsb_risk") == "HIGH":
        risk_score += 25
        risk_notes.append("High LSB entropy — possible steganographic payload")
    elif steg.get("lsb_risk") == "MODERATE":
        risk_score += 10
        risk_notes.append("Moderate LSB entropy anomaly")

    tl = results.get("timeline", {})
    if tl.get("suspicion_flags"):
        risk_score += 15
        risk_notes.extend(tl["suspicion_flags"])

    patterns = results.get("patterns", {})
    if "Private Key" in patterns:
        risk_score += 20
        risk_notes.append("Private cryptographic key material found in file")
    if "Credit Card" in patterns:
        risk_score += 20
        risk_notes.append("Possible credit card numbers detected")
    if "JWT" in patterns:
        risk_score += 10
        risk_notes.append("JWT token(s) found")

    carved_c = results.get("carved", {}).get("total", 0)
    if carved_c > 0:
        risk_score += min(carved_c * 5, 20)
        risk_notes.append(f"{carved_c} embedded file(s) carved from data")

    overlay = results.get("overlay", {})
    if overlay.get("suspicious"):
        risk_score += 20
        risk_notes.append(overlay.get("verdict", "Appended overlay data detected"))

    results["risk_score"] = min(risk_score, 100)
    results["risk_level"] = (
        "CRITICAL" if risk_score >= 75 else
        "HIGH"     if risk_score >= 50 else
        "MODERATE" if risk_score >= 25 else
        "LOW"
    )
    results["risk_notes"] = risk_notes

    return results
