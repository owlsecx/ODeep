from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .archive_inspector import inspect_archive
from .constants import TOOL_NAME, VERSION
from .core_utilities import entropy, read_file
from .entropy_map import entropy_map, entropy_summary
from .exif_extractor import extract_exif
from .extent import file_extent
from .file_carving import file_carving
from .hash_functions import hash_bytes
from .hash_verification import compute_all_hashes
from .memory_forensics import vol_like_memory
from .mime_type_detection import COMPRESSED, detect_filetype, signature_of
from .regex_pattern_search import multi_pattern_scan
from .spinner import Spinner
from .steganography_detection import steg_detect
from .string_extractor import extract_strings
from .timeline_analysis import timeline_analysis

_CONTAINERS = ((b"\xff\xd8\xff", "jpeg"), (b"\x89PNG\r\n\x1a\n", "png"), (b"GIF8", "gif"), (b"%PDF-", "pdf"), (b"PK\x03\x04", "zip"))

def _logical_end(data) -> Tuple[Optional[int], str, bool]:
    """(where the file really ends, its type, is it complete), found through
    its structure: the last end mark may belong to what was appended."""
    for magic, kind in _CONTAINERS:
        if data[:len(magic)] == magic:
            found = file_extent(data, 0, kind)
            return (found[0], kind.upper(), found[1]) if found else (None, kind.upper(), False)
    return None, "", False

def overlay_analysis(filepath: str) -> Dict[str, Any]:
    data = read_file(filepath)
    if data is None:
        return {"error": "Cannot read file"}

    end, ctype, complete = _logical_end(data)
    result: Dict[str, Any] = {
        "file_size":      len(data),
        "container_type": ctype or "unsupported/unknown",
    }
    if end is not None and not complete:
        result["message"] = f"This {ctype} is cut or damaged: its end cannot be found"
        return result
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

    sub = signature_of(overlay)[0]
    result["overlay_entropy"]       = round(entropy(overlay), 4)
    result["overlay_detected_type"] = sub or "unknown / raw bytes"
    result["overlay_md5"]           = hash_bytes(overlay, "md5")
    result["overlay_preview_hex"]   = overlay[:64].hex(" ")
    result["overlay_preview_ascii"] = "".join(
        chr(b) if 32 <= b <= 126 else "." for b in overlay[:64]
    )
    if ctype == "JPEG" and overlay[:3] == b"\xff\xd8\xff" and b"MPF\0" in data[:262144]:
        result["verdict"] = "Second picture after the end, as cameras write it (Multi-Picture Format)"
        return result
    if not overlay.strip(b"\0\r\n \t"):
        result["verdict"] = f"{len(overlay)} byte(s) of padding after the end, no data"
        return result
    result["verdict"] = (
        f"APPENDED DATA DETECTED — {len(overlay)} byte(s) after logical {ctype} end"
    )
    result["suspicious"] = True
    return result


def auto_deep_analyze(filepath: str) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    if read_file(filepath) is None:
        return {"target": filepath, "error": "Cannot read file"}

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
        high = [b for b in emap if b.get("entropy", 0) > 7.5]
        results["entropy_high_blocks"] = high[:10]

    with Spinner("Multi-pattern scan…"):
        results["patterns"] = multi_pattern_scan(filepath)

    with Spinner("String extraction…"):
        strs = extract_strings(filepath, min_len=6, unique=True)
        results["strings_total"]  = len(strs)
        results["strings_sample"] = strs[:80]

    with Spinner("File carving…"):
        results["carved"] = file_carving(filepath, None)

    with Spinner("Steganography detection…"):
        ft = detect_filetype(filepath)
        if any(k in ft.get("detected", "").lower() for k in ("image", "jpeg", "png", "gif", "bmp", "bitmap", "tiff", "webp")):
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

    data   = read_file(filepath)
    ext    = signature_of(data)[1] if data else ""
    blocks = max(len(emap), 1)
    if len(high) > 3 and len(high) / blocks > 0.25 and ext not in COMPRESSED:
        risk_score += 30
        what = "possibly packed" if ext in ("elf", "exe", "macho", "class") else "encrypted, or compressed in an unknown format"
        risk_notes.append(f"{len(high)} of {blocks} blocks have high entropy, unusual for this type of file ({what})")

    steg = results.get("steganography", {})
    if steg.get("lsb_risk") == "HIGH":
        risk_score += 25
        risk_notes.append(steg["lsb_verdict"])
    elif steg.get("lsb_risk") == "MODERATE":
        risk_score += 10
        risk_notes.append(steg["lsb_verdict"])

    tl = results.get("timeline", {})
    if tl.get("suspicion_flags"):
        risk_score += 15
        risk_notes.extend(tl["suspicion_flags"])

    patterns = results.get("patterns", {})
    if "Private Key" in patterns:
        risk_score += 20
        risk_notes.append("Private cryptographic key material found in file")
    if "Credit" in patterns:
        risk_score += 20
        risk_notes.append("Possible credit card numbers detected (check digit is correct)")
    if "JWT" in patterns:
        risk_score += 10
        risk_notes.append("JWT token(s) found")

    # documents, archives and programs hold other files as a matter of course
    found = results["carved"]["total"]
    if found:
        risk_notes.append(f"{found} embedded file(s) found (not counted: --carve DIR or menu 1 writes them out)")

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
