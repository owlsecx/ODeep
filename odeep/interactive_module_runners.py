from __future__ import annotations

import os
from typing import Optional

from .archive_inspector import inspect_archive
from .binary_diff import binary_diff
from .constants import C, MAX_FILE_DISPLAY, color, plain
from .core_utilities import entropy_bar, entropy_label, safe_int
from .entropy_map import entropy_map, entropy_summary
from .exif_extractor import extract_exif
from .export import export_results
from .file_carving import CARVE_SIGNATURES, file_carving
from .hash_verification import compute_all_hashes, hash_verify
from .hex_dump import hex_dump, hex_dump_search
from .memory_forensics import MEMORY_PATTERNS, vol_like_memory
from .overlay_polyglot import auto_deep_analyze, overlay_analysis
from .regex_pattern_search import BUILTIN_PATTERNS, regex_search
from .spinner import Spinner
from .steganography_detection import steg_detect
from .string_extractor import extract_strings
from .timeline_analysis import timeline_analysis
from .ui_helpers import alert, err, gi, good, info, kv, ph, sec, subsec, warn

def _require_file(prompt: str = "[»] File path: ") -> Optional[str]:
    path = gi(prompt)
    if not path:
        return None
    path = os.path.expanduser(path)
    if not os.path.isfile(path):
        alert("File not found: " + path, "HIGH")
        return None
    return path


def mod_carving():
    ph("File Carving")
    path = _require_file()
    if not path:
        return

    out_dir = gi("[»] Output directory (default: carved): ") or "carved"

    # Type selection
    print()
    print(color("  Available types: " + ", ".join(CARVE_SIGNATURES.keys()), C.DIM + C.WHITE))
    type_input = gi("[»] Types to carve (comma-separated, blank = ALL): ")
    types = [t.strip().upper() for t in type_input.split(",") if t.strip()] or None

    with Spinner("Scanning for file signatures…"):
        result = file_carving(path, os.path.expanduser(out_dir), types)
    print()

    sec("Carved Results")
    if "error" in result:
        err(result["error"])
    elif "message" in result:
        warn(result["message"])
        info(f"Searched types: {', '.join(result.get('searched', []))}")
    else:
        good(f"Total files recovered: {result['total'] - result['not_written']}")
        if result["not_written"]:
            err(f"Not written: {result['not_written']}")
        info(f"Output directory: {result['output_dir']}")
        for ftype, entries in result.get("carved", {}).items():
            subsec(f"{ftype} — {len(entries)} file(s)")
            for e in entries:
                kv("  Offset",   e["offset"])
                kv("  Size",     e["size"])
                kv("  MD5",      e["md5"])
                if not e["complete"]:
                    kv("  State", "cut or damaged")
                kv("  Saved to", e.get("path", "not written"))
    export_results(result, "carved")


def mod_hexdump():
    ph("Hex Dump Viewer")
    path = _require_file()
    if not path:
        return

    offset = safe_int(gi("[»] Start offset (hex/dec, default 0): ") or "0")
    length = safe_int(gi("[»] Bytes to show (default 256): ") or "256")
    if length <= 0:
        length = 256
    if length > 65536:
        length = 65536
        warn("Capped at 65536 bytes for display")

    sec("Hex Dump")
    header = color(
        f"  {'Offset':8}  {'00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F':<49}  ASCII",
        C.YELLOW + C.BOLD
    )
    print(header)
    print(color("  " + "─" * 74, C.DIM))

    if offset < 0:
        offset = max(os.path.getsize(path) + offset, 0)
    lines = hex_dump(path, offset, length)
    for line in lines:
        print(line)

    # Offer search
    srch = gi("[»] Search hex bytes (e.g. FF D8, blank to skip): ")
    if srch:
        try:
            pattern = bytes.fromhex(srch)
        except ValueError:
            err("Not hex bytes: " + srch)
            pattern = b""
        hits = hex_dump_search(path, pattern) if pattern else []
        sec("Search Hits")
        if not hits:
            warn("Pattern not found")
        else:
            for h in hits[:20]:
                kv("Offset",  h["offset"])
                kv("Context", h["ascii"])
            if len(hits) > 20:
                info(f"… {len(hits) - 20} more (use export to see all)")

    found = {"search": srch, "hits": hits} if srch else {}
    export_results({"file": path, "hexdump": hex_dump(path, offset, length, plain_text=True), **found}, "hexdump")


def mod_entropymap():
    ph("Entropy Map")
    path = _require_file()
    if not path:
        return

    block_size = safe_int(gi("[»] Block size bytes (default 1024): ") or "1024")
    if block_size < 64:
        block_size = 64

    with Spinner("Computing entropy…"):
        emap = entropy_map(path, block_size)
    if emap and "error" in emap[0]:
        err(emap[0]["error"])
        return
    summary = entropy_summary(emap)

    sec("Summary")
    for k, v in summary.items():
        kv(k, v)

    sec("Entropy Map")
    print(color(
        f"  {'Offset':>10}  {'Entropy':>8}  {'Label':<30}  Visual",
        C.YELLOW + C.BOLD
    ))
    print(color("  " + "─" * 72, C.DIM))

    shown = 0
    for block in emap:
        if shown >= MAX_FILE_DISPLAY:
            info(f"… {len(emap) - shown} more blocks (use export to see all)")
            break
        e     = block["entropy"]
        label, clr = entropy_label(e)
        bar   = entropy_bar(e, 24)
        addr  = color(f"{block['offset_hex']:>10}", C.PURPLE)
        ent_s = color(f"{e:8.4f}", clr)
        lbl_s = color(f"{label:<30}", clr)
        print(f"  {addr}  {ent_s}  {lbl_s}  {bar}")
        shown += 1

    export_results({"entropy_map": emap, "summary": summary}, "entropy")


def mod_regexsearch():
    ph("Regex / Pattern Search")
    path = _require_file()
    if not path:
        return

    print()
    print(color("  Built-in patterns:", C.YELLOW + C.BOLD))
    for i, name in enumerate(BUILTIN_PATTERNS):
        print(f"  {color(f'[{i+1:2d}]', C.CYAN)} {name}")
    print(f"  {color('[C]', C.MAGENTA)}  Custom pattern")
    print()

    choice = gi("[»] Select (number or C): ")
    pattern_names = list(BUILTIN_PATTERNS.keys())

    if choice.upper() == "C":
        pat_str = gi("[»] Enter regex pattern: ")
        if not pat_str:
            return
        pat_label = "Custom"
    else:
        idx = safe_int(choice) - 1
        if not (0 <= idx < len(pattern_names)):
            alert("Invalid selection", "MED")
            return
        pat_label = pattern_names[idx]
        pat_str   = BUILTIN_PATTERNS[pat_label]

    max_m = safe_int(gi("[»] Max matches (default 200): ") or "200")
    if max_m <= 0:
        max_m = 200

    with Spinner(f"Searching for {pat_label}…"):
        matches = regex_search(path, pat_str, max_matches=max_m, name="" if pat_label == "Custom" else pat_label)

    sec(f"Results — {pat_label}")
    if not matches or ("error" in matches[0] or "message" in matches[0]):
        info(str(matches[0] if matches else "No matches"))
    else:
        for i, m in enumerate(matches, 1):
            print(
                f"  {color(f'[{i:4d}]', C.DIM+C.WHITE)}"
                f"  {color(m['offset'], C.PURPLE)}"
                f"  {color(plain(m['match'])[:120], C.GREEN)}"
            )
        if matches[-1].get("more"):
            info(matches[-1]["more"])
    export_results({"file": path, "pattern": pat_label, "matches": matches}, "regex_search")


def mod_timeline():
    ph("Timeline & Metadata Analysis")
    path = _require_file()
    if not path:
        return

    with Spinner("Analyzing metadata…"):
        tl = timeline_analysis(path)

    sec("File Information")
    for k, v in tl.items():
        if k == "suspicion_flags":
            continue
        if isinstance(v, list):
            kv(k, ", ".join(str(x) for x in v))
        else:
            kv(k, v)

    flags = tl.get("suspicion_flags", [])
    if flags:
        sec("Suspicion Flags")
        for f in flags:
            alert(f, "MED")
    else:
        good("No suspicion flags detected")

    export_results({"timeline": tl}, "timeline")


def mod_stegdetect():
    ph("Steganography Detection")
    path = _require_file("[»] Image path: ")
    if not path:
        return

    with Spinner("Analyzing image…"):
        detect = steg_detect(path)

    if "error" in detect:
        err(detect["error"])
        return

    sec("Detection Results")
    for k, v in detect.items():
        if k in ("lsb_verdict", "lsb_risk", "size_anomaly", "exif_anomalies"):
            continue
        kv(k, v)

    sec("Verdicts")
    for k in ("lsb_verdict", "size_anomaly"):
        v = detect.get(k)
        if v:
            risk = detect.get("lsb_risk", "LOW")
            clr  = C.RED if "HIGH" in risk else C.ORANGE if "MODERATE" in risk else C.GREEN
            print(f"  {color(v, clr)}")

    anomalies = detect.get("exif_anomalies", [])
    if anomalies:
        sec("EXIF Anomalies")
        for a in anomalies:
            alert(a, "MED")

    export_results({"steganography": detect}, "steg_detect")


def mod_exif():
    ph("EXIF / Metadata Extractor")
    path = _require_file("[»] Image path: ")
    if not path:
        return

    with Spinner("Extracting EXIF…"):
        exif = extract_exif(path)

    if "error" in exif:
        warn(exif["error"])
        return

    sec("EXIF Data")
    for k, v in exif.items():
        if k == "GPSInfo":
            subsec("GPS Information")
            for gk, gv in v.items():
                kv(f"  {gk}", gv)
        elif k == "GPS_MapsURL":
            kv("Google Maps", v)
            print(color(f"   → {v}", C.BLUE + C.UNDERLINE))
        else:
            kv(k, str(v)[:400])

    export_results({"exif": exif}, "exif")


def mod_hashes():
    ph("Hash Verification & Computation")
    path = _require_file()
    if not path:
        return

    with Spinner("Computing hashes…"):
        hashes = compute_all_hashes(path)

    sec("File Hashes")
    for algo, digest in hashes.items():
        kv(algo, digest)

    verify = gi("\n[?] Verify against known hash? (Y/N): ").upper()
    if verify == "Y":
        expected = gi("[»] Paste expected hash: ")
        algo_in  = gi("[»] Algorithm (md5/sha1/sha256/sha512, default sha256): ") or "sha256"
        v_result = hash_verify(path, expected, algo_in)
        sec("Verification")
        hashes = {**hashes, "verification": v_result}
        if "error" in v_result:
            err(v_result["error"])
            export_results({"file": path, "hashes": hashes}, "hashes")
            return
        clr = C.GREEN if v_result.get("match") else C.RED
        print(color(f"  {v_result['verdict']}", clr + C.BOLD))
        kv("Algorithm", v_result["algorithm"])
        kv("Expected",  v_result["expected"])
        kv("Computed",  v_result["computed"])

    export_results({"hashes": hashes}, "hashes")


def mod_strings():
    ph("String Extractor")
    path = _require_file()
    if not path:
        return

    min_len  = safe_int(gi("[»] Minimum string length (default 4): ") or "4")
    enc_in   = gi("[»] Encoding  [A]SCII / [U]nicode (default A): ").upper() or "A"
    encoding = "unicode" if enc_in == "U" else "ascii"
    uniq     = gi("[»] Deduplicate? (Y/N, default Y): ").upper() or "Y"

    with Spinner(f"Extracting {encoding} strings…"):
        strs = extract_strings(path, min_len=min_len, encoding=encoding, unique=(uniq == "Y"))

    sec(f"Strings — {len(strs)} found")
    for i, s in enumerate(strs[:MAX_FILE_DISPLAY], 1):
        print(f"  {color(f'{i:6d}', C.DIM+C.WHITE)}  {color(s[:400], C.WHITE)}")
    if len(strs) > MAX_FILE_DISPLAY:
        info(f"… {len(strs) - MAX_FILE_DISPLAY} more (export to see all)")

    export_results({"strings": strs}, "strings")


def mod_vollike():
    ph("Vol-like Memory Forensics")
    path = _require_file("[»] Memory dump / binary path: ")
    if not path:
        return

    with Spinner("Deep memory analysis…"):
        mem = vol_like_memory(path)

    sec("Memory Forensics Results")
    kv("ASCII strings found",   mem.get("ascii_strings_count", 0))
    kv("Unicode strings found", mem.get("unicode_strings_count", 0))

    for key in MEMORY_PATTERNS:
        hits = mem.get(key)
        if hits:
            subsec(f"{key} ({hits['different']} different)")
            for h in hits["first"][:10]:
                print(color(f"     {plain(h)[:200]}", C.WHITE))

    export_results({"memory": mem}, "memory")


def mod_archive():
    ph("Archive Inspector")
    path = _require_file("[»] Archive path: ")
    if not path:
        return

    with Spinner("Inspecting archive…"):
        result = inspect_archive(path)

    sec("Archive Info")
    kv("Type",        result.get("type", "Unknown"))
    kv("Entry count", result.get("entry_count", "N/A"))
    if result.get("encrypted_entries"):
        alert(f"{result['encrypted_entries']} encrypted entries", "MED")
    if result.get("error"):
        err(result["error"])
    if result.get("comment"):
        kv("Comment", result["comment"])

    entries = result.get("entries", [])
    if entries:
        sec("Contents")
        print(color(f"  {'Name':<40}  {'Size':>10}  {'Compressed':>10}  {'Encrypted':>9}", C.YELLOW + C.BOLD))
        print(color("  " + "─" * 74, C.DIM))
        for e in entries[:80]:
            enc = color("YES", C.RED) if e.get("encrypted") else color("no", C.DIM)
            print(
                f"  {color(plain(e['name'])[:40].ljust(40), C.WHITE)}"
                f"  {e.get('size','?'):>10}"
                f"  {e.get('compressed','?'):>10}"
                f"        {enc}"
            )
        if len(entries) > 80:
            info(f"… {len(entries)-80} more entries (export to see all)")

    export_results(result, "archive")


def mod_bindiff():
    ph("Binary Diff")
    path1 = _require_file("[»] First file path: ")
    if not path1:
        return
    path2 = _require_file("[»] Second file path: ")
    if not path2:
        return

    with Spinner("Comparing files…"):
        diff = binary_diff(path1, path2)

    sec("Comparison")
    if "error" in diff:
        err(diff["error"])
        return
    kv("File 1",      diff.get("file1", ""))
    kv("File 2",      diff.get("file2", ""))
    kv("Size 1",      diff.get("size1", ""))
    kv("Size 2",      diff.get("size2", ""))

    if diff.get("identical"):
        good("Files are IDENTICAL")
    else:
        warn(f"Files differ — {diff['diff_count']} difference segment(s), {diff['bytes_different']} byte(s)")
        diffs = diff.get("differences", [])
        if len(diffs) > 20:
            info(f"first 20 shown, {len(diffs)} in the export")
        for i, d in enumerate(diffs[:20], 1):
            subsec(f"Diff #{i} at offset {d['offset']} ({d['length']} bytes)")
            kv("  File 1", d["file1_hex"][:60])
            kv("  File 2", d["file2_hex"][:60])

    export_results(diff, "bindiff")


def mod_overlay():
    ph("Overlay / Polyglot Detection")
    path = _require_file()
    if not path:
        return

    with Spinner("Scanning for appended / overlay data…"):
        res = overlay_analysis(path)

    sec("Overlay Analysis")
    if "error" in res:
        err(res["error"])
        return
    for k in ("container_type", "file_size", "logical_size", "overlay_size",
              "overlay_entropy", "overlay_detected_type", "overlay_md5"):
        if k in res:
            kv(k, res[k])

    if res.get("overlay_preview_hex"):
        subsec("Overlay preview (first 64 bytes)")
        print(color("     " + res["overlay_preview_hex"], C.WHITE))
        print(color("     " + res["overlay_preview_ascii"], C.TEAL))

    if res.get("suspicious"):
        alert(res["verdict"], "HIGH")
    elif res.get("verdict"):
        good(res["verdict"])
    elif res.get("message"):
        info(res["message"])

    export_results({"overlay": res}, "overlay")


def mod_auto():
    ph("Auto Deep Analyze")
    path = _require_file()
    if not path:
        return

    print(color("\n  [▶] Starting comprehensive analysis…\n", C.YELLOW + C.BOLD))
    results = auto_deep_analyze(path)

    if "error" in results:
        err(results["error"])
        return
    sec("Summary")
    risk  = results.get("risk_level", "UNKNOWN")
    score = results.get("risk_score", 0)
    clr   = C.RED if risk in ("CRITICAL","HIGH") else C.ORANGE if risk == "MODERATE" else C.GREEN
    print()
    print(color(f"   Risk Level : {risk}", clr + C.BOLD))
    print(color(f"   Risk Score : {score}/100", clr))
    print()

    hashes = results.get("hashes", {})
    sec("Hashes")
    for k, v in hashes.items():
        kv(k, v)

    tl = results.get("timeline", {})
    sec("Timeline")
    for k in ("filename", "size", "file_type", "atime", "mtime", "ctime"):
        if k in tl:
            kv(k, tl[k])

    e_sum = results.get("entropy_summary", {})
    if e_sum:
        sec("Entropy Summary")
        for k, v in e_sum.items():
            kv(k, v)

    patterns = results.get("patterns", {})
    if patterns:
        sec("Pattern Matches")
        for k, v in patterns.items():
            subsec(f"{k} ({v['different']} different)")
            for item in v["first"][:5]:
                print(color(f"    {plain(item)[:200]}", C.WHITE))

    risk_notes = results.get("risk_notes", [])
    if risk_notes:
        sec("Risk Notes")
        for note in risk_notes:
            alert(note, "MED")

    export_results(results, "odeepforensics_auto")
