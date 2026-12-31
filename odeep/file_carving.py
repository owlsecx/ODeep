from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core_utilities import human_size, read_file
from .extent import find_files
from .hash_functions import hash_bytes
from .ui_helpers import warn

CARVE_SIGNATURES = {
    "JPEG":   {"header": b"\xFF\xD8\xFF",          "kind": "jpeg",   "ext": "jpg"},
    "PNG":    {"header": b"\x89PNG\r\n\x1A\n",     "kind": "png",    "ext": "png"},
    "PDF":    {"header": b"%PDF-",                 "kind": "pdf",    "ext": "pdf"},
    "ZIP":    {"header": b"PK\x03\x04",            "kind": "zip",    "ext": "zip"},
    "GIF":    {"header": b"GIF8",                  "kind": "gif",    "ext": "gif"},
    "ELF":    {"header": b"\x7FELF",               "kind": "elf",    "ext": "elf"},
    "SQLITE": {"header": b"SQLite format 3\x00",   "kind": "sqlite", "ext": "db"},
    "MP3":    {"header": b"ID3",                   "kind": "mp3",    "ext": "mp3"},
    "GZIP":   {"header": b"\x1F\x8B\x08",          "kind": "gzip",   "ext": "gz"},
}

def file_carving(
    filepath: str,
    out_dir: Optional[str] = "carved",
    types: Optional[List[str]] = None,
    progress_cb=None,
) -> Dict[str, Any]:
    """Find embedded files by following their own structure to its end. With
    out_dir they are written there, without it only their place is reported."""
    unknown = [t for t in types or [] if t not in CARVE_SIGNATURES]
    if unknown:
        return {"error": f"Unknown type: {', '.join(unknown)} (known: {', '.join(CARVE_SIGNATURES)})"}
    data = read_file(filepath)
    if data is None:
        return {"error": "Cannot read file"}
    sigs = {k: v for k, v in CARVE_SIGNATURES.items() if not types or k in types}
    carved: Dict[str, List[Dict]] = {}
    total = failed = 0
    itself = ""

    for typ, sig in sigs.items():
        for idx, (pos, size, complete) in enumerate(find_files(data, sig["header"], sig["kind"])):
            if pos == 0 and size == len(data):
                itself = typ                    # the file is one of this type, nothing is embedded
                continue
            digest = hash_bytes(memoryview(data)[pos:pos + size], "md5")
            entry: Dict[str, Any] = {"offset": hex(pos), "size": human_size(size), "size_bytes": size, "complete": complete, "md5": digest}
            if out_dir is not None:
                out_file = os.path.join(out_dir, f"{typ}_{digest[:8]}_{idx}.{sig['ext']}")
                try:
                    Path(out_dir).mkdir(parents=True, exist_ok=True)
                    with open(out_file, "wb") as cf:
                        cf.write(memoryview(data)[pos:pos + size])
                    entry["path"] = out_file
                except OSError as e:
                    failed += 1
                    warn(f"Could not write carved file: {e}")
            carved.setdefault(typ, []).append(entry)
            total += 1
            if progress_cb:
                progress_cb(typ, total)

    result: Dict[str, Any] = {"total": total, "searched": list(sigs)}
    if itself:
        result["file_itself"] = f"{itself}, complete"
    if total:
        result["carved"] = carved
        if out_dir is not None:
            result["output_dir"] = out_dir
            result["not_written"] = failed
    else:
        result["message"] = "No embedded files found"
    return result
