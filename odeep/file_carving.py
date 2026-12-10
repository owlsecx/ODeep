from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core_utilities import human_size, read_file
from .hash_functions import hash_bytes
from .ui_helpers import warn

CARVE_SIGNATURES = {
    "JPEG": {
        "header":  b"\xFF\xD8\xFF",
        "footer":  b"\xFF\xD9",
        "ext":     "jpg",
        "max_sz":  20 * 1024 * 1024,
    },
    "PNG": {
        "header":  b"\x89PNG\r\n\x1A\n",
        "footer":  b"IEND\xAE\x42\x60\x82",
        "ext":     "png",
        "max_sz":  20 * 1024 * 1024,
    },
    "PDF": {
        "header":  b"%PDF-",
        "footer":  b"%%EOF",
        "ext":     "pdf",
        "max_sz":  100 * 1024 * 1024,
    },
    "ZIP": {
        "header":  b"PK\x03\x04",
        "footer":  b"PK\x05\x06",
        "ext":     "zip",
        "max_sz":  200 * 1024 * 1024,
    },
    "GIF": {
        "header":  b"GIF8",
        "footer":  b"\x00\x3B",
        "ext":     "gif",
        "max_sz":  10 * 1024 * 1024,
    },
    "ELF": {
        "header":  b"\x7FELF",
        "footer":  None,
        "ext":     "elf",
        "max_sz":  50 * 1024 * 1024,
    },
    "SQLITE": {
        "header":  b"SQLite format 3\x00",
        "footer":  None,
        "ext":     "db",
        "max_sz":  500 * 1024 * 1024,
    },
    "MP3": {
        "header":  b"ID3",
        "footer":  None,
        "ext":     "mp3",
        "max_sz":  50 * 1024 * 1024,
    },
    "GZIP": {
        "header":  b"\x1F\x8B",
        "footer":  None,
        "ext":     "gz",
        "max_sz":  100 * 1024 * 1024,
    },
}


def file_carving(
    filepath: str,
    out_dir: str = "carved",
    types: Optional[List[str]] = None,
    progress_cb=None,
) -> Dict[str, Any]:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    data = read_file(filepath)
    if not data:
        return {"error": "Cannot read file"}

    sigs = {k: v for k, v in CARVE_SIGNATURES.items() if types is None or k in types}
    carved: Dict[str, List[Dict]] = {}
    total_carved = 0

    for typ, sig_info in sigs.items():
        header  = sig_info["header"]
        footer  = sig_info["footer"]
        ext     = sig_info["ext"]
        max_sz  = sig_info["max_sz"]

        positions = [m.start() for m in re.finditer(re.escape(header), data)]
        for idx, pos in enumerate(positions):
            if footer:
                end_pos = data.find(footer, pos + len(header))
                if end_pos == -1:
                    continue
                end_pos += len(footer)
            else:
                end_pos = min(pos + max_sz, len(data))

            size = end_pos - pos
            if size > max_sz:
                continue

            carved_data = data[pos:end_pos]
            h8          = hash_bytes(carved_data, "md5")[:8]
            out_file    = os.path.join(out_dir, f"{typ}_{h8}_{idx}.{ext}")

            try:
                with open(out_file, "wb") as cf:
                    cf.write(carved_data)
                entry = {
                    "path":   out_file,
                    "offset": hex(pos),
                    "size":   human_size(size),
                    "md5":    hash_bytes(carved_data, "md5"),
                }
                carved.setdefault(typ, []).append(entry)
                total_carved += 1
            except OSError as e:
                warn(f"Could not write carved file: {e}")

            if progress_cb:
                progress_cb(typ, idx + 1, len(positions))

    return {"carved": carved, "total": total_carved, "output_dir": out_dir} if carved else {
        "message": "No recognizable file signatures found in data",
        "searched": list(sigs.keys()),
    }
