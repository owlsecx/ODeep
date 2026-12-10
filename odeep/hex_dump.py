from __future__ import annotations

import re
from typing import Dict, List

from .constants import C, color
from .core_utilities import read_file

HIGHLIGHT_PATTERNS = [
    (rb"(?i)password", C.RED + C.BOLD),
    (rb"(?i)secret",   C.RED + C.BOLD),
    (rb"https?://",    C.GREEN),
    (rb"\x7FELF",      C.ORANGE),
    (rb"%PDF",         C.BLUE),
]


def hex_dump(
    filepath: str,
    offset: int = 0,
    length: int = 256,
    highlight: bool = True,
) -> List[str]:
    try:
        with open(filepath, "rb") as f:
            f.seek(offset)
            data = f.read(length)
    except Exception as e:
        return [f"Error reading file: {e}"]

    lines = []
    for i in range(0, len(data), 16):
        chunk     = data[i:i + 16]
        addr      = i + offset
        hex_parts = []
        for bi, b in enumerate(chunk):
            byte_str = f"{b:02X}"
            hex_parts.append(byte_str)

        hex_str = " ".join(hex_parts).ljust(48)
        # Group into 8s
        if len(hex_parts) > 8:
            hex_str = " ".join(hex_parts[:8]) + "  " + " ".join(hex_parts[8:])
        hex_str = hex_str.ljust(49)

        ascii_str = "".join(
            chr(b) if 32 <= b <= 126 else "·" for b in chunk
        )

        addr_c  = color(f"{addr:08X}", C.PURPLE)
        sep     = color("│", C.DIM + C.CYAN)
        hex_c   = color(hex_str, C.WHITE)
        asc_c   = color(ascii_str, C.TEAL)

        lines.append(f" {addr_c}  {hex_c}  {sep} {asc_c}")

    return lines


def hex_dump_search(filepath: str, pattern: bytes) -> List[Dict]:
    data = read_file(filepath)
    if not data:
        return []
    results = []
    for m in re.finditer(re.escape(pattern), data):
        start   = max(0, m.start() - 8)
        end     = min(len(data), m.end() + 8)
        ctx     = data[start:end]
        results.append({
            "offset":  hex(m.start()),
            "context": ctx.hex(" "),
            "ascii":   "".join(chr(b) if 32 <= b <= 126 else "." for b in ctx),
        })
    return results
