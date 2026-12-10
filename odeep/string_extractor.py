from __future__ import annotations

from typing import Dict, List

from .core_utilities import read_file

def extract_strings(
    filepath: str,
    min_len: int = 4,
    encoding: str = "ascii",
    unique: bool = True,
) -> List[str]:
    data = read_file(filepath)
    if not data:
        return []

    strings: List[str] = []
    current = bytearray()

    if encoding == "unicode":
        # UTF-16 LE scan
        i = 0
        while i < len(data) - 1:
            lo, hi = data[i], data[i + 1]
            if hi == 0 and 32 <= lo <= 126:
                current.append(lo)
                i += 2
            else:
                if len(current) >= min_len:
                    strings.append(current.decode("ascii", errors="replace"))
                current = bytearray()
                i += 1
    else:
        for byte in data:
            if 32 <= byte <= 126:
                current.append(byte)
            else:
                if len(current) >= min_len:
                    strings.append(current.decode("ascii", errors="replace"))
                current = bytearray()
    if len(current) >= min_len:
        strings.append(current.decode("ascii", errors="replace"))

    if unique:
        seen: Dict[str, None] = {}
        for s in strings:
            seen[s] = None
        strings = list(seen.keys())

    return strings
