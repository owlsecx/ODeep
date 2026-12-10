from __future__ import annotations

from typing import Any, Dict

from .core_utilities import human_size, read_file

def binary_diff(file1: str, file2: str, context: int = 8) -> Dict[str, Any]:
    d1 = read_file(file1)
    d2 = read_file(file2)
    if d1 is None or d2 is None:
        return {"error": "Cannot read one or both files"}

    diffs  = []
    length = max(len(d1), len(d2))

    i = 0
    in_diff = False
    diff_start = 0

    for i in range(length):
        b1 = d1[i] if i < len(d1) else -1
        b2 = d2[i] if i < len(d2) else -1
        if b1 != b2:
            if not in_diff:
                in_diff    = True
                diff_start = i
        else:
            if in_diff:
                in_diff = False
                seg1 = d1[diff_start:i] if diff_start < len(d1) else b""
                seg2 = d2[diff_start:i] if diff_start < len(d2) else b""
                diffs.append({
                    "offset":    hex(diff_start),
                    "length":    i - diff_start,
                    "file1_hex": seg1.hex(" "),
                    "file2_hex": seg2.hex(" "),
                })
                if len(diffs) >= 200:
                    break

    return {
        "file1":      file1,
        "file2":      file2,
        "size1":      human_size(len(d1)),
        "size2":      human_size(len(d2)),
        "diff_count": len(diffs),
        "identical":  len(diffs) == 0 and len(d1) == len(d2),
        "differences": diffs[:100],
    }
