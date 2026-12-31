from __future__ import annotations

from typing import Any, Dict, List

from .core_utilities import human_size, read_file

SHOWN = 1000                                    # differences listed in full

def binary_diff(file1: str, file2: str) -> Dict[str, Any]:
    d1 = read_file(file1)
    d2 = read_file(file2)
    if d1 is None or d2 is None:
        return {"error": "Cannot read one or both files"}

    common  = min(len(d1), len(d2))
    runs: List[List[int]] = []                  # [start, end) of the first differences
    count = changed = 0
    last = -1                                   # end of the difference before
    for at in range(0, common, 4096):
        a, b = d1[at:min(at + 4096, common)], d2[at:min(at + 4096, common)]
        if a == b:
            continue
        for i, (x, y) in enumerate(zip(a, b), at):
            if x != y:
                changed += 1
                if last == i:
                    if count <= SHOWN:
                        runs[-1][1] = i + 1
                else:
                    count += 1
                    if count <= SHOWN:
                        runs.append([i, i + 1])
                last = i + 1
    length = max(len(d1), len(d2))
    if length > common:                         # one file goes on where the other ends
        changed += length - common
        if last == common and count <= SHOWN:
            runs[-1][1] = length
        elif last != common:
            count += 1
            if count <= SHOWN:
                runs.append([common, length])

    def part(data: Any, start: int, end: int) -> str:
        cut = data[start:min(end, start + 4096)]
        return cut.hex(" ") + (" …" if min(end, len(data)) - start > 4096 else "")

    return {
        "file1":      file1,
        "file2":      file2,
        "size1":      human_size(len(d1)),
        "size2":      human_size(len(d2)),
        "identical":  count == 0,
        "diff_count": count,
        "bytes_different": changed,
        "listed":     len(runs),
        "differences": [{"offset": hex(s), "length": e - s, "file1_hex": part(d1, s, e), "file2_hex": part(d2, s, e)} for s, e in runs],
    }
