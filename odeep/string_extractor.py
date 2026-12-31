from __future__ import annotations

import re
from typing import List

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
    n  = max(min_len, 1)
    rx = rb"(?:[\x20-\x7e]\x00){%d,}" % n if encoding == "unicode" else rb"[\x20-\x7e]{%d,}" % n
    strings = [m.group(0).replace(b"\0", b"").decode("ascii") for m in re.finditer(rx, data)]
    return list(dict.fromkeys(strings)) if unique else strings
