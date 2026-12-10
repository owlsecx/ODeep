from __future__ import annotations

import collections
import math
from typing import Optional, Tuple

from .constants import C, color
from .ui_helpers import err

def read_file(filepath: str) -> Optional[bytes]:
    try:
        with open(filepath, "rb") as f:
            return f.read()
    except PermissionError:
        err(f"Permission denied: {filepath}")
    except FileNotFoundError:
        err(f"File not found: {filepath}")
    except OSError as e:
        err(f"OS error reading file: {e}")
    return None


def safe_int(s: str, default: int = 0, base: int = 10) -> int:
    try:
        s = s.strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s, base)
    except (ValueError, TypeError):
        return default


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total  = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)


def entropy_label(e: float) -> Tuple[str, str]:
    if e > 7.5:
        return "encrypted/compressed", C.RED
    if e > 6.5:
        return "high entropy", C.ORANGE
    if e > 5.0:
        return "moderate", C.YELLOW
    if e > 3.0:
        return "low", C.CYAN
    return "very low (text-like)", C.GREEN


def entropy_bar(e: float, width: int = 20) -> str:
    filled  = int((e / 8.0) * width)
    _, clr  = entropy_label(e)
    return color("█" * filled + "░" * (width - filled), clr)
