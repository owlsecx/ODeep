from __future__ import annotations

from typing import Any, Dict

from .regex_pattern_search import BUILTIN_PATTERNS, multi_pattern_scan
from .string_extractor import extract_strings

MEMORY_PATTERNS = {
    **{k: BUILTIN_PATTERNS[k] for k in ("IPv4", "IPv6", "URL", "Email", "Windows Path")},
    "Registry Key":  r"(?:HKEY_[A-Z_]{4,30}|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\x00-\x1f\x7f-\xff]{4,512}",
    "Base64":        r"(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?",
    "JWT":           BUILTIN_PATTERNS["JWT"],
    "Private Key":   BUILTIN_PATTERNS["Private Key"],
    "Credit Card":   BUILTIN_PATTERNS["Credit"],
}

def vol_like_memory(filepath: str, max_strings: int = 100) -> Dict[str, Any]:
    result: Dict[str, Any] = {}

    strings = extract_strings(filepath, min_len=8, unique=True)
    result["ascii_strings_count"] = len(strings)
    result["ascii_strings"]       = strings[:max_strings]

    u_strings = extract_strings(filepath, min_len=8, encoding="unicode", unique=True)
    result["unicode_strings_count"] = len(u_strings)
    result["unicode_strings"]       = u_strings[:max_strings]

    result.update(multi_pattern_scan(filepath, MEMORY_PATTERNS))
    return result
