from __future__ import annotations

from typing import Any, Dict

from .regex_pattern_search import regex_search
from .string_extractor import extract_strings

MEMORY_PATTERNS = {
    "IPv4":          r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    "IPv6":          r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b",
    "URL":           r"https?://[^\s\"'\x00]{8,}",
    "Email":         r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,8}",
    "Windows Path":  r"[A-Za-z]:\\(?:[^\\\/:*?\"<>|\r\n\x00]+\\)+[^\\\/:*?\"<>|\r\n\x00]+",
    "Registry Key":  r"(?:HKEY_|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\x00\r\n]{4,}",
    "Base64":        r"(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?",
    "JWT":           r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "Private Key":   r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
    "Credit Card":   r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5]\d{14})\b",
}


def vol_like_memory(filepath: str, max_strings: int = 100) -> Dict[str, Any]:
    result: Dict[str, Any] = {}

    strings = extract_strings(filepath, min_len=8, unique=True)
    result["ascii_strings_count"] = len(strings)
    result["ascii_strings"]       = strings[:max_strings]

    u_strings = extract_strings(filepath, min_len=8, encoding="unicode", unique=True)
    result["unicode_strings_count"] = len(u_strings)
    result["unicode_strings"]       = u_strings[:max_strings]

    for name, pat in MEMORY_PATTERNS.items():
        matches = regex_search(filepath, pat, max_matches=30)
        if matches and "error" not in matches[0] and "message" not in matches[0]:
            result[name] = [m["match"] for m in matches]

    return result
