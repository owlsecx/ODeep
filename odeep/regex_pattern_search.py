from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .core_utilities import read_file

BUILTIN_PATTERNS = {
    "IPv4":    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    "IPv6":    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b",
    "URL":     r"https?://[^\s\"'<>]{4,}",
    "Email":   r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,8}",
    "MAC":     r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b",
    "Phone":   r"\b(?:\+?1[\s\-.]?)?\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}\b",
    "SSN":     r"\b\d{3}-\d{2}-\d{4}\b",
    "Credit":  r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5]\d{14}|3[47]\d{13})\b",
    "Base64":  r"(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?",
    "Windows Path": r"[A-Za-z]:\\(?:[^\\\/:*?\"<>|\r\n]+\\)*[^\\\/:*?\"<>|\r\n]*",
    "Unix Path": r"(?:^|[\s\"'])(/(?:[^/\0]+/)*[^/\0]+)",
    "Hash MD5":   r"\b[0-9a-fA-F]{32}\b",
    "Hash SHA256": r"\b[0-9a-fA-F]{64}\b",
    "Private Key": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
    "JWT":     r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
}


def regex_search(
    filepath: str,
    pattern: str,
    context_bytes: int = 24,
    max_matches: int = 500,
    flags: int = 0,
) -> List[Dict]:
    data = read_file(filepath)
    if not data:
        return [{"error": "Cannot read file"}]

    try:
        compiled = re.compile(pattern.encode(errors="replace"), re.DOTALL | flags)
    except re.error as e:
        return [{"error": f"Invalid regex: {e}"}]

    results = []
    for i, m in enumerate(compiled.finditer(data)):
        if i >= max_matches:
            break
        start   = max(0, m.start() - context_bytes)
        end     = min(len(data), m.end() + context_bytes)
        ctx     = data[start:end]
        ascii_c = "".join(chr(b) if 32 <= b <= 126 else "·" for b in ctx)
        match_text = m.group(0)
        try:
            decoded = match_text.decode("utf-8", errors="replace")
        except Exception:
            decoded = match_text.hex()

        results.append({
            "offset":   hex(m.start()),
            "match":    decoded,
            "context":  ascii_c,
        })
    return results if results else [{"message": "No matches found"}]


def multi_pattern_scan(filepath: str, patterns: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    pats = patterns or BUILTIN_PATTERNS
    results: Dict[str, Any] = {}
    data = read_file(filepath)
    if not data:
        return {"error": "Cannot read file"}

    for name, pat in pats.items():
        try:
            compiled = re.compile(pat.encode(errors="replace"), re.DOTALL)
            matches  = [
                m.group(0).decode("utf-8", errors="replace")
                for m in compiled.finditer(data)
            ]
            if matches:
                results[name] = list(dict.fromkeys(matches))[:50]  # deduplicated, max 50
        except Exception:
            continue
    return results
