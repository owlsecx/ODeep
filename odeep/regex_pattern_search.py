from __future__ import annotations

import re
from typing import Any, Dict, Iterator, List, Optional

from .core_utilities import read_file

BUILTIN_PATTERNS = {
    "IPv4":    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    "IPv6":    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b",
    "URL":     r"https?://[^\s\"'<>\x00-\x1f\x7f-\xff]{4,2048}",
    "Email":   r"(?<![a-zA-Z0-9._%+\-])[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,200}\.[a-zA-Z]{2,8}\b",
    "MAC":     r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b",
    "Phone":   r"\b(?:\+?1[\s\-.]?)?\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}\b",
    "SSN":     r"\b\d{3}-\d{2}-\d{4}\b",
    "Credit":  r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5]\d{14}|3[47]\d{13})\b",
    "Base64":  r"(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?",
    "Windows Path": r"(?<![A-Za-z])[A-Za-z]:\\(?:[^\\\/:*?\"<>|\x00-\x1f\x7f-\xff]{1,255}\\)*[^\\\/:*?\"<>|\x00-\x1f\x7f-\xff]{1,255}",
    "Unix Path": r"(?<![\w/.\-])/(?:[\w.+@\-]{1,255}/)+[\w.+@\-]{1,255}",
    "Hash MD5":   r"\b[0-9a-fA-F]{32}\b",
    "Hash SHA256": r"\b[0-9a-fA-F]{64}\b",
    "Private Key": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s+[A-Za-z0-9+/=:,\-\s]{64}",
    "JWT":     r"eyJ[A-Za-z0-9_\-]{5,4096}\.eyJ[A-Za-z0-9_\-]{5,8192}\.[A-Za-z0-9_\-]{10,2048}",
}


def luhn(digits: str) -> bool:
    """Check digit of a card number; most 16-digit numbers fail it."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n // 10 + n % 10
    return total % 10 == 0 and len(set(digits)) > 1

def accepted_matches(compiled: Any, data: Any, name: str) -> Iterator[Any]:
    for m in compiled.finditer(data):
        if name.startswith("Credit") and not luhn(m.group(0).decode()):
            continue
        yield m

def regex_search(
    filepath: str,
    pattern: str,
    context_bytes: int = 24,
    max_matches: int = 500,
    flags: int = 0,
    name: str = "",
) -> List[Dict]:
    data = read_file(filepath)
    if data is None:
        return [{"error": "Cannot read file"}]

    try:
        compiled = re.compile(pattern.encode("utf-8", "surrogateescape"), re.DOTALL | flags)
    except re.error as e:
        return [{"error": f"Invalid regex: {e}"}]

    results = []
    for m in accepted_matches(compiled, data, name):
        if len(results) >= max_matches:
            results[-1]["more"] = f"stopped after {max_matches} matches"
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
    if data is None:
        return {"error": "Cannot read file"}

    for name, pat in pats.items():
        try:
            compiled = re.compile(pat.encode("utf-8", "surrogateescape"), re.DOTALL)
        except re.error as e:
            results[name] = {"error": str(e)}
            continue
        found = dict.fromkeys(m.group(0) for m in accepted_matches(compiled, data, name))
        if found:
            values = [v.decode("utf-8", "replace") for v in list(found)[:50]]
            results[name] = {"different": len(found), "first": values}
    return results
