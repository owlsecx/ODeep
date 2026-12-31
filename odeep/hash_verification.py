from __future__ import annotations

import hashlib
from typing import Dict

from .hash_functions import _hash_file, get_md5, get_sha1, get_sha256, get_sha512

def hash_verify(filepath: str, expected: str, algo: str = "sha256") -> Dict:
    algo = algo.lower()
    supported = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512"}
    if algo not in supported:
        return {"error": f"Unsupported algorithm. Choose from: {', '.join(sorted(supported))}"}
    expected = "".join(expected.split())
    length   = hashlib.new(algo).digest_size * 2
    if len(expected) != length or not all(c in "0123456789abcdefABCDEF" for c in expected):
        return {"error": f"This is no {algo} value: {length} hex digits expected, got {len(expected)} characters"}
    actual = _hash_file(filepath, algo)
    if actual.startswith("ERROR"):
        return {"error": actual[7:]}
    match  = actual.lower() == expected.lower()
    return {
        "algorithm": algo,
        "expected":  expected.lower(),
        "computed":  actual.lower(),
        "match":     match,
        "verdict":   "✔ HASH MATCH — File integrity verified" if match else "✖ HASH MISMATCH — this is not the same file content",
    }


def compute_all_hashes(filepath: str) -> Dict[str, str]:
    return {
        "MD5":    get_md5(filepath),
        "SHA1":   get_sha1(filepath),
        "SHA256": get_sha256(filepath),
        "SHA512": get_sha512(filepath),
    }
