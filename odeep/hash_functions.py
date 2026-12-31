from __future__ import annotations

import hashlib

def _hash_file(filepath: str, algo: str) -> str:
    h = hashlib.new(algo)
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError as e:
        return f"ERROR: {e.strerror or e}"


def get_md5(fp: str)    -> str: return _hash_file(fp, "md5")


def get_sha1(fp: str)   -> str: return _hash_file(fp, "sha1")


def get_sha256(fp: str) -> str: return _hash_file(fp, "sha256")


def get_sha512(fp: str) -> str: return _hash_file(fp, "sha512")


def hash_bytes(data, algo: str = "md5") -> str:
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()
