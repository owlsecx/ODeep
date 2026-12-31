from __future__ import annotations

from datetime import datetime
from typing import Any, Dict
import lzma
import tarfile
import zipfile
import zlib

from .core_utilities import human_size

def is_archive(check: Any, filepath: str) -> bool:
    try:
        return bool(check(filepath))
    except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error):
        return False

def inspect_archive(filepath: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"path": filepath}

    def when(*parts: Any) -> str:
        """A date an archive holds need not exist."""
        try:
            return (datetime(*parts) if len(parts) > 1 else datetime.fromtimestamp(parts[0])).isoformat()
        except (ValueError, OverflowError, OSError):
            return "invalid"

    # ZIP
    if is_archive(zipfile.is_zipfile, filepath):
        result["type"] = "ZIP"
        try:
            with zipfile.ZipFile(filepath, "r") as z:
                entries = []
                for info in z.infolist():
                    entries.append({
                        "name":         info.filename,
                        "size":         human_size(info.file_size),
                        "size_bytes":   info.file_size,
                        "compressed":   human_size(info.compress_size),
                        "ratio":        f"{(1 - info.compress_size / info.file_size) * 100:.1f}%" if info.file_size else "0.0%",
                        "date":         when(*info.date_time),
                        "encrypted":    bool(info.flag_bits & 0x1),
                        "compress_type": info.compress_type,
                    })
                result["entries"]       = entries
                result["entry_count"]   = len(entries)
                result["encrypted_entries"] = sum(e["encrypted"] for e in entries)
                result["comment"]       = z.comment.decode("utf-8", errors="replace") if z.comment else None
        except (OSError, EOFError, ValueError, zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error) as e:
            result["error"] = str(e)
        return result

    # TAR
    if is_archive(tarfile.is_tarfile, filepath):
        result["type"] = "TAR"
        try:
            with tarfile.open(filepath, "r:*") as t:
                entries = []
                for m in t.getmembers():
                    entries.append({
                        "name":  m.name,
                        "size":  human_size(m.size),
                        "size_bytes": m.size,
                        "mode":  oct(m.mode),
                        "uid":   m.uid,
                        "gid":   m.gid,
                        "mtime": when(m.mtime) if m.mtime else "?",
                        "type":  m.type.decode("ascii", errors="replace"),
                    })
                result["entries"]     = entries
                result["entry_count"] = len(entries)
        except (OSError, EOFError, ValueError, zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error) as e:
            result["error"] = str(e)
        return result

    return {"type": "Unknown archive or not an archive", "path": filepath}
