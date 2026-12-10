from __future__ import annotations

from .optional_deps import tarfile, zipfile

from datetime import datetime
from typing import Any, Dict

from .core_utilities import human_size
from .optional_deps import TARFILE_AVAILABLE, ZIPFILE_AVAILABLE

def inspect_archive(filepath: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"path": filepath}

    # ZIP
    if ZIPFILE_AVAILABLE and zipfile.is_zipfile(filepath):
        result["type"] = "ZIP"
        try:
            with zipfile.ZipFile(filepath, "r") as z:
                entries = []
                for info in z.infolist():
                    entries.append({
                        "name":         info.filename,
                        "size":         human_size(info.file_size),
                        "compressed":   human_size(info.compress_size),
                        "ratio":        f"{(1 - info.compress_size/max(info.file_size,1))*100:.1f}%",
                        "date":         str(datetime(*info.date_time)),
                        "encrypted":    bool(info.flag_bits & 0x1),
                        "compress_type": info.compress_type,
                    })
                result["entries"]       = entries
                result["entry_count"]   = len(entries)
                result["comment"]       = z.comment.decode("utf-8", errors="replace") if z.comment else None
        except Exception as e:
            result["error"] = str(e)
        return result

    # TAR
    if TARFILE_AVAILABLE and tarfile.is_tarfile(filepath):
        result["type"] = "TAR"
        try:
            with tarfile.open(filepath, "r:*") as t:
                entries = []
                for m in t.getmembers():
                    entries.append({
                        "name":  m.name,
                        "size":  human_size(m.size),
                        "mode":  oct(m.mode),
                        "uid":   m.uid,
                        "gid":   m.gid,
                        "mtime": datetime.fromtimestamp(m.mtime).isoformat() if m.mtime else "?",
                        "type":  m.type.decode("ascii", errors="replace"),
                    })
                result["entries"]     = entries
                result["entry_count"] = len(entries)
        except Exception as e:
            result["error"] = str(e)
        return result

    return {"type": "Unknown archive or not an archive", "path": filepath}
