from __future__ import annotations

import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Dict

from .core_utilities import human_size
from .mime_type_detection import detect_filetype

PERMISSION_LABELS = {
    stat.S_IRUSR: "Owner:Read",  stat.S_IWUSR: "Owner:Write",  stat.S_IXUSR: "Owner:Execute",
    stat.S_IRGRP: "Group:Read",  stat.S_IWGRP: "Group:Write",  stat.S_IXGRP: "Group:Execute",
    stat.S_IROTH: "Other:Read",  stat.S_IWOTH: "Other:Write",  stat.S_IXOTH: "Other:Execute",
    stat.S_ISUID: "SetUID",      stat.S_ISGID: "SetGID",       stat.S_ISVTX: "Sticky",
}


def timeline_analysis(filepath: str) -> Dict:
    try:
        s = os.stat(filepath)
    except Exception as e:
        return {"error": str(e)}

    perms = [label for bit, label in PERMISSION_LABELS.items() if s.st_mode & bit]

    ft = detect_filetype(filepath)

    result = {
        "filename":    os.path.basename(filepath),
        "full_path":   str(Path(filepath).resolve()),
        "size":        human_size(s.st_size),
        "size_bytes":  s.st_size,
        "file_type":   ft.get("detected", "Unknown"),
        "mime_type":   ft.get("mime", "Unknown"),
        "atime":       datetime.fromtimestamp(s.st_atime).isoformat(),
        "mtime":       datetime.fromtimestamp(s.st_mtime).isoformat(),
        "ctime":       datetime.fromtimestamp(s.st_ctime).isoformat(),
        "mode_oct":    oct(s.st_mode),
        "permissions": perms,
        "uid":         s.st_uid,
        "gid":         s.st_gid,
        "inode":       s.st_ino,
        "hard_links":  s.st_nlink,
        "device":      s.st_dev,
    }

    # Suspicion flags
    flags = []
    if s.st_mode & stat.S_ISUID:
        flags.append("SETUID binary — runs as owner")
    if s.st_mode & stat.S_ISGID:
        flags.append("SETGID binary — runs as group")
    if s.st_mode & stat.S_IWOTH:
        flags.append("World-writable file — security risk")
    mtime = datetime.fromtimestamp(s.st_mtime)
    ctime = datetime.fromtimestamp(s.st_ctime)
    if abs((mtime - ctime).total_seconds()) > 86400:
        flags.append("mtime predates ctime by >24h — possible timestamp manipulation")
    if flags:
        result["suspicion_flags"] = flags

    return result
