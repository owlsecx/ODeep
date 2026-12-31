from __future__ import annotations

from .optional_deps import magic

from typing import Dict, List, Tuple

from .core_utilities import read_file
from .optional_deps import MAGIC_AVAILABLE

MAGIC_SIGNATURES: List[Tuple[bytes, int, str, str]] = [
    # (magic_bytes, offset, file_type, extension)
    (b"\xFF\xD8\xFF",                0, "JPEG Image",        "jpg"),
    (b"\x89PNG\r\n\x1A\n",          0, "PNG Image",         "png"),
    (b"GIF87a",                      0, "GIF Image",         "gif"),
    (b"GIF89a",                      0, "GIF Image",         "gif"),
    (b"BM",                          0, "BMP Image",         "bmp"),
    (b"%PDF-",                        0, "PDF Document",      "pdf"),
    (b"PK\x03\x04",                  0, "ZIP Archive",       "zip"),
    (b"\x1F\x8B",                    0, "GZIP Archive",      "gz"),
    (b"BZh",                         0, "BZIP2 Archive",     "bz2"),
    (b"\xFD7zXZ\x00",               0, "XZ Archive",        "xz"),
    (b"Rar!\x1A\x07",               0, "RAR Archive",       "rar"),
    (b"\x7FELF",                     0, "ELF Binary",        "elf"),
    (b"MZ",                          0, "PE/DOS Executable", "exe"),
    (b"\xCA\xFE\xBA\xBE",           0, "Mach-O Binary",     "macho"),
    (b"OggS",                        0, "OGG Audio",         "ogg"),
    (b"ID3",                         0, "MP3 Audio",         "mp3"),
    (b"ftyp",                        4, "MP4/MOV Video",     "mp4"),
    (b"\x00\x00\x01\xBA",           0, "MPEG Video",        "mpg"),
    (b"\x00\x00\x01\xB3",           0, "MPEG Video",        "mpg"),
    (b"SQLite format 3\x00",        0, "SQLite Database",   "db"),
    (b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 0, "MS Office (OLE)", "doc"),
    (b"{\\rtf",                   0, "RTF Document",      "rtf"),
    (b"\x47\x49\x46",               0, "GIF Image",         "gif"),
    (b"\x25\x21PS",                  0, "PostScript",        "ps"),
    (b"\x4D\x4D\x00\x2A",           0, "TIFF Image (BE)",   "tiff"),
    (b"\x49\x49\x2A\x00",           0, "TIFF Image (LE)",   "tiff"),
    (b"WEBP",                        8, "WebP Image",        "webp"),
    (b"RIFF",                        0, "RIFF (WAV/AVI)",    "riff"),
    (b"7z\xBC\xAF\x27\x1C",         0, "7-Zip Archive",     "7z"),
    (b"fLaC",                        0, "FLAC Audio",        "flac"),
    (b"\x1A\x45\xDF\xA3",           0, "Matroska/WebM Video", "mkv"),
    (b"wOFF",                        0, "WOFF Font",         "woff"),
    (b"wOF2",                        0, "WOFF2 Font",        "woff2"),
]


# their content is compressed: high entropy is normal there
COMPRESSED = {"jpg", "png", "gif", "pdf", "zip", "gz", "bz2", "xz", "rar", "7z", "ogg", "mp3", "mp4", "mpg", "webp", "woff", "woff2", "flac", "mkv", "riff"}

def signature_of(data) -> Tuple[str, str]:
    """(type, extension) by the first bytes, ("", "") if unknown."""
    for sig_bytes, offset, ftype, ext in MAGIC_SIGNATURES:
        if data[offset:offset + len(sig_bytes)] == sig_bytes:
            # two letters alone say little
            if sig_bytes == b"BM" and data[6:10] != b"\0\0\0\0":
                continue
            if ext == "macho" and int.from_bytes(data[4:8], "big") > 30:
                return "Java Class", "class"
            return ftype, ext
    return "", ""

def detect_filetype(filepath: str) -> Dict[str, str]:
    result: Dict[str, str] = {"detected": "Unknown", "extension": "bin", "mime": "application/octet-stream"}
    data = read_file(filepath)
    if data is None:
        return result
    if not data:
        return {"detected": "empty", "extension": "", "mime": "inode/x-empty"}
    ftype, ext = signature_of(data)
    if ftype:
        result["detected"], result["extension"] = ftype, ext
    if MAGIC_AVAILABLE:
        try:
            result["mime"] = magic.from_file(filepath, mime=True)
            result["detected"] = magic.from_file(filepath)
        except Exception as e:                  # the library raises its own kinds
            result["magic_error"] = str(e)
    return result
