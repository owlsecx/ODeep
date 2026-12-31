from __future__ import annotations

from .constants import C, color
from .ui_helpers import ph

def show_help():
    ph("Help & Module Reference")
    modules = [
        (" 1", "File Carving",          "Recover embedded JPEG, PNG, PDF, ZIP, ELF, MP3, GIF, GZIP, SQLite"),
        (" 2", "Hex Dump Viewer",       "Paginated hex+ASCII view with inline search"),
        (" 3", "Entropy Map",           "Block-level Shannon entropy analysis; detect encryption/packing"),
        (" 4", "Regex / Pattern Search","Search for IPs, URLs, emails, JWTs, credentials, custom regex"),
        (" 5", "Timeline Analysis",     "File timestamps, permissions, size, MIME type, suspicion flags"),
        (" 6", "Steganography Detect",  "Data in the lowest bits (chi-square on value pairs), large EXIF fields"),
        (" 7", "EXIF Extractor",        "Full EXIF dump with GPS coordinates and Google Maps link"),
        (" 8", "Hash Verification",     "MD5/SHA1/SHA256/SHA512 computation and known-hash comparison"),
        (" 9", "String Extractor",      "ASCII and Unicode-16 string extraction with deduplication"),
        ("10", "Vol-like Memory",       "Memory dump strings, IPs, URLs, registry keys, credentials"),
        ("11", "Archive Inspector",     "List and analyze ZIP/TAR entries, detect encrypted archives"),
        ("12", "Binary Diff",           "Byte-level comparison between two files"),
        ("14", "Overlay / Polyglot",    "Detect data appended after a JPEG/PNG/GIF/PDF/ZIP logical end"),
        ("13", "Auto Deep Analyze",     "Run all modules + risk scoring + export (writes no carved files)"),
    ]
    print()
    print(color(f"  {'#':3}  {'Module':<28}  Description", C.YELLOW + C.BOLD))
    print(color("  " + "─" * 74, C.DIM))
    for num, name, desc in modules:
        print(f"  {color(num, C.GREEN):3}  {color(name, C.CYAN):<28}  {color(desc, C.WHITE)}")
    print()
    print(color("  Command-line usage:", C.YELLOW + C.BOLD))
    print(color("    ODeep FILE                — auto deep analysis, JSON output", C.WHITE))
    print(color("    ODeep FILE --html PAGE    — also as one self-contained page", C.WHITE))
    print(color("    ODeep FILE --carve DIR    — write embedded files to DIR", C.WHITE))
    print(color("    ODeep --help              — all options", C.WHITE))
    print()
    print(color("  Legal notice:", C.DIM + C.WHITE))
    print(color("  Use only on files and systems you own or have explicit written", C.DIM + C.WHITE))
    print(color("  permission to analyze. Unauthorized forensics may be illegal.", C.DIM + C.WHITE))
    print()
