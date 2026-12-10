from __future__ import annotations

from .constants import AUTHOR, C, TOOL_NAME, VERSION, WEBSITE, color
from .optional_deps import MAGIC_AVAILABLE, PIL_AVAILABLE, TARFILE_AVAILABLE, ZIPFILE_AVAILABLE, ZLIB_AVAILABLE

def banner():
    b = r"""
  ██████╗ ██████╗ ███████╗███████╗██████╗
 ██╔═══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗
 ██║   ██║██║  ██║█████╗  █████╗  ██████╔╝
 ██║   ██║██║  ██║██╔══╝  ██╔══╝  ██╔══██╗
 ╚██████╔╝██████╔╝███████╗███████╗██████╔╝
  ╚═════╝ ╚═════╝ ╚══════╝╚══════╝╚═════╝"""
    print(color(b, C.CYAN))
    print()
    print(color(f"  {TOOL_NAME} — Digital Forensics Suite  v{VERSION}", C.BOLD + C.MAGENTA))
    print(color("  Carving · Hex · Entropy · Regex · Timeline · Steg · Memory · Report", C.WHITE))
    print()
    print(
        color("  Author : ", C.DIM + C.WHITE) + color(AUTHOR, C.CYAN) +
        color("  |  Website : ", C.DIM + C.WHITE) + color(WEBSITE, C.CYAN)
    )
    print(color("  " + "─" * 68, C.CYAN))
    print()
    _dep_status()


def _dep_status():
    deps = [
        ("python-magic",    MAGIC_AVAILABLE),
        ("Pillow (PIL)",     PIL_AVAILABLE),
        ("zlib",            ZLIB_AVAILABLE),
        ("zipfile",         ZIPFILE_AVAILABLE),
        ("tarfile",         TARFILE_AVAILABLE),
    ]
    parts = []
    for name, ok in deps:
        sym  = color("●", C.GREEN) if ok else color("○", C.GRAY)
        lbl  = color(name, C.WHITE if ok else C.GRAY)
        parts.append(f" {sym} {lbl}")
    print("  " + "  ".join(parts))
    print()
