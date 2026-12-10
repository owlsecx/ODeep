from __future__ import annotations

import os
import sys
import time
import traceback

from .banner import banner
from .constants import C, color, strip_color
from .help import show_help
from .interactive_module_runners import mod_archive, mod_auto, mod_bindiff, mod_carving, mod_entropymap, mod_exif, mod_hashes, mod_hexdump, mod_overlay, mod_regexsearch, mod_stegdetect, mod_strings, mod_timeline, mod_vollike
from .ui_helpers import alert, clear, err, gi, pause, warn

MENU_ITEMS = [
    ("1",  "File Carving",           mod_carving),
    ("2",  "Hex Dump Viewer",        mod_hexdump),
    ("3",  "Entropy Map",            mod_entropymap),
    ("4",  "Regex / Pattern Search", mod_regexsearch),
    ("5",  "Timeline Analysis",      mod_timeline),
    ("6",  "Steganography Detect",   mod_stegdetect),
    ("7",  "EXIF Extractor",         mod_exif),
    ("8",  "Hash Verification",      mod_hashes),
    ("9",  "String Extractor",       mod_strings),
    ("10", "Vol-like Memory",        mod_vollike),
    ("11", "Archive Inspector",      mod_archive),
    ("12", "Binary Diff",            mod_bindiff),
    ("14", "Overlay / Polyglot",    mod_overlay),
    ("13", "Auto Deep Analyze",      mod_auto),
]


def main_menu():
    dispatch = {key: fn for key, _, fn in MENU_ITEMS}
    while True:
        clear()
        banner()

        col1 = MENU_ITEMS[:7]
        col2 = MENU_ITEMS[7:]

        print(color("  ┌─────────────────────────────────────┬─────────────────────────────────────┐", C.DIM + C.CYAN))
        max_rows = max(len(col1), len(col2))
        for i in range(max_rows):
            def fmt(item):
                if item is None:
                    return " " * 37
                key, name, _ = item
                k = color(f"[{key:>2}]", C.GREEN)
                n = color(name, C.WHITE)
                raw = f"  {k} {n}"
                visible_len = len(strip_color(raw))
                pad = 37 - visible_len
                return raw + " " * max(pad, 0)

            l = fmt(col1[i] if i < len(col1) else None)
            r = fmt(col2[i] if i < len(col2) else None)
            print(color("  │", C.DIM + C.CYAN) + l + color("│", C.DIM + C.CYAN) + r + color("│", C.DIM + C.CYAN))

        print(color("  └─────────────────────────────────────┴─────────────────────────────────────┘", C.DIM + C.CYAN))
        print()
        print(color("  [H]", C.YELLOW) + " Help      " + color("[0]", C.RED) + " Exit")
        print(color("  " + "─" * 72, C.DIM + C.CYAN))

        try:
            choice = input(color("\n [»] Select module: ", C.CYAN)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            choice = "0"

        if choice == "0":
            print(color("\n  Goodbye.\n", C.CYAN))
            sys.exit(0)
        elif choice == "H":
            clear()
            banner()
            show_help()
            pause()
        elif choice in dispatch:
            try:
                clear()
                dispatch[choice]()
            except KeyboardInterrupt:
                warn("Module interrupted")
            except Exception as e:
                err(f"Unexpected error: {e}")
                if os.getenv("ODEEP_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            alert("Invalid choice — enter a number 1–14, H, or 0", "MED")
            time.sleep(1)
