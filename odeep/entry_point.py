from __future__ import annotations

import argparse
import json
import os
import sys

from .banner import banner
from .constants import AUTHOR, C, TOOL_NAME, VERSION, WEBSITE, color
from .entropy_map import entropy_map
from .hash_verification import compute_all_hashes
from .main_menu import main_menu
from .overlay_polyglot import auto_deep_analyze
from .string_extractor import extract_strings
from .ui_helpers import err

def _cli():
    parser = argparse.ArgumentParser(
        prog="odeep",
        description=f"{TOOL_NAME} v{VERSION} — Digital Forensics Suite",
        epilog=f"Website: {WEBSITE}  |  Author: {AUTHOR}",
    )
    parser.add_argument("file", nargs="?", help="Target file for auto-deep analysis")
    parser.add_argument("--json",    action="store_true", help="Output JSON to stdout")
    parser.add_argument("--hashes",  action="store_true", help="Print file hashes only")
    parser.add_argument("--strings", action="store_true", help="Extract and print strings")
    parser.add_argument("--entropy", action="store_true", help="Print entropy map")
    parser.add_argument("--version", action="version",   version=f"{TOOL_NAME} {VERSION}")
    args = parser.parse_args()

    if args.file:
        if not os.path.isfile(args.file):
            err(f"File not found: {args.file}")
            sys.exit(1)

        if args.hashes:
            h = compute_all_hashes(args.file)
            for k, v in h.items():
                print(f"{k:8}: {v}")
            sys.exit(0)

        if args.strings:
            for s in extract_strings(args.file, min_len=4, unique=True):
                print(s)
            sys.exit(0)

        if args.entropy:
            emap = entropy_map(args.file)
            for b in emap:
                print(f"{b['offset_hex']}  {b['entropy']:.4f}  {b['label']}")
            sys.exit(0)

        # Default: full auto-deep analysis.
        # In --json mode keep stdout machine-parseable (no banner).
        if not args.json:
            banner()
        result = auto_deep_analyze(args.file)
        print(json.dumps(result, indent=2, default=str))
        sys.exit(0)

    # Interactive TUI
    try:
        main_menu()
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted.\n", C.YELLOW))
        sys.exit(0)
