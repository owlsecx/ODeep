from __future__ import annotations

import argparse
import json
import os
import sys

from .banner import banner
from .constants import AUTHOR, C, TOOL_NAME, VERSION, WEBSITE, color
from .core_utilities import read_file
from .entropy_map import entropy_map
from .file_carving import file_carving
from .hash_verification import compute_all_hashes
from .interrupt import single_interrupt
from .main_menu import main_menu
from .overlay_polyglot import auto_deep_analyze
from .report_generator import generate_html_report
from .string_extractor import extract_strings
from .ui_helpers import err

def _cli():
    parser = argparse.ArgumentParser(
        prog="ODeep",
        description=f"{TOOL_NAME} v{VERSION} — Digital Forensics Suite",
        epilog=f"Exit code: 0 done, 1 not readable or not written  |  Website: {WEBSITE}  |  Author: {AUTHOR}",
    )
    parser.add_argument("file", nargs="?", help="Target file for auto-deep analysis")
    what = parser.add_mutually_exclusive_group()
    what.add_argument("--hashes",  action="store_true", help="Print file hashes only")
    what.add_argument("--strings", action="store_true", help="Extract and print strings")
    what.add_argument("--entropy", action="store_true", help="Print entropy map")
    what.add_argument("--carve",   metavar="DIR", help="Write embedded files to this folder")
    parser.add_argument("--json",  action="store_true", help="Output JSON to stdout, no banner")
    parser.add_argument("--html",  metavar="FILE", help="Also write the result as one self-contained page")
    parser.add_argument("--version", action="version",   version=f"{TOOL_NAME} {VERSION}")
    args = parser.parse_args()

    single_interrupt()
    try:
        if args.file:
            sys.exit(_run(args))
        if args.json or args.html or args.hashes or args.strings or args.entropy or args.carve:
            parser.error("a file is needed")
        main_menu()
    except EOFError:
        print(color("\n\n  Goodbye.\n", C.CYAN))
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted.\n", C.YELLOW), file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:                     # "ODeep FILE --strings | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())

def _run(args) -> int:
    """0 done, 1 not readable or not written."""
    if read_file(args.file) is None:
        return 1
    if args.hashes:
        result = {"file": args.file, "hashes": compute_all_hashes(args.file)}
        lines  = [f"{k:8}: {v}" for k, v in result["hashes"].items()]
    elif args.strings:
        lines  = extract_strings(args.file, min_len=4, unique=True)
        result = {"file": args.file, "strings": lines}
    elif args.entropy:
        result = {"file": args.file, "entropy_map": entropy_map(args.file)}
        lines  = [f"{b['offset_hex']}  {b['entropy']:.4f}  {b['label']}" for b in result["entropy_map"]]
    elif args.carve:
        result = {"file": args.file, **file_carving(args.file, args.carve)}
        lines  = [f"{e.get('path', 'not written')}  offset {e['offset']}  {e['size']}{'' if e['complete'] else '  cut or damaged'}"
                  for entries in result.get("carved", {}).values() for e in entries] or [result.get("message", "")]
    else:
        # In --json mode keep stdout machine-parseable (no banner).
        if not args.json:
            banner()
        result, lines = auto_deep_analyze(args.file), None
    if args.json or lines is None:
        lines = [json.dumps(result, indent=2, ensure_ascii=False, default=str).encode("utf-8", "replace").decode("utf-8")]
    for line in lines:
        print(line)
    if args.html:
        try:
            generate_html_report(result, args.html)
        except OSError as e:
            err(f"Page not written: {e}")
            return 1
    return 1 if result.get("not_written") else 0
