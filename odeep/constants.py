from __future__ import annotations

import os
import re
import sys

VERSION      = "2.0.0"


TOOL_NAME    = "ODeepForensics"


AUTHOR       = "khaled.s.haddad"


WEBSITE      = "owlsec.org"


MAX_FILE_DISPLAY = 200   # Max lines shown in terminal for large outputs


SPINNER_DELAY    = 0.08


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    PURPLE  = "\033[38;5;141m"
    TEAL    = "\033[38;5;80m"
    GRAY    = "\033[38;5;245m"
    BG_RED  = "\033[41m"
    BG_DARK = "\033[40m"
    UNDERLINE = "\033[4m"


_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def color(text: str, clr: str) -> str:
    return f"{clr}{text}{C.RESET}" if _USE_COLOR else text


def plain(text) -> str:
    """Text out of a file may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "·" for ch in str(text))

def strip_color(text: str) -> str:
    return re.sub(r"\033\[[0-9;]*m", "", text)
