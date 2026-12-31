from __future__ import annotations

import sys
from typing import Any

from .constants import C, color, plain

def clear():
    if sys.stdout.isatty():
        print("\033[H\033[2J\033[3J", end="", flush=True)


def pause():
    input(color("\n [↵] Press Enter to continue…", C.YELLOW))


def ph(title: str, width: int = 72):
    bar = "═" * width
    print()
    print(color(f"╔{bar}╗", C.CYAN))
    pad = width - len(title) - 2
    print(color(f"║  {title}", C.BOLD + C.CYAN) + color(" " * pad + "║", C.CYAN))
    print(color(f"╚{bar}╝", C.CYAN))


def sec(title: str):
    print()
    print(color(f" ╔═  {title}", C.YELLOW + C.BOLD))
    print(color(f" ╚{'─' * (len(title) + 4)}", C.DIM + C.YELLOW))


def subsec(title: str):
    print(color(f"   ├─ {title}", C.TEAL))


def gi(prompt: str = "[»] ") -> str:
    return input(color(f"\n {prompt}", C.CYAN)).strip()


def alert(msg: str, level: str = "HIGH"):
    icons  = {"HIGH": "✖", "MED": "⚠", "LOW": "ℹ", "OK": "✔", "RUN": "▶"}
    colors = {
        "HIGH": C.RED,
        "MED":  C.ORANGE,
        "LOW":  C.YELLOW,
        "OK":   C.GREEN,
        "RUN":  C.CYAN,
    }
    clr = colors.get(level, C.WHITE)
    ico = icons.get(level, "·")
    print(f"  {color(f'[{ico}] {level}:', clr + C.BOLD)} {color(msg, C.WHITE)}")


def info(msg: str):
    print(color(f"   [·] {msg}", C.GRAY))


def good(msg: str):
    print(color(f"   [✔] {msg}", C.GREEN))


def warn(msg: str):
    print(color(f"   [⚠] {plain(msg)}", C.ORANGE), file=sys.stderr)


def err(msg: str):
    # not on standard output: that may be the JSON result
    print(color(f"   [✖] {plain(msg)}", C.RED), file=sys.stderr)

def kv(key: str, val: Any, key_width: int = 22):
    k = color(f"   {key:<{key_width}}", C.CYAN)
    v = color(plain(val), C.WHITE)
    print(f"{k}  {v}")


def progress_bar(current: int, total: int, width: int = 40, label: str = "") -> str:
    if total == 0:
        return ""
    pct  = current / total
    done = int(pct * width)
    bar  = "█" * done + "░" * (width - done)
    return color(f" [{bar}] {pct*100:5.1f}%  {label}", C.CYAN)
