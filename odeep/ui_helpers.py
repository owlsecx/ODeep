from __future__ import annotations

import os
from typing import Any

from .constants import C, color

def clear():
    os.system("cls" if os.name == "nt" else "clear")


def pause():
    try:
        input(color("\n [↵] Press Enter to continue…", C.YELLOW))
    except EOFError:
        print()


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
    try:
        return input(color(f"\n {prompt}", C.CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return ""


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
    print(color(f"   [⚠] {msg}", C.ORANGE))


def err(msg: str):
    print(color(f"   [✖] {msg}", C.RED))


def kv(key: str, val: Any, key_width: int = 22):
    k = color(f"   {key:<{key_width}}", C.CYAN)
    v = color(str(val), C.WHITE)
    print(f"{k}  {v}")


def progress_bar(current: int, total: int, width: int = 40, label: str = "") -> str:
    if total == 0:
        return ""
    pct  = current / total
    done = int(pct * width)
    bar  = "█" * done + "░" * (width - done)
    return color(f" [{bar}] {pct*100:5.1f}%  {label}", C.CYAN)
