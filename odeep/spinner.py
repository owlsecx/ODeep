from __future__ import annotations

import itertools
import sys
import threading
import time

from .constants import C, SPINNER_DELAY, color

class Spinner:
    _frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

    def __init__(self, msg: str = "Processing…"):
        self.msg     = msg
        self._stop   = threading.Event()
        self._thread = threading.Thread(target=self._spin, daemon=True)

    def _spin(self):
        # Stay silent when stdout is not a TTY (keeps piped/--json output clean)
        if not sys.stdout.isatty():
            return
        for f in itertools.cycle(self._frames):
            if self._stop.is_set():
                break
            sys.stdout.write(color(f"\r  {f}  {self.msg}", C.CYAN))
            sys.stdout.flush()
            time.sleep(SPINNER_DELAY)
        sys.stdout.write("\r" + " " * (len(self.msg) + 8) + "\r")
        sys.stdout.flush()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._thread.join()
