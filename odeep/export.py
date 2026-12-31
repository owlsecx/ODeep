from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Dict, Optional

from .report_generator import generate_html_report
from .ui_helpers import err, gi, good

def export_results(data: Dict, prefix: str = "odeep") -> Optional[str]:
    print()
    choice = gi("[?] Export? [J]SON  [T]XT  [H]TML  [N]o: ").upper()
    if choice not in ("J", "T", "H"):
        return None
    ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
    ext = {"J": "json", "T": "txt", "H": "html"}[choice]
    fn, n = f"{prefix}_{ts}.{ext}", 1
    while os.path.exists(fn):
        n += 1
        fn = f"{prefix}_{ts}_{n}.{ext}"

    try:
        if choice == "J":
            with open(fn, "w", encoding="utf-8", errors="replace") as f:
                json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        elif choice == "T":
            with open(fn, "w", encoding="utf-8", errors="replace") as f:
                for k, v in data.items():
                    f.write(f"{'═'*60}\n{k}\n{'─'*60}\n")
                    f.write(json.dumps(v, indent=2, ensure_ascii=False, default=str))
                    f.write("\n\n")
        elif choice == "H":
            fn = generate_html_report(data, fn)
        good(f"Saved: {fn}")
        return fn
    except OSError as e:
        err(f"Export failed: {e}")
        return None
