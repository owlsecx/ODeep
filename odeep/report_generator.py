from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List

from .constants import AUTHOR, TOOL_NAME, VERSION, WEBSITE
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles

def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)

def _rows(obj: Any) -> str:
    """Any part of a result as tables."""
    if isinstance(obj, dict):
        flat  = [[k.replace("_", " "), _as_text(v)] for k, v in obj.items() if not isinstance(v, (dict, list)) or not v]
        parts = html_table(["Name", "Value"], flat) if flat else ""
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                parts += f"<h3>{_head(k)}</h3>" + _rows(v)
        return parts
    if isinstance(obj, list) and obj and all(isinstance(x, dict) for x in obj):
        heads: List[str] = list(dict.fromkeys(k for x in obj for k in x))
        return html_table([h.replace("_", " ") for h in heads], [[_as_text(x.get(h, "")) for h in heads] for x in obj], True)
    return html_table(["Value"], [[_as_text(x)] for x in (obj if isinstance(obj, list) else [obj])], True)

def _head(name: str) -> str:
    return "".join(c if c.isalnum() else " " for c in str(name)).strip().capitalize()

def report_page(data: Dict) -> str:
    """Self-contained page; every text is escaped."""
    data = dict(data)
    body = ""
    meta = [("Time", str(data.pop("scan_time", datetime.now().isoformat()))[:19].replace("T", " "))]
    if data.get("target"):
        meta.insert(0, ("File", data.pop("target")))
    data.pop("tool", None)
    if "risk_level" in data:
        level = data.pop("risk_level")
        body += html_tiles([("Risk", level, ""), ("Score", f"{data.pop('risk_score')}/100", "")])
        notes = data.pop("risk_notes")
        tone  = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium"}.get(level, "low")
        body += "<h2>What was noticed</h2>" + (html_table(["", "Note"], [[(html_chip(level, tone), ""), n] for n in notes]) if notes else "<p>nothing</p>")
    body += html_search("Filter all tables…")
    for name, obj in data.items():
        body += f"<h2>{_head(name)}</h2>" + _rows(obj)
    return html_page(TOOL_NAME, VERSION, f"{AUTHOR} · {WEBSITE}", "Forensics report", meta, body)

def generate_html_report(data: Dict, out_path: str) -> str:
    with open(out_path, "w", encoding="utf-8", errors="replace") as f:
        f.write(report_page(data))
    return out_path
