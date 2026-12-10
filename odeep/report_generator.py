from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict

from .constants import AUTHOR, TOOL_NAME, VERSION, WEBSITE

def generate_html_report(data: Dict, out_path: str) -> str:
    def _json_section(title: str, obj: Any) -> str:
        dumped = json.dumps(obj, indent=2, default=str)
        return (
            f'<details open><summary class="sec">{title}</summary>'
            f'<pre class="code">{_esc(dumped)}</pre></details>'
        )

    def _esc(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    risk   = data.get("risk_level", "UNKNOWN")
    score  = data.get("risk_score", 0)
    target = data.get("target", "Unknown")
    ts     = data.get("scan_time", datetime.now().isoformat())

    risk_color = {
        "CRITICAL": "#ff4444",
        "HIGH":     "#ff8800",
        "MODERATE": "#ffcc00",
        "LOW":      "#44cc44",
    }.get(risk, "#888")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>{TOOL_NAME} Report</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#0d1117;color:#c9d1d9;font-family:'Courier New',monospace;font-size:13px}}
  header{{background:#161b22;border-bottom:2px solid #30363d;padding:24px 32px;display:flex;align-items:center;gap:24px}}
  .logo{{font-size:22px;font-weight:bold;color:#58a6ff;letter-spacing:2px}}
  .meta{{font-size:11px;color:#8b949e}}
  .risk-badge{{padding:6px 18px;border-radius:20px;font-weight:bold;font-size:14px;color:#000;background:{risk_color}}}
  main{{padding:24px 32px;max-width:1200px}}
  details{{background:#161b22;border:1px solid #30363d;border-radius:8px;margin-bottom:16px;overflow:hidden}}
  summary.sec{{padding:12px 16px;cursor:pointer;font-weight:bold;color:#58a6ff;list-style:none;background:#161b22}}
  summary.sec:hover{{background:#1c2128}}
  pre.code{{padding:16px;overflow-x:auto;color:#c9d1d9;font-size:12px;line-height:1.6;background:#0d1117}}
  .kv{{display:grid;grid-template-columns:200px 1fr;gap:4px 16px;padding:12px 16px}}
  .k{{color:#8b949e}}.v{{color:#c9d1d9}}
  .notes li{{padding:4px 16px;color:#f0883e}}
  footer{{text-align:center;padding:24px;color:#484f58;font-size:11px}}
</style>
</head>
<body>
<header>
  <div>
    <div class="logo">⬡ {TOOL_NAME}</div>
    <div class="meta">Generated: {ts}</div>
    <div class="meta">Target: {_esc(target)}</div>
  </div>
  <div style="margin-left:auto"><span class="risk-badge">{risk} — {score}/100</span></div>
</header>
<main>
"""
    # Risk notes
    notes = data.get("risk_notes", [])
    if notes:
        html += "<details open><summary class='sec'>⚠ Risk Findings</summary><ul class='notes'>"
        for n in notes:
            html += f"<li>• {_esc(n)}</li>"
        html += "</ul></details>"

    # Hashes
    hashes = data.get("hashes", {})
    if hashes:
        html += "<details open><summary class='sec'>🔐 Hashes</summary><div class='kv'>"
        for k, v in hashes.items():
            html += f"<span class='k'>{k}</span><span class='v'>{_esc(v)}</span>"
        html += "</div></details>"

    for section in ("timeline", "entropy_summary", "steganography", "exif",
                    "patterns", "carved", "archive", "memory", "overlay"):
        obj = data.get(section)
        if obj:
            html += _json_section(section.replace("_", " ").title(), obj)

    html += f"""
</main>
<footer>{TOOL_NAME} v{VERSION} — {AUTHOR} — {WEBSITE}</footer>
</body>
</html>"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    return out_path
