from __future__ import annotations

from typing import Dict, List

from .core_utilities import entropy, entropy_label, read_file

def entropy_map(filepath: str, block_size: int = 1024) -> List[Dict]:
    data = read_file(filepath)
    if data is None:
        return [{"error": "Cannot read file"}]

    results = []
    for i in range(0, len(data), block_size):
        block   = data[i:i + block_size]
        e       = entropy(block)
        label, _ = entropy_label(e)
        results.append({
            "offset":  i,
            "offset_hex": hex(i),
            "entropy": round(e, 4),
            "label":   label,
            "bar":     int((e / 8.0) * 30),
        })
    return results


def entropy_summary(emap: List[Dict]) -> Dict:
    if not emap or "error" in emap[0]:
        return {}
    entropies = [b["entropy"] for b in emap]
    return {
        "blocks":      len(emap),
        "avg_entropy": round(sum(entropies) / len(entropies), 4),
        "max_entropy": round(max(entropies), 4),
        "min_entropy": round(min(entropies), 4),
        "high_blocks": sum(1 for e in entropies if e > 7.5),
        "text_blocks": sum(1 for e in entropies if e < 3.0),
    }
