from __future__ import annotations

from typing import Any, Dict, List

from .optional_deps import GPSTAGS, Image, PIL_AVAILABLE, TAGS

def _value(value: Any) -> Any:
    """What a report can hold."""
    if isinstance(value, bytes):
        text = value.rstrip(b"\0")
        if text[:8] in (b"ASCII\0\0\0", b"UNICODE\0"):      # user comment with its character set
            text = text[8:]
        return text.decode("ascii") if text and all(32 <= b < 127 for b in text) else value.hex(" ")
    if isinstance(value, (tuple, list)):
        return [_value(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _value(v) for k, v in value.items()}
    if isinstance(value, (int, str)):
        return value
    try:
        return float(value)
    except (TypeError, ValueError, ZeroDivisionError):
        return str(value)

def _degrees(gps: Dict[str, Any], name: str, negative: str, limit: int) -> Any:
    parts = gps.get(name)
    if not isinstance(parts, list) or len(parts) != 3 or not all(isinstance(p, (int, float)) for p in parts):
        return None
    value = parts[0] + parts[1] / 60 + parts[2] / 3600
    if not 0 <= value <= limit:
        return None
    return round(-value if gps.get(name + "Ref") == negative else value, 6)

def raw_exif(filepath: str) -> Dict[str, Any]:
    """Name → value as stored, the GPS block under GPSInfo. Raises what Pillow raises."""
    with Image.open(filepath) as img:
        exif = img.getexif()
        tags = {TAGS.get(k, f"Tag_{k:#06x}"): v for k, v in exif.items() if k not in (0x8769, 0x8825)}
        tags.update({TAGS.get(k, f"Tag_{k:#06x}"): v for k, v in exif.get_ifd(0x8769).items()})
        gps = {GPSTAGS.get(k, f"GPS_{k}"): v for k, v in exif.get_ifd(0x8825).items()}
    if gps:
        tags["GPSInfo"] = gps
    return tags

def extract_exif(filepath: str) -> Dict:
    if not PIL_AVAILABLE:
        return {"error": "Pillow not installed"}
    try:
        tags = raw_exif(filepath)
    except Image.UnidentifiedImageError:
        return {"error": "Not an image Pillow can read"}
    except Exception as e:                      # damaged pictures raise many kinds
        return {"error": f"{type(e).__name__}: {e}"}
    if not tags:
        return {"error": "No EXIF data found"}
    decoded = {k: _value(v) for k, v in tags.items()}
    gps = decoded.get("GPSInfo")
    if gps:
        lat, lng = _degrees(gps, "GPSLatitude", "S", 90), _degrees(gps, "GPSLongitude", "W", 180)
        if lat is not None and lng is not None:
            decoded["GPS_Decimal"] = {"lat": lat, "lng": lng}
            decoded["GPS_MapsURL"] = f"https://maps.google.com/?q={lat},{lng}"
    return decoded

def exif_anomalies(filepath: str) -> List[str]:
    """Binary fields that are far larger than a camera writes them."""
    try:
        tags = raw_exif(filepath)
    except Exception:                           # said by extract_exif already
        return []
    usual = ("MakerNote", "PrintImageMatching", "InterColorProfile", "ImageResources", "XMLPacket")
    return [f"Large EXIF field '{k}' ({len(v)} bytes)" for k, v in tags.items() if isinstance(v, (bytes, str)) and len(v) > 1024 and k not in usual]
