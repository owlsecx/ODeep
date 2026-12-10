from __future__ import annotations

from .optional_deps import GPSTAGS, Image, TAGS

from typing import Any, Dict

from .optional_deps import PIL_AVAILABLE

def extract_exif(filepath: str) -> Dict:
    if not PIL_AVAILABLE:
        return {"error": "Pillow not installed"}
    try:
        img = Image.open(filepath)
        raw = img._getexif()
        if not raw:
            return {"error": "No EXIF data found"}
        decoded: Dict[str, Any] = {}
        for tag_id, value in raw.items():
            tag = TAGS.get(tag_id, f"Tag_{tag_id:#06x}")
            if tag == "GPSInfo":
                gps: Dict[str, Any] = {}
                for gid, gval in value.items():
                    gps[GPSTAGS.get(gid, f"GPS_{gid}")] = gval
                decoded["GPSInfo"] = gps
                # Try to compute decimal coords
                try:
                    lat_d, lat_m, lat_s = gps.get("GPSLatitude", ((0,1),(0,1),(0,1)))
                    lng_d, lng_m, lng_s = gps.get("GPSLongitude", ((0,1),(0,1),(0,1)))
                    lat = lat_d[0]/lat_d[1] + lat_m[0]/lat_m[1]/60 + lat_s[0]/lat_s[1]/3600
                    lng = lng_d[0]/lng_d[1] + lng_m[0]/lng_m[1]/60 + lng_s[0]/lng_s[1]/3600
                    if gps.get("GPSLatitudeRef") == "S":  lat = -lat
                    if gps.get("GPSLongitudeRef") == "W": lng = -lng
                    decoded["GPS_Decimal"] = {"lat": round(lat, 6), "lng": round(lng, 6)}
                    decoded["GPS_MapsURL"] = f"https://maps.google.com/?q={lat},{lng}"
                except Exception:
                    pass
            elif isinstance(value, bytes):
                try:
                    decoded[tag] = value.decode("utf-8", errors="replace")
                except Exception:
                    decoded[tag] = value.hex()
            else:
                decoded[tag] = value
        return decoded
    except AttributeError:
        return {"error": "No _getexif method — possibly not a JPEG"}
    except Exception as e:
        return {"error": str(e)}
