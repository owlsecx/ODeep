from __future__ import annotations

try:
    import magic
    MAGIC_AVAILABLE = True
except ImportError:
    magic = None
    MAGIC_AVAILABLE = False


try:
    from PIL import Image, ImageChops, ImageFilter, ImageStat
    from PIL.ExifTags import TAGS, GPSTAGS
    PIL_AVAILABLE = True
except ImportError:
    Image = ImageChops = ImageFilter = ImageStat = None
    TAGS = GPSTAGS = None
    PIL_AVAILABLE = False


try:
    import zlib
    ZLIB_AVAILABLE = True
except ImportError:
    zlib = None
    ZLIB_AVAILABLE = False


try:
    import zipfile
    ZIPFILE_AVAILABLE = True
except ImportError:
    zipfile = None
    ZIPFILE_AVAILABLE = False


try:
    import tarfile
    TARFILE_AVAILABLE = True
except ImportError:
    tarfile = None
    TARFILE_AVAILABLE = False
