<h1 align="center">🦉 ODeep</h1>

<p align="center"><b>Digital Forensics Suite</b><br/>
carving · entropy · strings · steganography · overlay / polyglot · EXIF · archives · timeline</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20(optional%20Pillow%2C%20python--magic)-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODeep/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only files and evidence you own or are authorised to examine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODeep is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODeep is a terminal digital-forensics suite for pulling a file apart and seeing what's
really inside it: carve embedded files, map entropy, hunt strings and patterns, spot
steganography and polyglot overlays, build a timeline, verify hashes, and generate a
report. The core runs on the **standard library alone**; `python-magic` and `Pillow`
are optional and simply unlock MIME detection and image-based checks when present.

---

## 💭 Why I built this

When a weird file lands on my desk, the questions are always the same: what is it
really, is there something hidden after the part that claims to be the whole file, how
random does it look, and what readable scraps are inside? I was answering those with a
pile of separate tools — `binwalk` for one thing, `strings` for another, a hex editor,
an entropy script I kept rewriting — and losing the thread between them. ODeep is my
attempt to put the whole first-pass triage in one place and have it spit out a single
report. The overlay / polyglot detector is the piece I'm proudest of: appended-data
tricks are easy to miss by eye and are exactly where interesting things hide. I kept the
core dependency-free so it runs on an evidence box with nothing installed, and made
`magic` and Pillow optional niceties rather than hard requirements, because the machine
I need this on is never the machine that has them.

---

## ✨ Features

- **File carving** — recover embedded files; each is followed through its own structure to its real end, so it is the same as the original.
- **Hex-dump viewer** and **entropy map** (spot packed / encrypted regions).
- **Regex / pattern search** across binary content.
- **Timeline analysis** of file metadata.
- **Steganography detection** and **overlay / polyglot detection** (data appended
  after a container's logical end).
- **Memory / binary forensics** (Volatility-style).
- **EXIF extractor** and **metadata analyzer**.
- **String extractor**, **signature scanner**, **archive inspector**, **binary diff**.
- **Hash verification** (MD5 / SHA family).
- **Auto deep analyze** — run the whole battery over a file in one shot.
- **Reporting & export** — JSON / TXT / self-contained HTML page.
- **Interactive TUI** plus a scriptable CLI.

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only for the core)
- Optional: [Pillow](https://pypi.org/project/Pillow/) (EXIF / image stego) and [python-magic](https://pypi.org/project/python-magic/) (MIME detection) — `pip install ".[full]"`. The prebuilt binary bundles both.

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODeep` from the
[v2.0.0 release](https://github.com/owlsecx/ODeep/releases/tag/v2.0.0):

```bash
chmod +x ODeep
./ODeep --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODeep.git
cd ODeep
python3 -m odeep --help        # run in place
pip install .                  # or install the `odeep` command
```

---

## 🚀 Usage

```bash
ODeep                                 # interactive menu
ODeep evidence.bin                    # auto deep analysis (JSON report)
ODeep evidence.bin --json             # JSON only, no banner
ODeep evidence.bin --hashes           # MD5 / SHA1 / SHA256 / SHA512
ODeep evidence.bin --strings          # extract strings
ODeep evidence.bin --entropy          # entropy map
ODeep evidence.bin --carve DIR        # write embedded files to DIR
ODeep evidence.bin --html page.html   # analysis as one self-contained page
ODeep --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`odeep/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
ODeep.desktop
odeep/
odeep/__init__.py
odeep/__main__.py
odeep/archive_inspector.py
odeep/banner.py
odeep/binary_diff.py
odeep/constants.py
odeep/core_utilities.py
odeep/entropy_map.py
odeep/entry_point.py
odeep/exif_extractor.py
odeep/export.py
odeep/extent.py
odeep/file_carving.py
odeep/hash_functions.py
odeep/hash_verification.py
odeep/help.py
odeep/hex_dump.py
odeep/htmlkit.py
odeep/interactive_module_runners.py
odeep/interrupt.py
odeep/main_menu.py
odeep/memory_forensics.py
odeep/mime_type_detection.py
odeep/optional_deps.py
odeep/overlay_polyglot.py
odeep/regex_pattern_search.py
odeep/report_generator.py
odeep/spinner.py
odeep/steganography_detection.py
odeep/string_extractor.py
odeep/timeline_analysis.py
odeep/ui_helpers.py
```

---

## 🔍 Transparency

ODeep is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** The core uses only the Python standard library; Pillow and python-magic are optional.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODeep/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
