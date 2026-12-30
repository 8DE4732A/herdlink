#!/usr/bin/env bash
# Regenerate the checked-in icon from the original vector artwork.
# Requires Inkscape and Python 3 + Pillow. CI uses the checked-in ICNS.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
inkscape app-icon.svg --export-type=png --export-filename="$tmp/icon.png"
python3 - "$tmp/icon.png" <<'PY'
import sys
from PIL import Image
im = Image.open(sys.argv[1]).convert("RGBA")
assert im.size == (1024, 1024)
im.save("HerdLink.icns", format="ICNS")
PY
