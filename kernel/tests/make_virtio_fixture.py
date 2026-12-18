#!/usr/bin/env python3
"""Create a fresh project-owned raw image for the virtio-blk boot checks."""
# Licence: MIT OR Apache-2.0.
import argparse
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", type=Path)
parser.add_argument("--wrong-byte", action="store_true")
args = parser.parse_args()
image = bytearray((i * 31 + 7 + sector * 13) & 255 for sector in range(16) for i in range(512))
image[:16] = b"KITSUNE-BLOCK-v1"
if args.wrong_byte:
    image[240] ^= 1
# Refuse to overwrite any existing image.
with args.output.open("xb") as output:
    output.write(image)
