#!/usr/bin/env python3
"""Create a new project-owned KBLKFS1 image for the disk VFS probe."""
# Licence: MIT OR Apache-2.0.
import argparse
from pathlib import Path
import struct

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("output", type=Path)
m = p.add_mutually_exclusive_group()
m.add_argument("--bad-offset", action="store_true")
m.add_argument("--wrong-byte", action="store_true")
arg = p.parse_args()
image = bytearray(512 * 4)
image[:8] = b"KBLKFS1\0"
struct.pack_into("<H", image, 8, 1)
image[16:25] = b"probe.txt"
struct.pack_into("<QQ", image, 56, 99 if arg.bad_offset else 1, 600)
image[512:1112] = bytes((i * 17 + 9) & 255 for i in range(600))
if arg.wrong_byte:
    image[512 + 511] ^= 1
with arg.output.open("xb") as out:
    out.write(image)
