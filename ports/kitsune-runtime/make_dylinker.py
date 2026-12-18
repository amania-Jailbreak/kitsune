#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Relabel the freestanding linked entry image for the Kitsune bootstrap ABI."""
import struct
import sys
from pathlib import Path

data = bytearray(Path(sys.argv[1]).read_bytes())
magic, _, _, kind, count, commands = struct.unpack_from("<6I", data)
if magic != 0xFEEDFACF or kind != 2 or commands > len(data) - 32:
    raise SystemExit("expected a thin MH_EXECUTE")
end = 32 + commands
off = 32
dylinker = entry = False
for _ in range(count):
    if off + 8 > end:
        raise SystemExit("short load command")
    tag, size = struct.unpack_from("<II", data, off)
    if size < 8 or size > end - off:
        raise SystemExit("invalid load command size")
    if tag == 0xE:  # LC_LOAD_DYLINKER -> LC_ID_DYLINKER; same layout and size
        if dylinker or data[off+12:off+26] != b"/usr/lib/dyld\0":
            raise SystemExit("unexpected dylinker command")
        dylinker = True
        struct.pack_into("<I", data, off, 0xF)
    if tag == 0xC:
        raise SystemExit("bootstrap linker must not have dependencies")
    entry |= tag == 0x80000028
    off += size
if off != end or not (entry and dylinker):
    raise SystemExit("missing bootstrap entry or linker ID")
struct.pack_into("<I", data, 12, 7)  # MH_DYLINKER
Path(sys.argv[2]).write_bytes(data)
