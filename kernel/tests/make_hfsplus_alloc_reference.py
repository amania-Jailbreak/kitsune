#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent raw reference for adding data to the original empty test file."""
import pathlib
import struct
import sys

source = pathlib.Path(sys.argv[1]).read_bytes()
out = bytearray(source)
h = memoryview(out)[1024:1536]
assert h[8:12] == b"KtE4" and struct.unpack_from(">I", h, 40)[0] == 512
total, free = struct.unpack_from(">II", h, 44)
bitmap_block = struct.unpack_from(">I", h, 128)[0]
bits = memoryview(out)[bitmap_block*512:(bitmap_block+1)*512]
free_blocks = [n for n in range(total) if not (bits[n//8] & (128 >> (n%8)))]
assert len(free_blocks) == free and free_blocks[0] == 21
block = free_blocks[0]
bits[block//8] |= 128 >> (block%8)
leaf = memoryview(out)[12*512:20*512]
hits = 0
payload = b"Kitsune HFS+ block persisted"
for index in range(struct.unpack_from(">H", leaf, 10)[0]):
    k = struct.unpack_from(">H", leaf, 4094-2*index)[0]
    payload_offset = k+2+struct.unpack_from(">H", leaf, k)[0]
    if struct.unpack_from(">H", leaf, payload_offset)[0] != 2:
        continue
    if struct.unpack_from(">I", leaf, payload_offset+8)[0] != 17:
        continue
    assert bytes(leaf[k+8:payload_offset]).decode('utf-16-be') == 'empty.txt'
    fork = payload_offset+88
    assert not any(leaf[fork:fork+80])
    struct.pack_into(">QIIII", leaf, fork, len(payload), 0, 1, block, 1)
    hits += 1
assert hits == 1
out[block*512:(block+1)*512] = payload.ljust(512,b"\0")
h[8:12] = b"KtE6"
struct.pack_into(">II", h, 48, free-1, block)
struct.pack_into(">I", h, 68, struct.unpack_from(">I", h, 68)[0]+1)
pathlib.Path(sys.argv[2]).write_bytes(out)
