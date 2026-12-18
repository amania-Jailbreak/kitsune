#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent exact byte references for the enrolled BE disposable replay."""
import pathlib
import struct
import sys

where = pathlib.Path(sys.argv[1])
source = (where / "pending-be.hfsplus").read_bytes()
clean = (where / "clean-after.hfsplus").read_bytes()
assert len(source) == len(clean) == 65536
jib = struct.unpack_from(">I",source,1024+12)[0]*512
journal, size = struct.unpack_from(">QQ",source,jib+36)
assert source[journal:journal+4] == b"JNLx"
home = bytearray(source)
changes = []
for target in range(3,126):
    off = target*512
    if off == jib or journal <= off < journal+size:
        continue
    if source[off:off+512] != clean[off:off+512]:
        changes.append(off)
        home[off:off+512] = clean[off:off+512]
assert len(changes) == 1, changes
replayed = bytearray(home)
old_start, tail = struct.unpack_from(">QQ", source, journal+8)
assert old_start != tail
struct.pack_into(">Q", replayed, journal+8, tail)
struct.pack_into(">I", replayed, journal+36, 0)
checksum = 0
for value in replayed[journal:journal+44]:
    checksum = ((checksum*256)%2**32) ^ ((checksum+value)%2**32)
struct.pack_into(">I", replayed, journal+36, 0xffffffff-checksum)

(where/"replay-home-only.hfsplus").write_bytes(home)
(where/"replay-finished.hfsplus").write_bytes(replayed)
if len(sys.argv)<3:
    sys.exit(0)
def runs(b):
    output = []
    start = 0
    while start < len(b):
        value=b[start]
        if not value:
            start+=1
            continue
        end=start+1
        while end<len(b) and b[end]==value:
            end+=1
        output.append((start,end-start,value))
        start=end
    return output
with pathlib.Path(sys.argv[2]).open("w") as fp:
    fp.write("// Byte-run enrollment for independent original, home-flushed, and checkpointed reference images.\n&[\n")
    for raw in (source,home,replayed):
        fp.write("    &[\n")
        for off,num,value in runs(raw):
            fp.write(f"        ({off}, {num}, {value}),\n")
        fp.write("    ],\n")
    fp.write("]\n")
