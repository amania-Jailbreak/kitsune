#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Rewrite only fixture metadata and chained words; instructions stay arm64."""
from pathlib import Path
from struct import unpack_from, pack_into
from sys import argv

original = Path(argv[1]).read_bytes()
variants = Path(argv[2])
variants.mkdir()
def read(data, code, offset):
    return unpack_from("<" + code, data, offset)[0]

assert read(original, "I", 0) == 0xFEEDFACF
count, length = unpack_from("<II", original, 16)
off = 32
segments = []
chain = None
preferred = None
for _ in range(count):
    tag, width = unpack_from("<II", original, off)
    assert width >= 8 and off + width <= 32 + length
    if tag == 0x19:
        vm, mem, fileoff, filesize = unpack_from("<QQQQ", original, off + 24)
        segments.append((vm, mem, fileoff, filesize))
        if original[off+8:off+14] == b"__TEXT":
            preferred = vm
    if tag == 0x80000034:
        chain = read(original, "I", off + 8)
    off += width
assert chain is not None and preferred is not None
starts = chain + read(original, "I", chain+4)
assert read(original, "I", starts) == len(segments)
records = []
slots = []
for i, (_, _, fileoff, filesize) in enumerate(segments):
    rec = read(original, "I", starts+4+i*4)
    if not rec:
        continue
    rec += starts
    size, page, fmt, offset, _, npages = unpack_from("<IHHQIH", original, rec)
    assert fmt in (2, 6)
    records.append(rec+6)
    for p in range(npages):
        start = read(original, "H", rec+22+p*2)
        if start == 0xFFFF:
            continue
        assert not start & 0x8000
        pos = p*page + start
        while True:
            assert pos+8 <= filesize and pos % 8 == 0
            location = fileoff + pos
            raw = read(original, "Q", location)
            next_delta = (raw >> 51) & 0xFFF
            is_bind = raw >> 63
            if is_bind:
                ordinal = raw & 0xFFFFFF
                assert ordinal < 65536 and not (raw >> 24) & 0xFF
                target = ordinal
            else:
                target = raw & ((1 << 36) - 1)
                if fmt == 2:
                    target -= preferred
                assert 0 <= target < (1 << 36)
            slots.append((location, next_delta, is_bind, target, rec+22+p*2, page))
            if not next_delta:
                break
            pos += next_delta*4
assert len(slots)>=3 and sum(x[2] for x in slots)>=2 and any(not x[2] for x in slots)
for label, fmt in [("64-offset",6),("userland",9),("userland24",12)]:
    data = bytearray(original)
    for pos in records:
        pack_into("<H",data,pos,fmt)
    for loc,nxt,bind,target,_,_ in slots:
        if fmt==6:
            value=target | nxt<<51 | bind<<63
        else:
            assert nxt%2==0
            value=target | (nxt//2)<<51 | bind<<62
        pack_into("<Q",data,loc,value)
    (variants/label).write_bytes(data)
    if fmt==12:
        malformed=bytearray(data)
        _,_,_,_,start_pos,page=slots[0]
        pack_into("<H",malformed,start_pos,page-4)
        (variants/"malformed-page").write_bytes(malformed)
        malformed=bytearray(data)
        bind_pos=next(x[0] for x in slots if x[2])
        raw=read(malformed,"Q",bind_pos)
        pack_into("<Q",malformed,bind_pos,raw|0xFFFFFF)
        (variants/"malformed-ordinal").write_bytes(malformed)
        malformed=bytearray(data)
        last=slots[-1][0]
        pack_into("<Q",malformed,last,read(malformed,"Q",last)|(1<<63))
        (variants/"auth-rejected").write_bytes(malformed)
