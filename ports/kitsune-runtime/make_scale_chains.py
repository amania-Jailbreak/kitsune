#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Transform only our just-linked scale-template's fixup representation."""
from collections import Counter
from pathlib import Path
from struct import pack_into, unpack_from
import sys


def convert(image):
    assert unpack_from("<I", image, 0)[0] == 0xFEEDFACF
    commands, size = unpack_from("<II", image, 16)
    pos = 32
    segments = []
    symtab = fixup = base = None
    for _ in range(commands):
        tag, length = unpack_from("<II", image, pos)
        assert length >= 8 and pos+length <= 32+size
        if tag == 0x19:
            name, vm, mem, off, filesize = unpack_from("<16sQQQQ", image, pos+8)
            name = name.split(b"\0", 1)[0]
            segments.append((name, vm, mem, off, filesize))
            if name == b"__TEXT":
                base = vm
        elif tag == 0x02:
            symtab = unpack_from("<IIII", image, pos+8)
        elif tag == 0x80000034:
            fixup, fixup_size = unpack_from("<II", image, pos+8)
        pos += length
    assert base is not None and symtab is not None and fixup is not None
    symoff, count, stroff, strsize = symtab
    strings = image[stroff:stroff+strsize]
    symbols = {}
    for i in range(count):
        name, _, _, _, address = unpack_from("<IBBHQ", image, symoff+i*16)
        end = strings.find(b"\0", name)
        if end >= 0:
            symbols[strings[name:end]] = address

    expected = {}
    def slots(name, n, bindings, auth_bind, auth_rebase, seed):
        addr = symbols[name]
        for i in range(n):
            binding = i < bindings
            authenticated = i < auth_bind if binding else i-bindings < auth_rebase
            diversity = seed+i if binding else (0x3300+i-bindings if name == b"_scale_const" else seed+i)
            expected[addr+8*i] = (binding, authenticated, diversity)
    slots(b"_scale_const",582,195,186,144,0x2100)
    slots(b"_scale_data_a",430,0,0,74,0x4400)
    slots(b"_scale_data_b",431,0,0,0,0)
    marker = symbols[b"_scale_marker"] - base

    version, starts, _, _, imports, fmt_import, fmt_symbols = unpack_from("<IIIIIII",image,fixup)
    assert version == 0 and imports == 193 and fmt_import == 1 and fmt_symbols == 0
    assert starts < fixup_size
    table = fixup+starts
    assert unpack_from("<I",image,table)[0] == len(segments)
    good = bytearray(image)
    rows = {}
    ordinals = set()
    final_plain_rebase = None
    for i,(name,vm,_,fileoff,filesize) in enumerate(segments):
        relative = unpack_from("<I",image,table+4+i*4)[0]
        if not relative:
            continue
        row = rows.setdefault(name, Counter())
        record = table+relative
        _, page_size, mode, _, _, count = unpack_from("<IHHQIH",image,record)
        assert mode in (2,6) and page_size == 16384
        pack_into("<H",good,record+6,12)
        for page in range(count):
            offset = unpack_from("<H",image,record+22+page*2)[0]
            if offset == 0xFFFF:
                continue
            assert offset < page_size
            offset += page*page_size
            while True:
                where = fileoff+offset
                assert offset % 8 == 0 and offset+8 <= filesize
                word = unpack_from("<Q",image,where)[0]
                nxt = (word >> 51) & 0xFFF
                assert nxt % 2 == 0
                bind, authenticated, diversity = expected.pop(vm+offset)
                assert bool(word>>63) == bind
                if bind:
                    target = word & 0xFFFFFF
                    assert target < imports and (word>>24) & 0xFF == 0
                    ordinals.add(target)
                else:
                    target = word & ((1<<36)-1)
                    if mode == 2:
                        target -= base
                    assert target == marker and 0 <= target < 1<<32
                value = target | (nxt//2)<<51 | int(bind)<<62
                if authenticated:
                    value |= 1<<63 | diversity<<32 | int(bind)<<48  # IA; only binds use address diversity
                pack_into("<Q",good,where,value)
                row[("auth_" if authenticated else "")+("bind" if bind else "rebase")] += 1
                final_plain_rebase = (where,value) if not authenticated and not bind and not nxt else None
                if not nxt:
                    break
                offset += nxt*4
    assert not expected and len(ordinals)==193
    assert rows=={
        b"__DATA_CONST": {"auth_bind":186,"auth_rebase":144,"bind":9,"rebase":243},
        b"__DATA": {"auth_rebase":74,"rebase":787},
    }, rows
    assert final_plain_rebase is not None
    bad = bytearray(good)
    where, value = final_plain_rebase
    pack_into("<Q",bad,where,value | (1<<42))  # a single invalid image-relative rebase offset
    return good,bad


if __name__ == "__main__":
    good,bad = convert(Path(sys.argv[1]).read_bytes())
    out = Path(sys.argv[2])
    (out/"good").write_bytes(good)
    (out/"late-invalid").write_bytes(bad)
