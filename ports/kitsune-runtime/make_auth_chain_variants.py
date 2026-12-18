#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Encode actual fixture pointers as authenticated USERLAND/USERLAND24."""
from pathlib import Path
from struct import unpack_from as read, pack_into as write
from sys import argv

image = Path(argv[1]).read_bytes()
out = Path(argv[2])
assert read("<I", image, 0)[0] == 0xFEEDFACF
commands, size = read("<II", image, 16)
pos = 32
segments = []
fixup = symtab = preferred = None
for _ in range(commands):
    tag, length = read("<II", image, pos)
    assert length >= 8 and pos + length <= 32 + size
    if tag == 0x19:
        name, vm, mem, offset, size_bytes = read("<16sQQQQ", image, pos + 8)
        segments.append((vm, mem, offset, size_bytes))
        if name.rstrip(b"\0") == b"__TEXT":
            preferred = vm
    elif tag == 2:
        symtab = read("<IIII", image, pos + 8)
    elif tag == 0x80000034:
        fixup = read("<I", image, pos + 8)[0]
    pos += length
assert preferred is not None and fixup is not None and symtab is not None
symoff, nsyms, stroff, strsize = symtab
strings = image[stroff:stroff+strsize]
schema = {
    b"_chain_auth_ia": (0, 0x1203, 1, 1),
    b"_chain_auth_ib": (1, 0x94A1, 0, 1),
    b"_chain_auth_da": (2, 0x032A, 1, 0),
    b"_chain_auth_db": (3, 0xCD07, 0, 0),
}
locations = {}
for i in range(nsyms):
    name, _, _, _, address = read("<IBBHQ", image, symoff+i*16)
    end = strings.find(b"\0", name)
    if end < 0 or strings[name:end] not in schema:
        continue
    locations[address] = schema[strings[name:end]]
assert len(locations) == 4
table = fixup + read("<I", image, fixup + 4)[0]
assert read("<I", image, table)[0] == len(segments)
records = []
slots = []
for i, (vm, _, file, filesz) in enumerate(segments):
    relative = read("<I", image, table+4+i*4)[0]
    if not relative:
        continue
    rec = table + relative
    _, page, fmt, _, _, count = read("<IHHQIH", image, rec)
    assert fmt in (2, 6)
    records.append(rec)
    for index in range(count):
        offset = read("<H", image, rec+22+index*2)[0]
        if offset == 0xFFFF:
            continue
        assert offset < page
        offset += index * page
        while True:
            where = file + offset
            assert offset % 8 == 0 and offset + 8 <= filesz
            raw = read("<Q", image, where)[0]
            nxt = (raw >> 51) & 0xFFF
            assert nxt % 2 == 0
            key, disc, diverse, bind = locations.pop(vm + offset)
            assert raw >> 63 == bind
            if bind:
                target = raw & 0xFFFFFF
                assert target < 65536 and (raw >> 24) & 0xFF == 0
            else:
                target = raw & ((1 << 36) - 1)
                if fmt == 2:
                    target -= preferred
                assert 0 <= target <= 0xFFFFFFFF
            signed_word = target | disc<<32 | diverse<<48 | key<<49 | (nxt//2)<<51 | bind<<62 | 1<<63
            slots.append((where, signed_word, bind))
            if not nxt:
                break
            offset += nxt * 4
assert not locations and len(slots) == 4
for fmt, name in [(9, "auth-userland"), (12, "auth-userland24")]:
    variant = bytearray(image)
    for rec in records:
        write("<H", variant, rec+6, fmt)
    for where, word, _ in slots:
        write("<Q", variant, where, word)
    (out/name).write_bytes(variant)
    if fmt == 12:
        # Keep only known fixture-local data targets. The independent consumer
        # still checks their original modifiers before any dereference.
        wrong = bytearray(variant)
        for where, word, bind in slots:
            if not bind:
                write("<Q", wrong, where, word ^ (((0x55AA, 0xAA55)[(word >> 49) & 1]) << 32))
        (out/"auth-wrong-modifier").write_bytes(wrong)
        where, word, _ = next(x for x in slots if x[2])
        write("<Q", variant, where, word | 1<<24)
        (out/"auth-reserved-invalid").write_bytes(variant)
