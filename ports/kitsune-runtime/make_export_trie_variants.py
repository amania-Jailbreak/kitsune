#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Transform only this build's original, just-linked fixture library."""
from pathlib import Path
from struct import pack, pack_into, unpack_from
from sys import argv

LC_SEGMENT, LC_SYMTAB, LC_DYSYMTAB = 0x19, 2, 0x0b
LC_EXPORTS, LC_INFO = 0x80000033, 0x80000022
pristine = Path(argv[1]).read_bytes()
out = Path(argv[2])
assert unpack_from("<II",pristine)==(0xFEEDFACF,0x0100000C)
n, size = unpack_from("<II",pristine,16)
commands=[]
at=32
data_bss=()
for _ in range(n):
    cmd, width=unpack_from("<II",pristine,at)
    assert width >= 8 and at+width <=32+size
    raw=pristine[at:at+width]
    if cmd==LC_INFO:
        offset,length=unpack_from("<II",raw,40)
        assert offset and length and offset+length<=len(pristine)
        assert not any(unpack_from("<IIIIIIII",raw,8))
    if cmd==LC_SYMTAB:
        symoff,symcount,stroff,strsize=unpack_from("<IIII",raw,8)
        assert symcount and symoff+symcount*16<=len(pristine) and stroff+strsize<=len(pristine)
    if cmd==LC_SEGMENT and raw[8:24].rstrip(b"\0")==b"__DATA":
        data_bss=unpack_from("<QQQQ",raw,24)
    commands.append((cmd,raw))
    at+=width
assert at==32+size and data_bss[1]>data_bss[3]
assert symoff >= offset+length and stroff >= symoff+symcount*16


def make(modern=False,stripped=False,missing=False,malformed=False,legacy=False):
    data=bytearray(pristine)
    body=[]
    for cmd,raw in commands:
        if stripped and cmd in (LC_SYMTAB,LC_DYSYMTAB):
            continue
        if cmd==LC_INFO and modern:
            raw=pack("<IIII",LC_EXPORTS,16,offset,length)
        if cmd==LC_INFO and legacy:
            raw=raw[:40]+bytes(8)
        body.append(raw)
    table=b"".join(body)
    pack_into("<II",data,16,len(body),len(table))
    data[32:32+size]=table+bytes(size-len(table))
    if stripped:
        data[symoff:symoff+symcount*16]=bytes(symcount*16)
        data[stroff:stroff+strsize]=bytes(strsize)
    if missing:
        # Valid empty tree; stale nlist records remain elsewhere in the file.
        data[offset:offset+length]=bytes(length)
    if malformed:
        # An unterminated ten-byte header ULEB, with nlist still available.
        data[offset:offset+min(10,length)]=b"\xff"*min(10,length)
    return data

(out/"trie-modern-stripped").write_bytes(make(modern=True,stripped=True))
(out/"trie-classic-stripped").write_bytes(make(stripped=True))
(out/"trie-missing-stale-nlist").write_bytes(make(modern=True,missing=True))
(out/"trie-malformed-stale-nlist").write_bytes(make(modern=True,malformed=True))
(out/"trie-legacy-nlist").write_bytes(make(legacy=True))
