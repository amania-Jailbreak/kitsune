#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Test the actual loader metadata and resolution against SDK-free fixtures."""
import ctypes as c
from pathlib import Path
from struct import unpack_from
import sys

fixture = Path(sys.argv[2])
runtime = c.CDLL(str(Path(sys.argv[1]).resolve()))
runtime.host_export.argtypes = [c.c_void_p,c.c_ulong,c.c_char_p,c.c_ulong,
                                c.POINTER(c.c_ulong),c.POINTER(c.c_uint)]
runtime.host_trie.argtypes = [c.c_void_p,c.c_ulong,c.c_char_p,c.c_ulong,
                              c.POINTER(c.c_ulong)]

original = (fixture/"obj/libTrie.original.dylib").read_bytes()
commands = unpack_from("<I",original,16)[0]
at=32
for _ in range(commands):
    cmd,size = unpack_from("<II", original, at)
    if cmd==2:
        symoff,nsyms,stroff,strsize=unpack_from("<IIII",original,at+8)
    at+=size
strings=original[stroff:stroff+strsize]
raw_symbols={}
for i in range(nsyms):
    ix,_,_,_,address=unpack_from("<IBBHQ",original,symoff+i*16)
    raw_symbols[strings[ix:strings.index(b"\0",ix)]]=address

library_cases = [
    ("trie-modern-stripped", 1), ("trie-classic-stripped", 1),
    ("trie-legacy-nlist", 1), ("trie-missing-stale-nlist", 0),
    ("trie-malformed-stale-nlist", -2),
]
queries = [(b"_trie_sum",5),(b"_trie_summary",5),(b"_trie_count",3),(b"_trie_bss",3)]
for name, expected in library_cases:
    binary=(fixture/"variants"/name).read_bytes()
    data=c.create_string_buffer(binary)
    if name.endswith("stripped"):
        at=32
        for _ in range(unpack_from("<I",binary,16)[0]):
            cmd,width=unpack_from("<II",binary,at)
            assert cmd not in (2,0x0b)
            at+=width
    for symbol,prot in queries:
        address, access = c.c_ulong(965), c.c_uint(986)
        got = runtime.host_export(data,len(binary),symbol,len(symbol),c.byref(address),c.byref(access))
        assert got==expected,(name,symbol,got,expected)
        if got==1:
            assert address.value==raw_symbols[symbol] and access.value==prot,(name,symbol)
        else:
            assert address.value==965 and access.value==986,(name,symbol,"unexpected write")
    print(f"{name}: {expected}, all four exact symbols checked")

# Root -> 'p' -> terminal and ':x' child. Includes a real prefix export and an
# independent longer export, plus malformed and unsupported controls.
valid=bytes([0,1,ord("p"),0,5,2,0,42,1,ord("x"),0,12,2,0,55,0])
for case, blob, symbol, expected in [
    ("prefix terminal",valid,b"p",1),
    ("long exact",valid,b"px",1),
    ("not prefix fallback",valid,b"pxx",0),
    ("overflowing size",b"\xff"*10,b"p",-2),
    ("zero edge",bytes([0,1,0,4,0]),b"p",-2),
    ("cycle/root edge",bytes([0,1,ord("p"),0,0]),b"p",-2),
    ("unsupported reexport",valid[:6]+bytes([8])+valid[7:],b"p",-1),
    ("child outside trie",valid[:4]+bytes([255,127])+valid[5:],b"p",-2),
]:
    got=c.c_ulong(101)
    status=runtime.host_trie(c.create_string_buffer(blob),len(blob),symbol,len(symbol),c.byref(got))
    assert status==expected,(case,status,expected)
    assert got.value=={b"p":42,b"px":55}[symbol] if status==1 else got.value==101
    print(f"{case}: {status}")
