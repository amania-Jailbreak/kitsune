#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Proof of bounded planning/rollback at the observed shape, without signing PAC."""
import ctypes as c
from pathlib import Path
import struct as st
import sys

from check_chains_host import Fix, Input, Resolve, Segment, u8

PAGE = 16384
COUNTS = (582, 861)
IMPORTS = 193
PREFERRED = 0x100000000
PLAN_LIMIT = 2048


def input_blob(records, names):
    starts = bytearray(st.pack("<I", len(records)) + bytes(4 * len(records)))
    for i, (segment_offset, fmt, entries) in enumerate(records):
        entries = entries[:]  # continuation starts are appended after page_count
        page_count = 1
        st.pack_into("<I", starts, 4 + i*4, len(starts))
        starts += st.pack("<IHHQIH", 22 + 2*len(entries), PAGE, fmt,
                          segment_offset, 0, page_count)
        starts += st.pack("<" + "H"*len(entries), *entries)
    names_blob = bytearray()
    imports = bytearray()
    for name in names:
        imports += st.pack("<I", (len(names_blob)<<9) | 1)
        names_blob += name + b"\0"
    header = st.pack("<7I", 0, 28, 28 + len(starts), 28 + len(starts) + len(imports),
                     len(names), 1, 0)
    return header + starts + imports + names_blob


def scale(which):
    data = bytearray(PAGE * 2)
    # All table rows are used, but two are bound twice. Keep these host
    # fixtures unsigned so no test shim can produce a fake signed pointer.
    indices = list(range(IMPORTS)) + [0, IMPORTS-1]
    names = [f"fixture_{i:03}".encode() for i in range(IMPORTS)]
    expected = {}
    for group, count in enumerate(COUNTS):
        for pos in range(count):
            at = PAGE*group + pos*8
            nxt = int(pos+1 != count) << 51
            if group == 0 and pos < len(indices):
                index = indices[pos]
                raw = nxt | (1 << 62) | index
                expected[at] = 0x400000 + index*4
            else:
                raw = nxt | 0x3000
                expected[at] = None  # rebased to live image+0x3000
            st.pack_into("<Q", data, at, raw)
    last = PAGE+(COUNTS[1]-1)*8
    if which == "terminal-ordinal":
        st.pack_into("<Q", data, last, (1<<62) | 0x10000)
    elif which == "terminal-auth-unavailable":
        st.pack_into("<Q", data, last, (1<<63) | (1<<49) | 0x3000)
    first = [0x8001, 0, 0x8000] if which == "duplicate-late" else [0]
    return data, input_blob([(0,12,first), (PAGE,12,[0])], names), expected


def overlap():
    # Start at byte 4, then byte 0; both raw words individually decode to a
    # valid 64_OFFSET rebase, but the eight-byte write ranges intersect.
    return bytearray(PAGE), input_blob([(0,6,[0x8001,4,0x8000])], []), {}


def main():
    lib = c.CDLL(str(Path(sys.argv[1]).resolve()))
    lib.chain_apply.argtypes = [c.POINTER(Input), c.POINTER(Fix), c.c_uint]
    lib.chain_apply.restype = c.c_int
    controls = [
        ("scale-1443-imports-193", 0, PLAN_LIMIT),
        ("workspace-exact", 0, sum(COUNTS)),
        ("workspace-one-short", 1, sum(COUNTS)-1),
        ("terminal-ordinal", 1, PLAN_LIMIT),
        ("duplicate-late", 1, PLAN_LIMIT),
        ("overlap-four-byte", 1, PLAN_LIMIT),
        ("terminal-auth-unavailable", 2, PLAN_LIMIT),
    ]
    for which, status, capacity in controls:
        data, raw_blob, expected = overlap() if which == "overlap-four-byte" else scale(which)
        before = bytes(data)
        image = (u8 * len(data)).from_buffer(data)
        blob = (u8 * len(raw_blob)).from_buffer_copy(raw_blob)
        fix = (Fix * (capacity+1))()
        fix[capacity].offset = 711  # canary just outside the supplied span
        slices = len(data)//PAGE
        segments = (Segment * slices)(*(Segment(i*PAGE,PAGE,PAGE,3) for i in range(slices)))
        seen = set()

        @Resolve
        def resolver(_, ordinal, name, size, addend):
            symbol = c.string_at(name, size)
            if ordinal!=1 or addend!=0 or not symbol.startswith(b"fixture_"):
                return 0
            index = int(symbol[8:])
            seen.add(index)
            return 0x400000 + index*4

        arg = Input(blob,len(blob),image,PREFERRED,segments,slices,1,None,resolver,None,0)
        observed = lib.chain_apply(c.byref(arg),fix,capacity)
        assert fix[capacity].offset==711, (which, "workspace boundary")
        assert observed==status, (which,status,observed)
        if status:
            assert data == before, (which,"input changed on denial")
        else:
            assert seen == set(range(IMPORTS))
            for offset, value in expected.items():
                target = c.addressof(image)+0x3000 if value is None else value
                assert st.unpack_from("<Q",data,offset)[0]==target, (which,offset,target)
        print(f"{which}: {observed}, {'input unchanged' if status else 'all slot values checked'}")


if __name__ == "__main__":
    main()
