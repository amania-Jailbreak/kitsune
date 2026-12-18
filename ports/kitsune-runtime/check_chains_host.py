#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Run the exact freestanding chain decoder against generated Mach-O bytes."""
import ctypes as c
import struct as st
import sys
from pathlib import Path

u64, i64, u8 = c.c_ulong, c.c_long, c.c_ubyte
Resolve = c.CFUNCTYPE(u64, c.c_void_p, c.c_uint, c.POINTER(u8), u64, i64)


class Segment(c.Structure):
    _fields_ = [("offset", u64), ("file_size", u64), ("size", u64), ("prot", c.c_uint)]


class Fix(c.Structure):
    _fields_ = [("offset", u64), ("value", u64)]


class Input(c.Structure):
    _fields_ = [("blob", c.POINTER(u8)), ("length", u64), ("base", c.POINTER(u8)),
                ("preferred_base", u64), ("segments", c.POINTER(Segment)),
                ("segment_count", c.c_uint), ("libraries", c.c_uint),
                ("opaque", c.c_void_p), ("resolve", Resolve), ("sign", c.c_void_p), ("key_mask", c.c_uint)]


def build(data):
    count = st.unpack_from("<I", data, 16)[0]
    off = 32
    segs, chain = [], None
    for _ in range(count):
        cmd, size = st.unpack_from("<II", data, off)
        if cmd == 0x19:
            name, vm, mem, fp, fs, _, prot = st.unpack_from("<16sQQQQII", data, off + 8)
            segs.append((vm, mem, fp, fs, prot))
            if name.rstrip(b"\0") == b"__TEXT":
                preferred = vm
        elif cmd == 0x80000034:
            chain = st.unpack_from("<II", data, off+8)
        off += size
    assert chain is not None
    image = bytearray(max(vm-preferred+mem for vm, mem, _, _, prot in segs if prot))
    bounds = []
    for vm, mem, fp, fs, prot in segs:
        if prot:
            image[vm-preferred:vm-preferred+fs] = data[fp:fp+fs]
            bounds.append(Segment(vm-preferred, fs, mem, prot))
        else:
            bounds.append(Segment())
    fp, size = chain
    return image, (Segment * len(bounds))(*bounds), data[fp:fp+size], preferred


def main():
    lib = c.CDLL(str(Path(sys.argv[1]).resolve()))
    lib.chain_apply.argtypes = [c.POINTER(Input), c.POINTER(Fix), c.c_uint]
    lib.chain_apply.restype = c.c_int
    fixture = Path(sys.argv[2])
    files = [(fixture/"rootfs/usr/bin/chain-probe", 0)]
    files += [(fixture/"variants"/case, status) for case, status in
              [("64-offset", 0), ("userland", 0), ("userland24", 0),
               ("malformed-page", 1), ("malformed-ordinal", 1), ("auth-rejected", 2)]]
    for path, expected in files:
        observed = []
        @Resolve
        def resolve(_, ordinal, name, size, addend):
            pair = (ordinal, c.string_at(name, size), addend)
            observed.append(pair)
            return {(1, b"_pick_left", 0): 0x10100,
                    (2, b"_pick_right_only", 0): 0x20200}.get(pair, 0)
        image, segments, blob, preferred = build(path.read_bytes())
        copy = bytes(image)
        base = (u8 * len(image)).from_buffer(image)
        encoded = (u8 * len(blob)).from_buffer_copy(blob)
        args = Input(encoded, len(blob), base, preferred, segments, len(segments), 2, None, resolve, None, 0)
        workspace = (Fix * 2048)()
        restored = lib.chain_apply(c.byref(args), workspace, len(workspace))
        assert restored == expected, (path.name, expected, restored, observed)
        if restored:
            assert image == copy, path.name + ": rejection modified pointer slots"
        else:
            assert set(observed) == {(1, b"_pick_left", 0), (2, b"_pick_right_only", 0)}, observed
            assert st.pack("<Q", 0x10100) in image and st.pack("<Q", 0x20200) in image
            # Guest fixture executes both imports and compares its rebased
            # pointer. Independently verify a committed local pointer here.
            assert any(c.addressof(base) <= st.unpack_from("<Q", image, i)[0]
                       < c.addressof(base)+len(image)
                       for i in range(0, len(image)-7, 8))
        print(f"{path.name}: expected {expected}, observed {restored}; "
              f"{'committed' if not restored else 'unchanged on rejection'}")


if __name__ == "__main__":
    main()
