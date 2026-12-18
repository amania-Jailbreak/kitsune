#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Add a standalone test Mach-O to the deterministic 128-block HFS root seed."""
import argparse
import os
import struct
import subprocess
from pathlib import Path

from make_rootfs_probe import remove_dylinker

SECTOR = 512
NEW_FILE = "z-probe"
CNID = 17
FIRST = 32


def be16(buf, off, val):
    struct.pack_into(">H", buf, off, val)


def be32(buf, off, val):
    struct.pack_into(">I", buf, off, val)


def record(parent, name, value):
    name_bytes = name.encode("utf-16be")
    return struct.pack(">HIH", 6 + len(name_bytes), parent, len(name)) + name_bytes + value


def file_record(payload, mode):
    data = bytearray(248)
    be16(data, 0, 2)
    be16(data, 2, 2)
    be32(data, 8, CNID)
    be16(data, 42, mode)
    struct.pack_into(">QIIII", data, 88, len(payload), 0, blocks(payload), FIRST, blocks(payload))
    return record(2, NEW_FILE, data)


def blocks(data):
    return (len(data) + SECTOR - 1) // SECTOR


def new_volume(seed, payload, mode):
    b = bytearray(seed)
    leaf = memoryview(b)[12 * SECTOR:20 * SECTOR]
    if len(b) != 128 * SECTOR or b[1024:1028] != b"H+\0\4" or leaf[8:12] != b"\xff\1\0\4":
        raise ValueError("expected the original frozen Kitsune ASCII root fixture")
    if not payload or FIRST + blocks(payload) > 126:
        raise ValueError("test program must fit before the alternate header")
    offsets = [struct.unpack_from(">H", leaf, len(leaf) - 2 * (i + 1))[0] for i in range(5)]
    if offsets != sorted(offsets) or offsets[0] != 14:
        raise ValueError("unexpected seed catalog layout")
    root, root_thread, sentinel, sentinel_thread = [
        bytearray(leaf[a:z]) for a, z in zip(offsets, offsets[1:])
    ]
    if "sentinel.txt".encode("utf-16be") not in sentinel:
        raise ValueError("wrong sentinel seed")
    # Root folder valence, then new file and thread in increasing catalog key order.
    be32(root, 2 + struct.unpack_from(">H", root)[0] + 4, 2)
    name = NEW_FILE.encode("utf-16be")
    new_thread = record(CNID, "", struct.pack(">HHIH", 4, 0, 2, len(NEW_FILE)) + name)
    rows = [root, root_thread, sentinel, file_record(payload, mode), sentinel_thread, new_thread]
    leaf[:] = bytes(len(leaf))
    leaf[8] = 255
    leaf[9] = 1
    be16(leaf, 10, len(rows))
    off = 14
    for i, row in enumerate(rows):
        be16(leaf, len(leaf) - 2 * (i + 1), off)
        leaf[off:off + len(row)] = row
        off += len(row)
    be16(leaf, len(leaf) - 2 * (len(rows) + 1), off)
    be32(b, 4 * SECTOR + 14 + 6, len(rows))
    for hdr in (2 * SECTOR, 126 * SECTOR):
        be32(b, hdr + 32, 2)
        free = struct.unpack_from(">I", b, hdr + 48)[0]
        be32(b, hdr + 48, free - blocks(payload))
        be32(b, hdr + 64, CNID + 1)
    for block in range(FIRST, FIRST + blocks(payload)):
        byte, bit = 3 * SECTOR + block // 8, 0x80 >> (block % 8)
        if b[byte] & bit:
            raise ValueError("seed already owns a target data block")
        b[byte] |= bit
    b[FIRST * SECTOR:FIRST * SECTOR + len(payload)] = payload
    return b


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("ascii_seed", type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    obj, executable = out / "probe.o", out / "probe.macho"
    subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
                    "-mcpu=generic", "-march=armv8-a", "-O2", "-ffreestanding", "-fno-builtin",
                    "-fno-stack-protector", "-c", Path(__file__).with_name("hfs_el0_probe.c"),
                    "-o", obj], check=True)
    subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version", "macos",
                    "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign", "-no_fixup_chains",
                    "-e", "_probe", "-o", executable, obj], check=True)
    dynamic = executable.read_bytes()
    remove_dylinker(executable)
    payload = executable.read_bytes()
    seed = args.ascii_seed.read_bytes()
    invalid = bytearray(payload)
    offset = 32
    for _ in range(struct.unpack_from("<I", invalid, 16)[0]):
        cmd, size = struct.unpack_from("<II", invalid, offset)
        if cmd == 0x80000028:
            struct.pack_into("<Q", invalid, offset + 8, 0x4000)
            break
        offset += size
    else:
        raise ValueError("fixture lacks LC_MAIN")
    images = (
        ("runnable", payload, 0o100755),
        ("no-execute", payload, 0o100644),
        ("wrong-format", bytes(4) + payload[4:], 0o100755),
        ("dynamic", dynamic, 0o100755),
        ("bad-entry", invalid, 0o100755),
    )
    for name, image, mode in images:
        (out / (name + ".hfsplus")).write_bytes(new_volume(seed, image, mode))
    (out / "missing.hfsplus").write_bytes(seed)


if __name__ == "__main__":
    main()
