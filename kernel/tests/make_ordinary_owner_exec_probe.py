#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build and stage the original owner exec regression with the arm64 tools."""
import argparse
import os
from pathlib import Path
import struct
import subprocess

from make_rootfs_probe import remove_dylinker

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", type=Path)
parser.add_argument("--credentials", action="store_true",
                    help="verify a permanent non-root drop and read-only lock-file DAC")
args = parser.parse_args()
out = args.output.absolute()
bindir = out / "rootfs/usr/bin"
bindir.mkdir(parents=True)
(bindir.parent / "owner-data").write_bytes(b"ABC")
if args.credentials:
    etc = out / "rootfs/private/etc"
    etc.mkdir(parents=True)
    lock = etc / ".accounts.lock"
    lock.write_bytes(b"LOCKED-ACCOUNT-FIXTURE")
    lock.chmod(0o400)
source = Path(__file__).with_name("ordinary_owner_exec_probe.c")
for name, flags in (("owner-original", []), ("owner-replacement", ["-DREPLACEMENT"])):
    obj = out / (name + ".o")
    image = bindir / name
    subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
                    "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                    *flags, *(["-DKITSUNE_CHECK_CREDENTIALS"] if args.credentials else []),
                    "-c", source, "-o", obj], check=True)
    subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
                    "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
                    "-no_fixup_chains", "-e", "_probe", "-o", image, obj], check=True)
    remove_dylinker(image)
    image.chmod(0o755)
bad = bytearray((bindir / "owner-replacement").read_bytes())
ncmds, size = struct.unpack_from("<II", bad, 16)
at = 32
main = 0
for _ in range(ncmds):
    cmd, leng = struct.unpack_from("<II", bad, at)
    assert leng>=8 and at+leng<=32+size
    if cmd == 0x80000028:
        main += 1
        # The Mach-O remains parseable, but its entry is outside the image.
        struct.pack_into("<Q", bad, at+8, 0x4000000)
    at += leng
assert at==32+size and main==1
(bindir / "bad-entry").write_bytes(bad)
(bindir / "bad-entry").chmod(0o755)
