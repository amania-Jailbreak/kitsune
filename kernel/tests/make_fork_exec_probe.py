#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build independently written static fixtures for fork, exec and signal."""

import argparse
import os
import struct
import subprocess
from pathlib import Path

from make_rootfs_probe import remove_dylinker


def invalidate_entry(source, destination):
    data = bytearray(source.read_bytes())
    ncmds = struct.unpack_from("<I", data, 16)[0]
    offset = 32
    for _ in range(ncmds):
        command, size = struct.unpack_from("<II", data, offset)
        if command == 0x80000028:  # LC_MAIN
            # Leave mapped segments and the image header intact. The entry
            # points at a guest virtual address outside those segments.
            struct.pack_into("<Q", data, offset + 8, 0x20000000)
            destination.write_bytes(data)
            destination.chmod(source.stat().st_mode & 0o777)
            return
        offset += size
    raise ValueError("fixture has no LC_MAIN")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_output", type=Path)
    parser.add_argument("--rollback-control", action="store_true")
    args = parser.parse_args()
    out = args.new_output.absolute()
    out.mkdir()
    root = out / "rootfs"
    (root / "sbin").mkdir(parents=True)
    (root / "usr/libexec").mkdir(parents=True)
    cc = [os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
          "-mcpu=generic", "-march=armv8-a"]
    ld = [os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
          "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
          "-no_fixup_chains", "-e", "_probe"]
    modes = (("parent", (), "sbin/launchd"),
             ("replacement", ("-DREPLACEMENT",), "usr/libexec/kitsune-exec-replacement"))
    for name, flags, path in modes:
        obj = out / f"{name}.o"
        marker = out / f"{name}-marker.o"
        subprocess.run([*cc, *flags, "-c", Path(__file__).with_name("fork_exec_marker.S"),
                        "-o", marker], check=True)
        checks = ("-DCHECK_ROLLBACK",) if args.rollback_control and name == "parent" else ()
        subprocess.run([*cc, "-O2", "-ffreestanding", "-fno-builtin",
                        "-fno-stack-protector", *flags, *checks, "-c",
                        Path(__file__).with_name("fork_exec_probe.c"), "-o", obj],
                       check=True)
        image = root / path
        subprocess.run([*ld, "-o", image, obj, marker], check=True)
        remove_dylinker(image)
    if args.rollback_control:
        invalidate_entry(root / "usr/libexec/kitsune-exec-replacement",
                         root / "usr/libexec/kitsune-exec-invalid-entry")


if __name__ == "__main__":
    main()
