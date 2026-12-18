#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generate independent static Mach-O parent/child for the multi-child scheduler checks."""

import argparse
import os
import subprocess
from pathlib import Path

from make_rootfs_probe import remove_dylinker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_output", type=Path)
    parser.add_argument("--capacity-control", action="store_true")
    args = parser.parse_args()
    output = args.new_output.absolute()
    output.mkdir()
    root = output / "rootfs"
    (root / "sbin").mkdir(parents=True)
    (root / "usr/libexec").mkdir(parents=True)
    cc = [os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
          "-mcpu=generic", "-march=armv8-a"]
    ld = [os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
          "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
          "-no_fixup_chains", "-e", "_probe"]
    marker = output / "marker.o"
    subprocess.run([*cc, "-c", Path(__file__).with_name("multi_child_marker.s"),
                    "-o", marker], check=True)
    parent_flags = ("-DCAPACITY_CONTROL",) if args.capacity_control else ()
    modes = (("parent", parent_flags, "sbin/launchd"),
             ("child", ("-DCHILD",), "usr/libexec/kitsune-multi-child"))
    for name, flags, path in modes:
        obj = output / f"{name}.o"
        subprocess.run([*cc, "-O2", "-ffreestanding", "-fno-builtin",
                        "-fno-stack-protector", *flags, "-c",
                        Path(__file__).with_name("multi_child_probe.c"), "-o", obj],
                       check=True)
        image = root / path
        subprocess.run([*ld, "-o", image, obj, marker], check=True)
        remove_dylinker(image)


if __name__ == "__main__":
    main()
