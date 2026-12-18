#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build the original tmpfs EL0 fixture and the feature-off control."""
import os
from pathlib import Path
import subprocess
import sys
from make_rootfs_probe import remove_dylinker

out = Path(sys.argv[1]).absolute()
root = out / "rootfs"
(root / "bin").mkdir(parents=True)
(root / "private/tmp").mkdir(parents=True)
(root / "tmp").symlink_to("private/tmp")
(root / "private/tmp/old").write_bytes(b"original-stage-data")
for name, options in (("tmpfs-probe", []), ("tmpfs-off-probe", ["-DTMPFS_OFF_TEST"])):
    obj, exe = out / (name+".o"), root / "bin" / name
    subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
                    "-mcpu=generic", "-march=armv8-a", "-O2", "-ffreestanding",
                    "-fno-builtin", "-fno-stack-protector", "-Wall", "-Wextra",
                    "-Werror", *options, "-c",
                    Path(__file__).with_name("tmpfs_probe.c"), "-o", obj], check=True)
    subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
                    "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
                    "-no_fixup_chains", "-e", "_probe", "-o", exe, obj], check=True)
    remove_dylinker(exe)
    exe.chmod(0o755)
