#!/usr/bin/env python3
"""Build the original DNS CLI and PID1 fixture."""
import os
import subprocess
import sys
from pathlib import Path
from make_rootfs_probe import remove_dylinker

root = Path(sys.argv[1]).absolute()
root.mkdir()
for fixture, path in ((True, "sbin/launchd"), (False, "usr/bin/kitsune-dns")):
    obj = root / (path.split("/")[-1] + ".o")
    src = Path(__file__).resolve().parents[2] / "ports/kitsune-runtime/src/kitsune_dns.c"
    cmd = [os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11", "-march=armv8-a",
           "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector"]
    subprocess.run(cmd + (["-DDNS_BOOT"] if fixture else []) + ["-c", src, "-o", obj], check=True)
    elf = root / "rootfs" / path
    elf.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version", "macos",
                    "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign", "-no_fixup_chains",
                    "-e", "_probe", "-o", elf, obj], check=True)
    remove_dylinker(elf)
