#!/usr/bin/env python3
"""Build the wholly original static Mach-O entropy test."""
import os
import subprocess
import sys
from pathlib import Path
from make_rootfs_probe import remove_dylinker

out = Path(sys.argv[1]).absolute()
out.mkdir()
obj = out / "dhcp.o"
guest = out / "rootfs" / "sbin" / "launchd"
guest.parent.mkdir(parents=True)
subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11", "-march=armv8-a",
                "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-c", Path(__file__).with_name("dhcp_guest.c"), "-o", obj], check=True)
subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version", "macos",
                "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign", "-no_fixup_chains",
                "-e", "_probe", "-o", guest, obj], check=True)
remove_dylinker(guest)
