#!/usr/bin/env python3
"""Build a locally authored cross-CPU credentials fixture without an SDK."""
import os
from pathlib import Path
import subprocess
import sys

from make_rootfs_probe import remove_dylinker

output = Path(sys.argv[1]).absolute()
tree = output / "rootfs"
program = tree / "bin/cred"
program.parent.mkdir(parents=True)
(tree / "etc/kitsune").mkdir(parents=True)
obj = output / "cred.o"
subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
                "-mcpu=generic", "-march=armv8-a", "-O2", "-ffreestanding",
                "-fno-builtin", "-fno-stack-protector", "-c",
                Path(__file__).with_name("credentials_probe.c"), "-o", obj], check=True)
subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
               "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
               "-no_fixup_chains", "-e", "_probe", "-o", program, obj], check=True)
remove_dylinker(program)
program.chmod(0o755)
for name, mode in [("owner-exec", 0o700), ("no-exec", 0o644)]:
    node = program.with_name(name)
    node.write_bytes(program.read_bytes())
    node.chmod(mode)
for name, mode in [("root-only", 0o400), ("group-read", 0o440),
                   ("other-read", 0o404), ("all-read", 0o444)]:
    node = tree / "etc/kitsune" / name
    node.write_text(name, encoding="ascii")
    node.chmod(mode)
