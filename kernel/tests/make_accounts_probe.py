#!/usr/bin/env python3
"""Stage synthetic read-only guest account files and an original arm64 test."""
import os
from pathlib import Path
import subprocess
import sys

from make_rootfs_probe import remove_dylinker

out = Path(sys.argv[1]).absolute()
tree = out / "rootfs"
program = tree / "bin/accounts"
program.parent.mkdir(parents=True)
db = tree / "private/etc"
db.mkdir(parents=True)
(tree / "etc").symlink_to("private/etc")
repo = Path(__file__).resolve().parents[2]
runtime = repo / "ports/kitsune-runtime/src"
objs = []
for src in (Path(__file__).with_name("accounts_probe.c"),
            runtime / "zsh_passwd.c", runtime / "zsh_group.c"):
    obj = out / (src.stem + ".o")
    subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
                    "-mcpu=generic", "-march=armv8-a", "-O2", "-ffreestanding",
                    "-fno-builtin", "-fno-stack-protector",
                    "-c", src, "-o", obj], check=True)
    objs.append(obj)
subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
                "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
                "-no_fixup_chains", "-dead_strip", "-e", "_probe", "-o", program,
                *objs], check=True)
remove_dylinker(program)
program.chmod(0o755)
(db / "passwd").write_text(
    "# no secret hashes\nroot:*:0:0:root:/var/root:/bin/accounts\n"
    "malformed:*:77:77\ndeveloper:*:501:20:developer:/Users/developer:/bin/accounts\n"
    "developer:*:999:99:duplicate:/missing:/bin/unused\n", encoding="ascii")
(db / "group").write_bytes(
    b"# no secret hashes\nwheel:*:0:\nmalformed:*:77:alice,,bob\n"
    b"overflow:*:4294967296:alice\nnul:*:888:alice\x00junk\nlong:*:91:" + b"a"*1100 +
    b"\nstaff:*:20:developer,operator\noperators:*:77:operator\nlast:*:100:")
for dbfile in db.iterdir():
    dbfile.chmod(0o444)
