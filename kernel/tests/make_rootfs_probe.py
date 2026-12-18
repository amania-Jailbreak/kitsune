#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build original, synthetic root namespace/argv probe inputs without an SDK."""

import argparse
import os
import struct
import subprocess
from pathlib import Path


def remove_dylinker(path):
    # ld64 emits LC_LOAD_DYLINKER for a standalone MH_EXECUTE even without
    # any dependencies. Remove it for the static guest path, retaining LC_MAIN.
    data = bytearray(path.read_bytes())
    assert data[:4] == b"\xcf\xfa\xed\xfe"
    count, length = struct.unpack_from("<II", data, 16)
    cursor = 32
    kept = []
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", data, cursor)
        assert size >= 8 and cursor + size <= 32 + length
        if cmd != 0xE:
            kept.append(data[cursor:cursor + size])
        cursor += size
    assert cursor == 32 + length and len(kept) == count - 1
    assert any(struct.unpack_from("<I", cmd)[0] == 0x80000028 for cmd in kept)
    commands = b"".join(kept)
    data[32:32 + length] = commands.ljust(length, b"\0")
    struct.pack_into("<II", data, 16, len(kept), len(commands))
    path.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_output", type=Path)
    out = parser.parse_args().new_output.absolute()
    out.mkdir()
    src = Path(__file__).with_name("rootfs_probe.c")
    obj = out / "probe.o"
    executable = out / "synthetic-probe"
    subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
                    "-mcpu=generic", "-march=armv8-a", "-O2", "-ffreestanding",
                    "-fno-builtin", "-fno-stack-protector", "-c", src, "-o", obj], check=True)
    subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
                    "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
                    "-no_fixup_chains", "-e", "_probe", "-o", executable, obj], check=True)
    remove_dylinker(executable)
    outside = out / "host-sentinel"
    outside.write_bytes(b"KITSUNE_HOST_ONLY_STAGE_PROBE_CONTENT_y72sn9496q")
    for scenario in ("positive", "negative"):
        root = out / scenario
        for directory in ("bin", "empty", "private/etc", "private/tmp",
                          "private/var", "Volumes/Other"):
            (root / directory).mkdir(parents=True)
        # Only this test tree gives the synthetic image this path so the
        # exact future launch command can be tested without the real zsh.
        (root / "bin/zsh").write_bytes(executable.read_bytes())
        for directory, marker in (("etc", "ETC"), ("tmp", "TMP"), ("var", "VAR")):
            (root / "private" / directory / "marker").write_text(marker, encoding="ascii")
        for alias, target in {
            "etc": "private/etc" if scenario == "positive" else "private/var",
            "tmp": "/private/tmp", "var": "private/var", "dangling": "absent-target",
            "cycle-a": "cycle-b", "cycle-b": "cycle-a", "host-only": outside,
        }.items():
            (root / alias).symlink_to(target)


if __name__ == "__main__":
    main()
