#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY STAGED_ZSH_ROOTFS" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$2" && pwd)
test -f "$root/usr/lib/libSystem.B.dylib"
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cp -R "$root" "$out/rootfs"
mkdir -p "$out/obj" "$out/rootfs/usr/bin" "$out/rootfs/libc-dir-fixture"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
"$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a -O2 -ffreestanding -fno-builtin     -fno-stack-protector -Wall -Wextra -Werror -c "$src/src/zsh_dirent_probe.c" -o "$out/obj/dir-stream-probe.o"
"$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign     -no_fixup_chains -e _main -o "$out/rootfs/usr/bin/dir-stream-probe"     "$out/obj/dir-stream-probe.o" "$out/rootfs/usr/lib/libSystem.B.dylib"
python3 - "$out/rootfs/libc-dir-fixture" <<'PY'
from pathlib import Path
import sys
target = Path(sys.argv[1])
for i in range(50):
    (target / f"file-{i:02d}").write_bytes(b"data\n")
(target / ("z" * 255)).write_bytes(b"long\n")
PY
