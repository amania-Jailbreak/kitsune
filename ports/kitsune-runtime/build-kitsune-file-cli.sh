#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Stage only when testing a guest VFS profile; this does not make its root writable.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY STAGED_KITSUNE_ROOTFS" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
base=$(CDPATH= cd -- "$2" && pwd)
test -f "$base/usr/lib/libSystem.B.dylib"
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cp -R "$base" "$out/rootfs"
mkdir -p "$out/obj" "$out/rootfs/bin" "$out/rootfs/usr/bin"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
i=0
for name in mkdir rmdir rm mv cp touch chmod; do
    i=$((i+1))
    case "$name" in touch) where=usr/bin;; *) where=bin;; esac
    dst="$out/rootfs/$where/$name"
    test ! -e "$dst" && test ! -L "$dst"
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
        "-DFILE_CMD=$i" -c "$src/src/kitsune_file_cmd.c" -o "$out/obj/$name.o"
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid \
        -no_adhoc_codesign -no_fixup_chains -e _kitsune_file -o "$dst" "$out/obj/$name.o"
done
python3 -B - "$src/../../kernel/tests" "$out/rootfs" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from make_rootfs_probe import remove_dylinker
r=Path(sys.argv[2])
for name in ("mkdir","rmdir","rm","mv","cp","touch","chmod"):
    remove_dylinker(r/("usr/bin" if name=="touch" else "bin")/name)
PY
