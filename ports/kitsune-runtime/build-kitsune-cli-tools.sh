#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY STAGED_ZSH_ROOTFS" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
base=$(CDPATH= cd -- "$2" && pwd)
test -f "$base/usr/lib/libSystem.B.dylib"
test -f "$base/bin/zsh"
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cp -R "$base" "$out/rootfs"
mkdir -p "$out/obj" "$out/rootfs/usr/bin"
test ! -e "$out/rootfs/bin/ls" && test ! -L "$out/rootfs/bin/ls"
test ! -e "$out/rootfs/usr/bin/uname" && test ! -L "$out/rootfs/usr/bin/uname"
test ! -e "$out/rootfs/usr/bin/wc" && test ! -L "$out/rootfs/usr/bin/wc"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
cc() {
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror "$@"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid \
        -no_adhoc_codesign -no_fixup_chains "$@"
}
cc -c "$src/src/kitsune_uname.c" -o "$out/obj/uname.o"
ld -e _main -o "$out/rootfs/usr/bin/uname" "$out/obj/uname.o" "$out/rootfs/usr/lib/libSystem.B.dylib"
cc -c "$src/src/kitsune_ls.c" -o "$out/obj/ls.o"
ld -e _kitsune_ls -o "$out/rootfs/bin/ls" "$out/obj/ls.o"
cc -c "$src/src/kitsune_wc.c" -o "$out/obj/wc.o"
ld -e _kitsune_wc -o "$out/rootfs/usr/bin/wc" "$out/obj/wc.o"
python3 -B - "$src/../../kernel/tests" "$out/rootfs/bin/ls" "$out/rootfs/usr/bin/wc" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from make_rootfs_probe import remove_dylinker
for image in sys.argv[2:]:
    remove_dylinker(Path(image))
PY
