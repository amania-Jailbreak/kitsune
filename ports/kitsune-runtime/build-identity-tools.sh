#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_DIRECTORY STAGED_RUNTIME_ROOTFS" >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$2" && pwd)
test -f "$root/usr/lib/libSystem.B.dylib"
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cp -R "$root" "$out/rootfs"
test ! -L "$out/rootfs/usr" && test ! -L "$out/rootfs/usr/bin"
mkdir -p "$out/obj" "$out/rootfs/usr/bin"
lib="$out/rootfs/usr/lib/libSystem.B.dylib"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
i=0
for name in id whoami groups printenv; do
    i=$((i+1))
    target="$out/rootfs/usr/bin/$name"
    test ! -e "$target" && test ! -L "$target"
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
        -DKITSUNE_TOOL="$i" -c "$here/src/kitsune_identity_tools.c" -o "$out/obj/$name.o"
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid \
        -no_adhoc_codesign -no_fixup_chains -e _main -o "$target" "$out/obj/$name.o" "$lib"
    chmod 755 "$target"
done
