#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY STAGED_ROOTFS" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
base=$(CDPATH= cd -- "$2" && pwd)
test -f "$base/usr/lib/libSystem.B.dylib"
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cp -R "$base" "$out/rootfs"
mkdir -p "$out/obj" "$out/rootfs/usr/bin"
for tool in ps kill; do
    test ! -e "$out/rootfs/usr/bin/$tool" && test ! -L "$out/rootfs/usr/bin/$tool"
    case "$tool" in ps) define=KITSUNE_PS;; kill) define=KITSUNE_KILL;; esac
    "${CLANG:-clang}" --target=arm64-apple-macos11 -march=armv8-a -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror "-D$define" -c "$src/src/kitsune_process_tools.c" -o "$out/obj/$tool.o"
    "${LD64:-ld64.lld}" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign -no_fixup_chains -e _main -o "$out/rootfs/usr/bin/$tool" "$out/obj/$tool.o" "$out/rootfs/usr/lib/libSystem.B.dylib"
done
