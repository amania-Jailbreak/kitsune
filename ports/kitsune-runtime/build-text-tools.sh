#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Add utilities to a fresh copy of a rootfs that has the Kitsune ERE runtime.
set -eu
if [ "$#" != 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY STAGED_ZSH_ROOTFS" >&2
    exit 2
fi
base=$(CDPATH= cd -- "$2" && pwd)
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
test -f "$base/usr/lib/libSystem.B.dylib"
test -f "$base/usr/lib/dyld"
for name in grep cut tr; do
    test ! -e "$base/usr/bin/$name" && test ! -L "$base/usr/bin/$name" || {
        echo "existing utility would be replaced: /usr/bin/$name" >&2
        exit 1
    }
done
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cp -R "$base" "$out/rootfs"
mkdir -p "$out/obj" "$out/rootfs/usr/bin"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
for name in grep cut tr; do
    case "$name" in
        grep) selection=K_GREP ;;
        cut) selection=K_CUT ;;
        tr) selection=K_TR ;;
    esac
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
        "-D$selection" -c "$src/src/kitsune_text.c" -o "$out/obj/$name.o"
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid \
        -no_adhoc_codesign -no_fixup_chains -e _main \
        -o "$out/rootfs/usr/bin/$name" "$out/obj/$name.o" "$out/rootfs/usr/lib/libSystem.B.dylib"
done
