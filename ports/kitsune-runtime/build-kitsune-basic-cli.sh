#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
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
add() {
    name=$1
    where=$2
    component=$3
    define=$4
    entry=$5
    dst="$out/rootfs/$where/$name"
    test ! -e "$dst" && test ! -L "$dst"
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
        "-D$define" -c "$src/src/$component.c" -o "$out/obj/$name.o"
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid \
        -no_adhoc_codesign -no_fixup_chains -e "$entry" -o "$dst" \
        "$out/obj/$name.o" "$out/rootfs/usr/lib/libSystem.B.dylib"
}
add pwd bin kitsune_path_cmd PATH_CMD=1 _kitsune_path
add basename usr/bin kitsune_path_cmd PATH_CMD=2 _kitsune_path
add dirname usr/bin kitsune_path_cmd PATH_CMD=3 _kitsune_path
add sort usr/bin kitsune_lines LINES_CMD=1 _kitsune_lines
add uniq usr/bin kitsune_lines LINES_CMD=2 _kitsune_lines
add which usr/bin kitsune_path_cmd PATH_CMD=4 _kitsune_path
add readlink usr/bin kitsune_path_cmd PATH_CMD=5 _kitsune_path
add realpath usr/bin kitsune_path_cmd PATH_CMD=6 _kitsune_path
