#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
[ "$#" = 1 ] || { echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir "$1"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
cc() { "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a -O2 -ffreestanding -fno-builtin -fno-stack-protector -I"$out" -Wall -Wextra -Werror "$@"; }
ld() { "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign -no_fixup_chains "$@"; }
mkdir -p "$out/rootfs/usr/bin" "$out/rootfs/usr/lib"
printf '#define RT_SYS_MPROTECT 74\n' >"$out/abi.h"
cc -DKITSUNE_TLV_SINGLE -c "$src/src/loader.c" -o "$out/loader.o"
cc -c "$src/src/start.s" -o "$out/start.o"
cc -c "$src/src/tlv_entry.s" -o "$out/tlv-entry.o"
ld -pagezero_size 0 -e _start -o "$out/dyld.image" "$out/start.o" "$out/loader.o" "$out/tlv-entry.o"
python3 "$src/make_dylinker.py" "$out/dyld.image" "$out/rootfs/usr/lib/dyld"
# ABI-only placeholder for linker symbol discovery; never staged or run.
printf '%s\n' 'void *_tlv_bootstrap(void *d) { (void)d; __builtin_trap(); }' >"$out/link.c"
cc -c "$out/link.c" -o "$out/link.o"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$out/link.dylib" "$out/link.o"
printf '%s\n' 'int fixture_anchor(void) { return 13; }' >"$out/leaf.c"
cc -c "$out/leaf.c" -o "$out/leaf.o"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$out/rootfs/usr/lib/libSystem.B.dylib" "$out/leaf.o"
cc -c "$src/src/tlv_probe.c" -o "$out/probe.o"
ld -e _main -o "$out/rootfs/usr/bin/tlv-proof" "$out/probe.o" "$out/link.dylib"
