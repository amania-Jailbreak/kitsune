#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
mkdir -p "$out"/obj "$out"/rootfs/usr/bin "$out"/rootfs/usr/lib
printf '%s\n' '#define RT_SYS_MPROTECT 74' > "$out/obj/abi.h"
cc() {
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables \
        -I"$out/obj" -Wall -Wextra -Werror "$@"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign "$@"
}
cc -c "$src/src/start.s" -o "$out/obj/start.o"
cc -DKITSUNE_CHAINS -c "$src/src/loader.c" -o "$out/obj/loader.o"
cc -c "$src/src/chained.c" -o "$out/obj/chained.o"
cc -c "$src/src/chain_pac.s" -o "$out/obj/chain_pac.o"
cc -DLEAF_VALUE=17 -c "$src/src/chain_leaf.c" -o "$out/obj/left.o"
cc -DLEAF_VALUE=25 -c "$src/src/chain_leaf.c" -o "$out/obj/right.o"
cc -c "$src/src/chain_probe.c" -o "$out/obj/probe.o"
cc -c "$src/src/chain_call.s" -o "$out/obj/call.o"
lib="$out/rootfs/usr/lib"
ld -dylib -no_fixup_chains -install_name /usr/lib/libChainLeft.dylib -o "$lib/libChainLeft.dylib" "$out/obj/left.o"
ld -dylib -no_fixup_chains -install_name /usr/lib/libChainRight.dylib -o "$lib/libChainRight.dylib" "$out/obj/right.o"
ld -no_fixup_chains -pagezero_size 0 -e _start -o "$out/obj/dyld.image" "$out/obj/start.o" "$out/obj/loader.o" "$out/obj/chained.o" "$out/obj/chain_pac.o"
python3 "$src/make_dylinker.py" "$out/obj/dyld.image" "$lib/dyld"
ld -fixup_chains -e _main -o "$out/rootfs/usr/bin/chain-probe" "$out/obj/probe.o" "$out/obj/call.o" "$lib/libChainLeft.dylib" "$lib/libChainRight.dylib"
python3 "$src/make_chain_variants.py" "$out/rootfs/usr/bin/chain-probe" "$out/variants"
