#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=$1
sh "$src/build-chains.sh" "$out"
out=$(CDPATH= cd -- "$out" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
cc() {
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables \
        -Wall -Wextra -Werror "$@"
}
cc -c "$src/src/auth_chain_probe.c" -o "$out/obj/auth_probe.o"
cc -c "$src/src/auth_chain_consumer.s" -o "$out/obj/auth_consumer.o"
lib="$out/rootfs/usr/lib"
"$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign \
    -fixup_chains -e _main -o "$out/obj/unsigned-auth-template" \
    "$out/obj/auth_probe.o" "$out/obj/auth_consumer.o" "$out/obj/call.o" \
    "$lib/libChainLeft.dylib" "$lib/libChainRight.dylib"
python3 "$src/make_auth_chain_variants.py" "$out/obj/unsigned-auth-template" "$out/variants"
cp "$out/variants/auth-userland24" "$out/rootfs/usr/bin/auth-chain-probe"
