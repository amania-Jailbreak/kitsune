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
sh "$src/build-chains.sh" "$out/runtime"
mkdir -p "$out/obj" "$out/rootfs/usr/bin" "$out/rootfs/usr/lib" "$out/variants"
cp "$out/runtime/rootfs/usr/lib/dyld" "$out/rootfs/usr/lib/dyld"
python3 "$src/make_scale_sources.py" "$out/obj"
cc() {
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a -O2 \
        -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables -Werror "$@"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign "$@"
}
lib="$out/rootfs/usr/lib"
for i in 0 1 2 3; do
    cc -c "$out/obj/scale_leaf_$i.c" -o "$out/obj/scale_leaf_$i.o"
    ld -dylib -no_fixup_chains -install_name "/usr/lib/libScale$i.dylib" \
      -o "$lib/libScale$i.dylib" "$out/obj/scale_leaf_$i.o"
done
cc -c "$out/obj/scale_slots.s" -o "$out/obj/slots.o"
cc -c "$src/src/chain_scale_probe.c" -o "$out/obj/probe.o"
cc -c "$src/src/auth_chain_consumer.s" -o "$out/obj/auth.o"
cc -c "$src/src/chain_call.s" -o "$out/obj/call.o"
ld -fixup_chains -e _main -o "$out/obj/scale-template" \
  "$out/obj/probe.o" "$out/obj/slots.o" "$out/obj/auth.o" "$out/obj/call.o" \
  "$lib/libScale0.dylib" "$lib/libScale1.dylib" "$lib/libScale2.dylib" "$lib/libScale3.dylib"
python3 "$src/make_scale_chains.py" "$out/obj/scale-template" "$out/variants"
cp "$out/variants/good" "$out/rootfs/usr/bin/scale-probe"
