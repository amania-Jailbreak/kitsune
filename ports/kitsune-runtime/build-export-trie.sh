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
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a -O2 \
        -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables \
        -Wall -Wextra -Werror "$@"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign "$@"
}
cc -c "$src/src/trie_leaf.c" -o "$out/obj/trie_leaf.o"
cc -c "$src/src/trie_probe.c" -o "$out/obj/trie_probe.o"
ld -dylib -no_fixup_chains -install_name /usr/lib/libTrie.dylib -o "$out/obj/libTrie.original.dylib" "$out/obj/trie_leaf.o"
ld -fixup_chains -e _main -o "$out/rootfs/usr/bin/trie-probe" \
    "$out/obj/trie_probe.o" "$out/obj/call.o" "$out/obj/libTrie.original.dylib"
python3 "$src/make_export_trie_variants.py" "$out/obj/libTrie.original.dylib" "$out/variants"
cp "$out/variants/trie-modern-stripped" "$out/rootfs/usr/lib/libTrie.dylib"
