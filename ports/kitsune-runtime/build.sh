#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 {io|thread-errno} NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
profile=$1
out=$2
case "$profile" in
    io)
        library=basic_io
        program=io_probe
        command_name=io-probe
        ;;
    thread-errno)
        library=thread_io
        program=thread_probe
        command_name=thread-errno
        ;;
    *)
        echo "unknown profile: $profile" >&2
        exit 2
        ;;
esac

# Start empty so a second payload cannot accidentally alter which image boots.
# Do not touch a pre-existing output tree.
mkdir -- "$out"
out=$(CDPATH= cd -- "$out" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
mkdir -p "$out"/obj "$out"/rootfs/usr/bin "$out"/rootfs/usr/lib "$out"/rootfs/usr/share/kitsune-runtime

python3 - "$src/spec/$profile.json" "$out/obj/abi.h" <<'PY'
import json
import re
import sys
from pathlib import Path

values = json.loads(Path(sys.argv[1]).read_text())["values"]
if not all(re.fullmatch(r"RT_[A-Z_]+", k) and type(v) is int for k, v in values.items()):
    raise SystemExit("invalid ABI constant")
Path(sys.argv[2]).write_text("".join(f"#define {k} {v}\n" for k, v in values.items()))
PY

cc() {
    if [ "$profile" = thread-errno ]; then
        set -- -mcpu=generic -march=armv8-a "$@"
    fi
    "$CLANG" --target=arm64-apple-macos11 -I"$out/obj" "$@"
}
cfile() {
    cc -O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables \
        -Wall -Wextra -Werror -c "$src/src/$1.c" -o "$out/obj/$1.o"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 \
        -no_uuid -no_adhoc_codesign -no_fixup_chains "$@"
}

cc -c "$src/src/start.s" -o "$out/obj/start.o"
set --
if [ "${KITSUNE_RUNTIME_LAZY:-0}" = 1 ]; then set -- -DKITSUNE_TARGET_IO_FLAGS; fi
cc "$@" -c "$src/src/$library.S" -o "$out/obj/io.o"
deferred=
tlv_object=
set --
case "${KITSUNE_RUNTIME_TLV:-0}" in
    0) ;;
    1) set -- -DKITSUNE_TLV_SINGLE
       cc -c "$src/src/tlv_entry.s" -o "$out/obj/tlv-entry.o"
       tlv_object="$out/obj/tlv-entry.o" ;;
    *) echo "KITSUNE_RUNTIME_TLV must be 0 or 1" >&2; exit 2 ;;
esac
case "${KITSUNE_RUNTIME_LAZY:-0}" in
    0) cc "$@" -O2 -ffreestanding -fno-builtin \
            -fno-stack-protector -fno-unwind-tables -Wall -Wextra -Werror \
            -c "$src/src/loader.c" -o "$out/obj/loader.o" ;;
    1)
        cc "$@" -DKITSUNE_DEFER_CLASSIC_FUNCTIONS -O2 -ffreestanding -fno-builtin \
            -fno-stack-protector -fno-unwind-tables -Wall -Wextra -Werror \
            -c "$src/src/loader.c" -o "$out/obj/loader.o"
        cc -c "$src/src/lazy_entry.s" -o "$out/obj/lazy-entry.o"
        deferred="$out/obj/lazy-entry.o"
        ;;
    *) echo "KITSUNE_RUNTIME_LAZY must be 0 or 1" >&2; exit 2 ;;
esac
cfile "$program"
set -- "$out/obj/$program.o"
if [ "$profile" = thread-errno ]; then
    cc -c "$src/src/thread_calls.S" -o "$out/obj/thread_calls.o"
    set -- "$@" "$out/obj/thread_calls.o"
fi
lib="$out/rootfs/usr/lib/libSystem.B.dylib"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$lib" "$out/obj/io.o"
ld -e _main -o "$out/rootfs/usr/bin/$command_name" "$@" "$lib"
set --
if [ -n "$deferred" ]; then set -- "$deferred"; fi
if [ -n "$tlv_object" ]; then set -- "$@" "$tlv_object"; fi
ld -pagezero_size 0 -e _start -o "$out/obj/loader.image" "$out/obj/start.o" "$out/obj/loader.o" "$@"
python3 "$src/make_dylinker.py" "$out/obj/loader.image" "$out/rootfs/usr/lib/dyld"
printf '%s' 'kitsune-io' > "$out/rootfs/usr/share/kitsune-runtime/fixture"
