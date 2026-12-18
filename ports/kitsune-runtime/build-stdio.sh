#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY [wrong-eof|wrong-items|direct-data]" >&2
    exit 2
fi
case "${2:-normal}" in
    normal) libdefine=; probedefine= ;;
    wrong-eof) libdefine=-DKITSUNE_STDIO_WRONG_EOF; probedefine= ;;
    wrong-items) libdefine=-DKITSUNE_STDIO_WRONG_ITEMS; probedefine= ;;
    direct-data) libdefine=; probedefine=-DKITSUNE_STDIO_DIRECT_DATA ;;
    *) echo "unknown mode: $2" >&2; exit 2 ;;
esac
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$src/build.sh" io "$1"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
python3 - "$src/spec/stdio.json" "$out/obj/abi.h" <<'PY'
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
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -I"$out/obj" -O2 -ffreestanding -fno-builtin -fno-stack-protector \
        -fno-unwind-tables -Wall -Wextra -Werror "$@"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 \
        -no_uuid -no_adhoc_codesign -no_fixup_chains "$@"
}
if [ -n "$libdefine" ]; then set -- "$libdefine"; else set --; fi
cc "$@" -c "$src/src/stdio.c" -o "$out/obj/stdio.o"
if [ -n "$probedefine" ]; then set -- "$probedefine"; else set --; fi
cc "$@" -c "$src/src/stdio_probe.c" -o "$out/obj/stdio_probe.o"
lib="$out/rootfs/usr/lib/libSystem.B.dylib"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$lib" "$out/obj/io.o" "$out/obj/stdio.o"
rm "$out/rootfs/usr/bin/io-probe"
ld -e _main -o "$out/rootfs/usr/bin/stdio-probe" "$out/obj/stdio_probe.o" "$lib"
printf 'A\377B' > "$out/rootfs/usr/share/kitsune-runtime/stdio-input"
