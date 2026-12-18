#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY [no-env-startup]" >&2
    exit 2
fi
case "${2:-normal}" in
    normal) special= ;;
    no-env-startup) special=-DKITSUNE_NO_ENV_STARTUP ;;
    *) echo "unknown fixture mode: $2" >&2; exit 2 ;;
esac
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$src/build-libc.sh" "$1"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
python3 - "$src/spec/libc-core.json" "$src/spec/stdio.json" "$out/obj/abi.h" <<'PY2'
import json
import re
import sys
from pathlib import Path
values = {}
for file in sys.argv[1:3]:
    for key, value in json.loads(Path(file).read_text())["values"].items():
        if not re.fullmatch(r"RT_[A-Z_]+", key) or type(value) is not int:
            raise SystemExit("invalid ABI entry")
        if key in values and values[key] != value:
            raise SystemExit(f"conflicting ABI value: {key}")
        values[key] = value
Path(sys.argv[3]).write_text("".join(f"#define {k} {v}\n" for k, v in values.items()))
PY2
cc() {
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -I"$out/obj" -O2 -ffreestanding -fno-builtin -fno-stack-protector \
        -fno-unwind-tables -Wall -Wextra -Werror "$@"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 \
        -no_uuid -no_adhoc_codesign -no_fixup_chains "$@"
}
if [ -n "$special" ]; then set -- "$special"; else set --; fi
cc -c "$src/src/libc_terminal.c" -o "$out/obj/startup_terminal.o"
cc -c "$src/src/stdio.c" -o "$out/obj/startup_stdio.o"
case "${KITSUNE_RUNTIME_SSP:-0}" in
    0) ;;
    1) cc -c "$src/src/stack_protector.c" -o "$out/obj/stack-protector.o"
       set -- "$@" -DKITSUNE_RUNTIME_SSP ;;
    *) echo 'KITSUNE_RUNTIME_SSP must be 0 or 1' >&2; exit 2 ;;
esac
cc "$@" -DKITSUNE_STDIO_AUTO_ATTACH -c "$src/src/libc_startup.c" -o "$out/obj/startup.o"
cc -c "$src/src/libc_startup_probe.c" -o "$out/obj/startup_probe.o"
set --
if [ "${KITSUNE_RUNTIME_SSP:-0}" = 1 ]; then set -- "$out/obj/stack-protector.o"; fi
lib="$out/rootfs/usr/lib/libSystem.B.dylib"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$lib" \
    "$out/obj/io.o" "$out/obj/libc_core.o" "$out/obj/startup.o" "$out/obj/startup_stdio.o" "$out/obj/startup_terminal.o" "$@"
rm "$out/rootfs/usr/bin/libc-core-probe"
ld -e _main -o "$out/rootfs/usr/bin/libc-startup-probe" "$out/obj/startup_probe.o" "$lib"
