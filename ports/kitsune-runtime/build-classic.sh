#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY [missing-right]" >&2
    exit 2
fi
case "${2:-normal}" in normal|missing-right) mode=${2:-normal} ;; *) exit 2;; esac
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$src/build.sh" io "$1"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
cc() { "$CLANG" --target=arm64-apple-macos11 -O2 -ffreestanding -fno-builtin \
                -fno-stack-protector -Wall -Wextra -Werror "$@"; }
ld() { "$LD64" -arch arm64 -platform_version macos 11.0 11.0 \
                -no_uuid -no_adhoc_codesign -no_fixup_chains "$@"; }
# Link-only ABI declaration. Never put this binder in the guest root.
cat > "$out/obj/classic-lib.c" <<'SRC'
int classic_left(void) { return 13; }
#ifndef OMIT_RIGHT
int classic_right(void) { return 31; }
#endif
#ifdef LINK_ONLY
void classic_link_binder(void) __asm__("dyld_stub_binder");
void classic_link_binder(void) { __builtin_trap(); }
#endif
SRC
cc -DLINK_ONLY -c "$out/obj/classic-lib.c" -o "$out/obj/classic-link.o"
cc -c "$src/src/classic_probe.c" -o "$out/obj/classic-probe.o"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$out/obj/classic-link.dylib" "$out/obj/classic-link.o"
ld -e _main -o "$out/rootfs/usr/bin/classic-probe" "$out/obj/classic-probe.o" "$out/obj/classic-link.dylib"
if [ "$mode" = missing-right ]; then set -- -DOMIT_RIGHT; else set --; fi
cc "$@" -c "$out/obj/classic-lib.c" -o "$out/obj/classic-lib.o"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$out/rootfs/usr/lib/libSystem.B.dylib" "$out/obj/classic-lib.o"
rm "$out/rootfs/usr/bin/io-probe"
# Refuse to claim classic coverage if the toolchain changes its default.
python3 - "$out/rootfs/usr/bin/classic-probe" <<'PY'
import struct
import sys
from pathlib import Path
d = Path(sys.argv[1]).read_bytes()
off = 32
for _ in range(struct.unpack_from('<I', d, 16)[0]):
    tag, size = struct.unpack_from('<II', d, off)
    if tag in (0x22, 0x80000022) and size == 48:
        fields = struct.unpack_from('<12I', d, off)
        if fields[3] and fields[5] and fields[9] and not fields[7]:
            break
    off += size
else:
    raise SystemExit("expected classic rebase, eager bind, and lazy bind streams")
PY
