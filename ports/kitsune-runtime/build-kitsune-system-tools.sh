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
mkdir -p "$out/obj" "$out/rootfs/bin" "$out/rootfs/usr/bin"
: "${CLANG:=clang}" "${LD64:=ld64.lld}"
cc() {
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables \
        -Wall -Wextra -Werror "$@"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid \
        -no_adhoc_codesign -no_fixup_chains "$@"
}
for utility in hostname date sleep; do
    cc -c "$src/src/kitsune_$utility.c" -o "$out/obj/$utility.o"
    ld -e "_cli_$utility" -o "$out/rootfs/bin/$utility" "$out/obj/$utility.o"
done
cc -DKITSUNE_HOST_COMMAND -c "$src/src/kitsune_dns.c" -o "$out/obj/host.o"
ld -e _probe -o "$out/rootfs/usr/bin/host" "$out/obj/host.o"
python3 -B - "$src/../../kernel/tests" "$out/rootfs/bin/hostname" \
    "$out/rootfs/bin/date" "$out/rootfs/bin/sleep" "$out/rootfs/usr/bin/host" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from make_rootfs_probe import remove_dylinker
for image in sys.argv[2:]:
    remove_dylinker(Path(image))
PY
