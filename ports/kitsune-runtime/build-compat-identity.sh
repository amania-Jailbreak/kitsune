#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" != 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY STAGED_ROOTFS" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
base=$(CDPATH= cd -- "$2" && pwd)
target="$base/usr/bin/kitsune-compat"
test ! -e "$target" && test ! -L "$target"
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cp -R "$base" "$out/rootfs"
mkdir -p "$out/rootfs/usr/bin"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
"$CLANG" --target=arm64-apple-macos11 -O2 -ffreestanding -fno-builtin \
    -fno-stack-protector -Wall -Wextra -Werror -c "$src/src/kitsune_compat.c" -o "$out/compat.o"
"$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign \
    -no_fixup_chains -e _kitsune_compat -o "$out/rootfs/usr/bin/kitsune-compat" "$out/compat.o"
python3 -B - "$src/../../kernel/tests" "$out/rootfs/usr/bin/kitsune-compat" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from make_rootfs_probe import remove_dylinker
remove_dylinker(Path(sys.argv[2]))
PY
