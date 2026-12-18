#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build the directory-only /usr/bin/install for a separately staged guest.
set -eu
test "$#" -eq 1 || { echo "usage: $0 OUTPUT_MACHO" >&2; exit 2; }
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
dst=$1
test ! -e "$dst" && test ! -L "$dst"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for name in kitsune_install zsh_passwd zsh_group; do
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
      -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
      -c "$src/src/$name.c" -o "$work/$name.o"
done
"$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign \
    -no_fixup_chains -e _kitsune_install -o "$dst" "$work"/*.o
python3 -B - "$src/../../kernel/tests" "$dst" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from make_rootfs_probe import remove_dylinker
remove_dylinker(Path(sys.argv[2]))
PY
