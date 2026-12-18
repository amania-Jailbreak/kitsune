#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY STAGED_ZSH_ROOTFS" >&2; exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$src/build-kitsune-cli-tools.sh" "$1" "$2"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
"$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a -O2 -ffreestanding \
  -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
  -c "$src/src/kitsune_stream_probe.c" -o "$out/obj/stream-check.o"
"$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign -no_fixup_chains \
  -e _probe -o "$out/rootfs/usr/bin/stream-check" "$out/obj/stream-check.o"
python3 -B - "$src/../../kernel/tests" "$out/rootfs" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from make_rootfs_probe import remove_dylinker
root = Path(sys.argv[2])
remove_dylinker(root / "usr/bin/stream-check")
(directory := root / "stream-fixture").mkdir()
(directory / "binary").write_bytes(bytes((i*29+11) % 256 for i in range(19831)))
(directory / "lines").write_bytes(b"ALPHA\nBETA\nGAMMA\nDELTA\nOMEGA")
(directory / "long-line").write_bytes(b"X" * (512 * 1024 + 1))
PY
