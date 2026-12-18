#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build privately from separately obtained release source; no network here.
set -eu
if [ "$#" != 2 ]; then
    echo "usage: $0 NEW_DIRECTORY OFFICIAL_ZLIB_1_4_TAR_XZ" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
python3 - "$2" <<'PY'
import hashlib, sys
from pathlib import Path
digest = hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest()
if digest != "4f11c512053d7bab8d9e9b89bde3575add3e4c50a383b42ef6cb837035fc5a7c":
    raise SystemExit("unexpected upstream zlib 1.4 tar.xz SHA-256")
PY
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
tar -xJf "$2" -C "$out"
z="$out/zlib-1.4"
mkdir "$out/obj" "$out/bin"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
cc() {
 "$CLANG" --target=arm64-apple-macos11 -O2 -ffreestanding -fno-builtin \
    -fno-stack-protector -DZ_SOLO -I"$z" "$@"
}
for f in inflate inftrees inffast adler32 crc32 zutil; do
 cc -c "$z/$f.c" -o "$out/obj/$f.o"
done
cc -Wall -Wextra -Werror -c "$src/src/kitsune_gzip.c" -o "$out/obj/wrapper.o"
"$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign \
  -no_fixup_chains -e _gzip_guest -o "$out/bin/gzip" "$out/obj/"*.o
python3 -B - "$src/../../kernel/tests" "$out/bin/gzip" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
from make_rootfs_probe import remove_dylinker
remove_dylinker(Path(sys.argv[2]))
PY
cp "$z/LICENSE" "$out/LICENSE.zlib"
