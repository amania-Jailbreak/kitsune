#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_DIRECTORY STAGED_RUNTIME_ROOTFS" >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
port="$here/../../ports/kitsune-runtime"
sh "$port/build-identity-tools.sh" "$1" "$2"
out=$(CDPATH= cd -- "$1" && pwd)
root="$out/rootfs"
test ! -L "$root/private" && test ! -L "$root/private/etc" && test ! -L "$root/bin"
mkdir -p "$root/private/etc" "$root/bin"
if [ -e "$root/etc" ] || [ -L "$root/etc" ]; then
    test -L "$root/etc" && test "$(readlink "$root/etc")" = private/etc
else
    ln -s private/etc "$root/etc"
fi
# These are deliberately synthetic guest records. The source rootfs is not edited.
test ! -L "$root/private/etc/passwd" && test ! -L "$root/private/etc/group"
printf '%s\n' 'rootguest:*:0:0:Guest Root:/:/bin/zsh' \
    'developer:*:501:20:Guest Developer:/:/bin/zsh' > "$root/private/etc/passwd"
printf '%s\n' 'wheel:*:0:' 'staff:*:20:' 'not-a-process-group:*:88:developer' > "$root/private/etc/group"
chmod 644 "$root/private/etc/passwd" "$root/private/etc/group"
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
"$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
    -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
    -c "$here/identity_tools_probe.c" -o "$out/obj/probe.o"
exe="$root/bin/identity-tools-probe"
test ! -e "$exe" && test ! -L "$exe"
"$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid \
    -no_adhoc_codesign -no_fixup_chains -e _probe -o "$exe" "$out/obj/probe.o"
PYTHONPATH="$here" python3 -B -c 'from make_rootfs_probe import remove_dylinker; from pathlib import Path; import sys; remove_dylinker(Path(sys.argv[1]))' "$exe"
chmod 755 "$exe"
