#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 1 ]; then echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2; exit 2; fi
tests=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tools="$tests/../../ports/kitsune-runtime/build-kitsune-system-tools.sh"
sh "$tools" "$1"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}" "${LD64:=ld64.lld}"
mkdir -p "$out/rootfs/sbin" "$out/rootfs/usr/libexec"
for mode in init unpriv; do
    case "$mode" in unpriv) flag=-DSYSTEM_CLI_UNPRIV; loc=usr/libexec/hostname-drop;; init) flag=; loc=sbin/launchd;; esac
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables \
        -Wall -Wextra -Werror ${flag:+"$flag"} -c "$tests/system_cli_fixture.c" -o "$out/obj/$mode.o"
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid \
        -no_adhoc_codesign -no_fixup_chains -e _probe -o "$out/rootfs/$loc" "$out/obj/$mode.o"
done
PYTHONPATH="$tests${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "$out/rootfs/sbin/launchd" "$out/rootfs/usr/libexec/hostname-drop" <<'PY'
import sys
from pathlib import Path
from make_rootfs_probe import remove_dylinker
for name in sys.argv[1:]:
    remove_dylinker(Path(name))
PY
