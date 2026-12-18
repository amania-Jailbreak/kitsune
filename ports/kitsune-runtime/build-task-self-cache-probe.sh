#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
test "$#" = 1
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
KITSUNE_RUNTIME_LAZY=1 KITSUNE_SUPERVISED_TASK_SELF=1 sh "$src/build-startup.sh" "$1"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
cc() {
    "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a \
        -I"$out/obj" -O2 -ffreestanding -fno-builtin -fno-stack-protector \
        -fno-unwind-tables -Wall -Wextra -Werror "$@"
}
ld() {
    "$LD64" -arch arm64 -platform_version macos 11.0 11.0 \
        -no_uuid -no_adhoc_codesign -no_fixup_chains "$@"
}
cc -DKITSUNE_SUPERVISED_TASK_SELF -c "$src/src/zsh_process.S" -o "$out/obj/probe-process.o"
cc -c "$src/src/zsh_exit.c" -o "$out/obj/probe-exit.o"
cc -c "$src/src/task_self_cache_probe.c" -o "$out/obj/task-self-cache-probe.o"
lib="$out/rootfs/usr/lib/libSystem.B.dylib"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$lib" \
    "$out/obj/io.o" "$out/obj/libc_core.o" "$out/obj/startup.o" \
    "$out/obj/startup_stdio.o" "$out/obj/startup_terminal.o" \
    "$out/obj/probe-process.o" "$out/obj/probe-exit.o"
ld -e _main -o "$out/rootfs/usr/bin/task-self-cache-probe" "$out/obj/task-self-cache-probe.o" "$lib"
rm "$out/rootfs/usr/bin/libc-startup-probe"
