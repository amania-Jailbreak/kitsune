#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY STAGED_ZSH_ROOTFS" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$2" && pwd)
test -f "$root/bin/zsh"
test -f "$root/usr/lib/dyld"
test -f "$root/usr/lib/libSystem.B.dylib"
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cd "$src/../../kernel"
export KITSUNE_PAYLOAD_DIR=$root KITSUNE_PAYLOAD_MAIN=/bin/zsh
export KITSUNE_PAYLOAD_ENVP='["HOME=/","USER=root","LOGNAME=root","PATH=/usr/bin:/bin","LANG=C","TERM=dumb","TERMINFO=/usr/share/terminfo"]'
unset KITSUNE_BOOT_INIT
build() {
    CARGO_TARGET_DIR="$out/$1" KITSUNE_PAYLOAD_ARGV=$2 cargo build --locked --release
}
build zero '["-f","-c","print -r -- KITSUNE-ZSH-OK"]'
build nonzero '["-f","-c","print -r -- KITSUNE-ZSH-EXIT23; exit 23"]'
build interactive '["-f","-i"]'
