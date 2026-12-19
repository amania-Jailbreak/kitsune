#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Stages separately built upstream userland for this private QEMU profile.
set -eu
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 NEW_DIRECTORY EXTERNAL_ZSH_PACKAGE [EXTERNAL_TERMINFO_TREE]" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
external=$(CDPATH= cd -- "$2" && pwd)
test -f "$external/bin/zsh"
test -f "$external/build-info.json"
test -f "$external/LICENCE"
python3 - "$external" <<'PY'
import hashlib, json, sys
from pathlib import Path
root=Path(sys.argv[1])
meta=json.loads((root/'build-info.json').read_bytes())
blob=(root/'bin/zsh').read_bytes()
expected='36fa734374b44783582cec09bcd67822e2f992c779ec1624ab5596df078d2f81'
if not (meta['version']=='5.9.2' and meta['source_sha256']==expected
        and hashlib.sha256(blob).hexdigest()==meta['binary_sha256']
        and blob[:8]==bytes.fromhex('cffaedfe0c000001')):
    raise SystemExit("expected a pinned upstream zsh 5.9.2 AArch64 Mach-O package")
PY
KITSUNE_RUNTIME_LAZY=1 sh "$src/build-startup.sh" "$1"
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
cc -DKITSUNE_ARENA_HEAP -c "$src/src/libc_core.c" -o "$out/obj/libc_core.o"
cc -c "$src/src/zsh_heap.c" -o "$out/obj/zsh-heap.o"
cc -c "$src/src/zsh_process.S" -o "$out/obj/zsh-process.o"
cc -c "$src/src/zsh_stdlib.c" -o "$out/obj/zsh-stdlib.o"
cc -c "$src/src/zsh_getcwd.c" -o "$out/obj/zsh-getcwd.o"
cc -c "$src/src/zsh_dirent.c" -o "$out/obj/zsh-dirent.o"
cc -c "$src/src/zsh_exit.c" -o "$out/obj/zsh-exit.o"
cc -c "$src/src/zsh_passwd.c" -o "$out/obj/zsh-passwd.o"
cc -c "$src/src/zsh_ttyname.c" -o "$out/obj/zsh-ttyname.o"
cc -c "$src/src/zsh_signals.c" -o "$out/obj/zsh-signals.o"
"$CLANG" --target=arm64-apple-macos11 -c "$src/src/zsh_sigtramp.s" -o "$out/obj/zsh-sigtramp.o"
cc -c "$src/src/zsh_system.c" -o "$out/obj/zsh-system.o"
cc -c "$src/src/zsh_errors.c" -o "$out/obj/zsh-errors.o"
cc -c "$src/src/zsh_limits.c" -o "$out/obj/zsh-limits.o"
cc -c "$src/src/zsh_random.c" -o "$out/obj/zsh-random.o"
cc -c "$src/src/entropy.c" -o "$out/obj/entropy.o"
cc -c "$src/src/bsearch.c" -o "$out/obj/bsearch.o"
cc -c "$src/src/utc_time.c" -o "$out/obj/utc-time.o"
cc -c "$src/src/net_veneer.S" -o "$out/obj/net-veneer.o"
cc -c "$src/src/numeric_ipv4.c" -o "$out/obj/numeric-ipv4.o"
cc -c "$src/src/lib_strings.c" -o "$out/obj/lib-strings.o"
cc -c "$src/src/explicit_wipe.c" -o "$out/obj/explicit-wipe.o"
cc -c "$src/src/udivti3.c" -o "$out/obj/udivti3.o"
cc -c "$src/src/zsh_format.c" -o "$out/obj/zsh-format.o"
cc -c "$src/src/zsh_checked.c" -o "$out/obj/zsh-checked.o"
cc -c "$src/src/zsh_locale.c" -o "$out/obj/zsh-locale.o"
terminfo=${3:-}
# Expand the optional object list using positional arguments only. Compile
# and stage the original helpers; third-party Bash and brew are not copied here.
bash_runtime=${KITSUNE_BASH_RUNTIME:-0}
set --
if [ "$bash_runtime" = 1 ]; then
    for name in bash_c_mb bash_dtablesize bash_faccessat bash_intmax bash_regex bash_strpbrk zsh_group; do
        cc -c "$src/src/$name.c" -o "$out/obj/$name.o"
        set -- "$@" "$out/obj/$name.o"
    done
    "$CLANG" --target=arm64-apple-macos11 -c "$src/src/zsh_sigjmp.S" -o "$out/obj/zsh_sigjmp.o"
    set -- "$@" "$out/obj/zsh_sigjmp.o"
elif [ "$bash_runtime" != 0 ]; then
    echo 'KITSUNE_BASH_RUNTIME must be 0 or 1' >&2
    exit 2
fi
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$out/rootfs/usr/lib/libSystem.B.dylib" \
    "$out/obj/io.o" "$out/obj/libc_core.o" "$out/obj/startup.o" \
    "$out/obj/startup_stdio.o" "$out/obj/startup_terminal.o" \
    "$out/obj/zsh-process.o" "$out/obj/zsh-stdlib.o" "$out/obj/zsh-locale.o" \
    "$out/obj/zsh-getcwd.o" "$out/obj/zsh-dirent.o" "$out/obj/zsh-checked.o" "$out/obj/zsh-exit.o" "$out/obj/zsh-system.o" \
    "$out/obj/zsh-passwd.o" "$out/obj/zsh-signals.o" "$out/obj/zsh-sigtramp.o" "$out/obj/zsh-ttyname.o" "$out/obj/zsh-random.o" "$out/obj/entropy.o" "$out/obj/bsearch.o" "$out/obj/utc-time.o" "$out/obj/explicit-wipe.o" "$out/obj/udivti3.o" "$out/obj/net-veneer.o" "$out/obj/numeric-ipv4.o" "$out/obj/lib-strings.o" "$out/obj/zsh-heap.o" "$out/obj/zsh-limits.o" "$out/obj/zsh-format.o" "$out/obj/zsh-errors.o" "$@"
rm "$out/rootfs/usr/bin/libc-startup-probe"
mkdir -p "$out/rootfs/bin" "$out/rootfs/private/tmp" "$out/rootfs/private/etc" "$out/rootfs/private/var"
cp -- "$external/bin/zsh" "$out/rootfs/bin/zsh"
ln -s private/tmp "$out/rootfs/tmp"
ln -s private/etc "$out/rootfs/etc"
ln -s private/var "$out/rootfs/var"
# Actual sole account for the self-contained test system, not host account data.
printf '%s\n' 'root:*:0:0:Kitsune System Account:/:/bin/zsh' > "$out/rootfs/private/etc/passwd"
# Copy only the required single independently staged terminfo entry, not a host tree.
if [ -n "$terminfo" ]; then
    mkdir -p "$out/rootfs/usr/share/terminfo/d"
    test -f "$terminfo/d/dumb"
    cp -- "$terminfo/d/dumb" "$out/rootfs/usr/share/terminfo/d/dumb"
fi
if [ "$bash_runtime" = 1 ]; then
    cc -c "$src/src/kitsune_env.c" -o "$out/obj/kitsune-env.o"
    ld -e _main -o "$out/rootfs/usr/bin/env"         "$out/obj/kitsune-env.o" "$out/rootfs/usr/lib/libSystem.B.dylib"
fi
