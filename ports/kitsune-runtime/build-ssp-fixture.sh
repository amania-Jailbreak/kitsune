#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
test "$#" = 1 || { echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
KITSUNE_RUNTIME_SSP=1 sh "$src/build-startup.sh" "$1"
out=$(CDPATH= cd -- "$1" && pwd)
cc() { "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a -O2 -ffreestanding -fno-builtin -Wall -Wextra -Werror "$@"; }
ld() { "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign -no_fixup_chains "$@"; }
cat >"$out/obj/ssp-link.c" <<'SRC'
/* Link-time symbol declarations only. Never staged in the guest. */
unsigned long __stack_chk_guard;
void __stack_chk_fail(void) { __builtin_trap(); }
void fixture_binder(void) __asm__("dyld_stub_binder");
void fixture_binder(void) { __builtin_trap(); }
SRC
cat >"$out/obj/ssp-probe.c" <<'SRC'
extern volatile unsigned long __stack_chk_guard;
extern __attribute__((noreturn)) void __stack_chk_fail(void);
static unsigned long svc(unsigned long n,unsigned long a,unsigned long b,unsigned long c) {
    register unsigned long x0 asm("x0")=a,x1 asm("x1")=b,x2 asm("x2")=c,x16 asm("x16")=n;
    asm volatile("svc #0x80" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x16) : "memory","cc");
    return x0;
}
__attribute__((noinline))
static int protected_round_trip(int n) {
    volatile unsigned char local[32];
    local[2]=(unsigned char)n;
    return local[2]+35;
}
int main(int argc,char **argv) {
    if (argc==2 && argv[1][0]=='f') __stack_chk_fail();
    if (!__stack_chk_guard || protected_round_trip(argc+6)!=42) svc(1,50,0,0);
    static const char done[]="KITSUNE SSP INSTRUMENTED RETURN PASS\n";
    svc(4,1,(unsigned long)done,sizeof(done)-1);
    svc(1,0,0,0);
    __builtin_unreachable();
}
SRC
cc -fno-stack-protector -c "$out/obj/ssp-link.c" -o "$out/obj/ssp-link.o"
ld -dylib -install_name /usr/lib/libSystem.B.dylib -o "$out/obj/ssp-link.dylib" "$out/obj/ssp-link.o"
cc -fstack-protector-all -S "$out/obj/ssp-probe.c" -o "$out/obj/ssp-probe.s"
grep -q '___stack_chk_guard' "$out/obj/ssp-probe.s"
test "$(grep -c 'bl[[:space:]]*___stack_chk_fail' "$out/obj/ssp-probe.s")" -ge 2
cc -fstack-protector-all -c "$out/obj/ssp-probe.c" -o "$out/obj/ssp-probe.o"
ld -e _main -o "$out/rootfs/usr/bin/ssp-probe" "$out/obj/ssp-probe.o" "$out/obj/ssp-link.dylib"
