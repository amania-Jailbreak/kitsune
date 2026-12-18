#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu
test "$#" = 2 || { echo "usage: $0 NEW_OUTPUT_DIRECTORY DYLD" >&2; exit 2; }
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
dyld=$2
mkdir "$1"
out=$(CDPATH= cd -- "$1" && pwd)
: "${CLANG:=clang}"
: "${LD64:=ld64.lld}"
cc() { "$CLANG" --target=arm64-apple-macos11 -mcpu=generic -march=armv8-a -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror "$@"; }
ld() { "$LD64" -arch arm64 -platform_version macos 11.0 11.0 -no_uuid -no_adhoc_codesign -no_fixup_chains "$@"; }
lib="$out/rootfs/usr/lib"
bin="$out/rootfs/usr/bin"
mkdir -p "$out/obj" "$lib" "$bin"
cp "$dyld" "$lib/dyld"
cat >"$out/obj/left.c" <<'SRC'
int left_data=100;
int left(void) { return 17; }
#ifdef LINK_ONLY
void fixture_binder(void) __asm__("dyld_stub_binder");
void fixture_binder(void) { __builtin_trap(); }
#endif
SRC
cat >"$out/obj/right.c" <<'SRC'
int right_data=200;
int right(void) { return 25; }
SRC
cat >"$out/obj/main.c" <<'SRC'
extern int left_data, right_data, left(void), right(void);
static unsigned long svc(unsigned long n, unsigned long a, unsigned long b, unsigned long c) {
    register unsigned long x0 asm("x0")=a, x1 asm("x1")=b, x2 asm("x2")=c, x16 asm("x16")=n;
    asm volatile("svc #0x80" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x16) : "memory","cc");
    return x0;
}
int main(void) {
    static const char ok[]="KITSUNE CLASSIC MULTI ORDINALS PASS\n";
    int pass=left_data==100 && right_data==200 && left()==17 && right()==25;
    if (pass) svc(4,1,(unsigned long)ok,sizeof(ok)-1);
    svc(1,pass?0:44,0,0);
    __builtin_unreachable();
}
SRC
cc -DLINK_ONLY -c "$out/obj/left.c" -o "$out/obj/left-link.o"
cc -c "$out/obj/left.c" -o "$out/obj/left.o"
cc -c "$out/obj/right.c" -o "$out/obj/right.o"
cc -c "$out/obj/main.c" -o "$out/obj/main.o"
ld -dylib -install_name /usr/lib/libLeft.dylib -o "$out/obj/left-link.dylib" "$out/obj/left-link.o"
ld -dylib -install_name /usr/lib/libLeft.dylib -o "$lib/libLeft.dylib" "$out/obj/left.o"
ld -dylib -install_name /usr/lib/libRight.dylib -o "$lib/libRight.dylib" "$out/obj/right.o"
ld -e _main -o "$bin/classic-multi" "$out/obj/main.o" "$out/obj/left-link.dylib" "$lib/libRight.dylib"
python3 - "$bin/classic-multi" <<'PY'
import pathlib, struct, sys
p=pathlib.Path(sys.argv[1])
b=bytearray(p.read_bytes())
at=32
paths=[]
for _ in range(struct.unpack_from("<I",b,16)[0]):
    tag,size=struct.unpack_from("<II",b,at)
    if tag==0xc:
        i=at+struct.unpack_from("<I",b,at+8)[0]
        paths.append(b[i:b.index(0,i)])
    if tag==0x80000022:
        fields=struct.unpack_from("<12I",b,at)
        lazyoff,lazysize=fields[8:10]
        assert fields[5] and lazysize
    at+=size
assert paths==[b"/usr/lib/libLeft.dylib",b"/usr/lib/libRight.dylib"]
at=b.index(b"\x12\x40_right\x00",lazyoff,lazyoff+lazysize)
b[at]=0x1f # positive ordinal 15 is outside the two-leaf set
p.with_name("classic-bad-ordinal").write_bytes(b)
p.with_name("classic-bad-ordinal").chmod(0o755)
PY
