#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Usage: absolute paths to LLVM bin dir and qemu-system-aarch64; cargo on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
llvm=${1:?LLVM directory required}
qemu=${2:?QEMU executable required}
root=$PWD
d=$root/kernel/target/bottle
mkdir -p "$d/stage/fixtures" "$d/stage/bin"
digest=90e62f2bc18a74b2ce845e6d5b6b53b96a11e3ce304b83e6278fd3ca0fbed922
if [[ ! -f "$d/hello.tar.gz" ]]; then
  token=$(curl --max-time 60 -fsSL 'https://ghcr.io/token?service=ghcr.io&scope=repository:homebrew/core/hello:pull' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
  curl --max-time 90 -fsSL -H "Authorization: Bearer $token" "https://ghcr.io/v2/homebrew/core/hello/blobs/sha256:$digest" -o "$d/hello.tar.gz.part"
  mv "$d/hello.tar.gz.part" "$d/hello.tar.gz"
fi
echo "$digest  $d/hello.tar.gz" | sha256sum -c
gzip -dc "$d/hello.tar.gz" > "$d/stage/fixtures/hello.tar"
echo "fd17fb5d50af1a973491d643c4283a3566e5de35170eba3b5e2ed8f2898d27df  $d/stage/fixtures/hello.tar" | sha256sum -c
"$llvm/clang" -target arm64-apple-macos11 -ffreestanding -fno-stack-protector -Os -c kernel/tests/bottle_deposit_probe.c -o "$d/probe.o"
"$llvm/ld64.lld" -arch arm64 -platform_version macos 11.0 11.0 -e _main -o "$d/stage/bin/probe" "$d/probe.o"
chmod +x "$d/stage/bin/probe"
# Remove only the unused LC_LOAD_DYLINKER; this test has no dylib dependencies.
python3 - "$d/stage/bin/probe" <<'PY'
import struct,sys
p=sys.argv[1]; a=bytearray(open(p,'rb').read())
n,sz=struct.unpack_from('<II',a,16)
out=bytearray()
at=32
for _ in range(n):
    kind,length=struct.unpack_from('<II',a,at)
    if kind==14:n-=1
    else:out+=a[at:at+length]
    at+=length
struct.pack_into('<II',a,16,n,len(out))
a[32:32+sz]=out+bytes(sz-len(out))
open(p,'wb').write(a)
PY
cd kernel
KITSUNE_PAYLOAD_DIR="$d/stage" KITSUNE_PAYLOAD_MAIN=/bin/probe CARGO_TARGET_DIR="$d/kernel" cargo build --release --features experimental-bottle-deposit,quiet-payload
elf="$d/kernel/aarch64-unknown-none/release/kitsune-kernel"
for pair in max,max,pauth-impdef=on a72,cortex-a72; do
  tag=${pair%%,*}; cpu=${pair#*,}
  rc=0
  timeout 8s "$qemu" -machine virt -cpu "$cpu" -nic none -nographic -kernel "$elf" > "$d/$tag.log" 2>&1 || rc=$?
  test "$rc" = 124
  grep -F '[bottle-deposit] PASS verified 11 files 8 directories 189953 exact bytes/modes' "$d/$tag.log"
  grep -E '/bin/probe stopped with status 0: [0-9]+ call\(s\) traced, 0 without a handler, 0 EL0 fault\(s\)' "$d/$tag.log"
  grep -F '[vfs] the filesystem layer: PASS' "$d/$tag.log"
  grep -F 'Entering idle loop' "$d/$tag.log"
done
