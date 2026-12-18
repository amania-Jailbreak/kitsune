#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""QEMU interactive acceptance, run once per supported CPU profile."""
import os, pathlib, re, selectors, subprocess, sys, time
qemu, image, cpu, dest = sys.argv[1:]
p = subprocess.Popen([qemu, "-machine", "virt,gic-version=2,secure=off,virtualization=off",
  "-accel", "tcg", "-cpu", cpu, "-smp", "1", "-m", "128M",
  "-display", "none", "-serial", "mon:stdio", "-nic", "none", "-kernel", image],
  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
s=selectors.DefaultSelector(); s.register(p.stdout,selectors.EVENT_READ)
data=bytearray()
def until(cond):
    end=time.monotonic()+24
    while not cond(bytes(data).replace(b'\r\n',b'\n')):
        if not s.select(max(0,end-time.monotonic())): raise RuntimeError(bytes(data[-1600:]))
        part=os.read(p.stdout.fileno(),65536)
        if not part: raise RuntimeError(bytes(data[-1600:]))
        data.extend(part)
def send(x):
    p.stdin.write(x);p.stdin.flush()
def exact(b,text):
    return text in b.splitlines()
try:
    until(lambda b:b'kitsune# ' in b)
    start=len(data)
    send(b'setopt pipefail; uname -a; print -r -- UNAME:$?\n')
    until(lambda b: exact(b,b'UNAME:0') and re.search(rb'^Kitsune kitsune Kitsune-26\.H2b 26\.H2-(?:[0-9a-f]{12}|unknown) arm64$', b, re.MULTILINE))
    send(b'ls /; print -r -- LS:$?\n')
    until(lambda b: exact(b,b'LS:0') and all(exact(b,n) for n in (b'bin',b'etc',b'usr',b'var')))
    send(b'ls / | wc -l; print -r -- PIPE:$? $pipestatus\n')
    until(lambda b: exact(b,b'PIPE:0 0 0') and exact(b,b'9'))
    send(b'pipe-producer | pipe-consumer; print -r -- TRANSFER:$? $pipestatus\n')
    until(lambda b: exact(b,b'TRANSFER:0 0 0') and exact(b,b'KITSUNE-ZSH-PIPE-17291-BYTES-PASS'))
    for i in range(10):
        send(f'print -r -- $((12000+{i}))\n'.encode())
        until(lambda b: exact(b,str(12000+i).encode()))
    send(b'exit 0\n')
    until(lambda b: b'stopped with status 0:' in b and b'Entering idle loop' in b)
    active=bytes(data[start:]).split(b'stopped with status',1)[0]
    if b'[trace #' in active or b'[syscall]' in active: raise RuntimeError('debug logs in user session')
    m=re.search(rb'stopped with status 0: (\d+) call\(s\) traced, 0 without a handler, 0 EL0 fault',data)
    if not m or int(m.group(1))<=512: raise RuntimeError(f'missing trace totals: {m}')
    send(b'\x01x');p.wait(timeout=7)
    print(f'{cpu}: status 0, uname/ls/pipeline, 17,291 exact transferred bytes, {m.group(1).decode()} calls, no trace noise')
finally:
    pathlib.Path(dest).write_bytes(data)
    if p.poll() is None: p.terminate();p.wait()
