#!/usr/bin/env python3
"""Compare device-backed entropy, missing hardware and timed-out DMA."""
import argparse
import hashlib
import subprocess
from pathlib import Path

p = argparse.ArgumentParser(__doc__)
p.add_argument("--qemu", required=True)
p.add_argument("--elf", required=True, type=Path)
p.add_argument("--cpu", default="max,pauth-impdef=on")
p.add_argument("--log", required=True, type=Path)
p.add_argument("--mode", choices=["good", "absent", "throttle", "short"], default="good")
a = p.parse_args()
cmd = [a.qemu, "-machine", "virt,gic-version=2,secure=off,virtualization=off", "-cpu", a.cpu,
       "-smp", "1", "-nographic", "-monitor", "none", "-nic", "none",
       "-global", "virtio-mmio.force-legacy=false", "-kernel", str(a.elf)]
if a.mode != "absent":
    speed = {"throttle": ",max-bytes=1,period=5000", "short": ",max-bytes=64,period=5"}
    cmd += ["-object", "rng-random,id=hostrng,filename=/dev/urandom",
            "-device", "virtio-rng-device,rng=hostrng" + speed.get(a.mode, "")]
with a.log.open("wb") as log:
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    try:
        proc.wait(timeout=4)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
data = a.log.read_bytes()
expected = {
    "absent": b"rng guest: absent fails closed without touching buffers PASS",
    "throttle": b"rng guest: device failure leaves full buffer untouched and stays failed PASS",
    "good": b"rng guest: different real device buffers, length boundaries and guards PASS",
}
assert expected["good" if a.mode == "short" else a.mode] in data, a.log
assert b"rng guest: FAIL" not in data and b"Entering idle loop." in data, a.log
assert b"/bin/rng-guest stopped with status 0" in data, a.log
assert b"0 without a handler, 0 EL0 fault(s)" in data, a.log
if a.mode == "absent":
    assert b"[rng] modern virtio-rng absent" in data, a.log
else:
    assert b"[rng] modern virtio-rng ready" in data, a.log
print("PASS", a.cpu, a.mode, hashlib.sha256(a.elf.read_bytes()).hexdigest())
