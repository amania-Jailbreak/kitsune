#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Run the opt-in PCI discovery matrix without a host network backend."""
import argparse
import os
from pathlib import Path
import select
import struct
import subprocess
import time


def stop_at_idle(argv):
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        seen = bytearray()
        deadline = time.monotonic() + 12
        try:
            while b"Entering idle loop" not in seen:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                    raise RuntimeError(f"QEMU did not reach idle: {bytes(seen[-1600:])!r}")
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    raise RuntimeError(f"QEMU exited before idle: {bytes(seen[-1600:])!r}")
                seen.extend(chunk)
        finally:
            proc.terminate()
        return seen


def run(qemu, kernel, output, cpu, mode, resource):
    board = "virt,gic-version=2,secure=off,virtualization=off"
    if mode != "high":
        board += ",highmem-ecam=off"
    generic = ["-cpu", cpu, "-smp", "1", "-m", "128M", "-nodefaults",
               "-display", "none", "-monitor", "none"]
    mac = "02:4b:49:54:53:56" if mode == "wrong" else "02:4b:49:54:53:55"
    nic = (["-netdev", "hubport,id=n0,hubid=497",
            "-device", f"rtl8139,netdev=n0,addr=0x2,romfile=,mac={mac}"]
           if mode in ("rtl", "wrong", "extra") else [])
    if mode == "extra":
        nic += ["-device", "pci-testdev,addr=0x3"]
    load = []
    if mode != "no-dtb":
        raw = output / f"{cpu.split(',')[0]}-{mode}.dtb"
        subprocess.run([qemu, "-machine", f"{board},dumpdtb={raw}", *generic,
                        "-serial", "none", *nic], check=True, capture_output=True)
        data = bytearray(raw.read_bytes())
        magic, _, start, strings, _, _, _, _, strings_len, struct_len = struct.unpack_from(">10I", data)
        used = max(start + struct_len, strings + strings_len)
        if magic != 0xd00dfeed or not 40 <= used <= min(len(data), 0x80000):
            raise RuntimeError("Unexpected generated FDT layout")
        struct.pack_into(">I", data, 4, used)
        blob = raw.with_suffix(".trim.dtb")
        blob.write_bytes(data[:used])
        load = ["-device", f"loader,file={blob},addr=0x40000000,force-raw=on"]
    text = stop_at_idle([qemu, "-machine", board, *generic, "-serial", "stdio",
                         "-kernel", kernel, *load, *nic])
    lines = [line for line in text.splitlines() if b"[pci-discovery]" in line]
    expect = {
        "rtl": [b"EL1 RO", b"00:02.0 10ec:8139 class=020000", b"functions=2 rtl8139=1 unmap=true"],
        "absent": [b"EL1 RO", b"functions=1 rtl8139=0 unmap=true"],
        "high": [b"no MMIO access"], "no-dtb": [b"no MMIO access"],
        "wrong": [b"00:02.0 10ec:8139"],
        "extra": [b"functions=3 rtl8139=1 unmap=true"],
    }[mode]
    if not all(any(marker in line for line in lines) for marker in expect):
        raise RuntimeError(f"{cpu} {mode}: unexpected PCI result {lines}")
    if mode not in ("rtl", "wrong", "extra") and any(b"10ec:8139" in line for line in lines):
        raise RuntimeError(f"{cpu} {mode}: false-positive NIC")
    if mode in ("high", "no-dtb") and any(b"EL1 RO" in line for line in lines):
        raise RuntimeError(f"{cpu} {mode}: invalid profile reached MMIO")
    if resource:
        resource_lines = [line for line in text.splitlines() if b"[rtl8139-resource]" in line]
        expected = {
            "rtl": [b"TxConfig=0x74800000 fixture-match=true mem-only=true",
                    b"PASS restored=true device-unmap=true command=0x0000 BAR1=0x00000000",
                    b"config-unmap=true reservation-released=true"],
            "wrong": [b"fixture-match=false mem-only=true",
                      b"FAILED restored=true device-unmap=true command=0x0000 BAR1=0x00000000",
                      b"config-unmap=true reservation-released=true"],
            "absent": [b"no config write"], "extra": [b"no config write"],
            "high": [], "no-dtb": [],
        }[mode]
        if not all(any(marker in line for line in resource_lines) for marker in expected):
            raise RuntimeError(f"{cpu} {mode}: unexpected resource result {resource_lines}")
        if mode in ("high", "no-dtb") and resource_lines:
            raise RuntimeError(f"{cpu} {mode}: resource code reached an unsupported board")
    if len([line for line in text.splitlines()
            if line.startswith(b"[vfs]   VF") and b" ok " in line]) != 41:
        raise RuntimeError(f"{cpu} {mode}: VFS regression")
    print(f"{cpu} {mode}: PASS", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("qemu")
    p.add_argument("kernel")
    p.add_argument("output", type=Path)
    p.add_argument("--resource", action="store_true")
    a = p.parse_args()
    a.output.mkdir(parents=True, exist_ok=True)
    for model in ("max,pauth-impdef=on", "cortex-a72"):
        cases = ("rtl", "absent", "high", "no-dtb")
        if a.resource:
            cases += ("wrong", "extra")
        for case in cases:
            run(a.qemu, a.kernel, a.output.resolve(), model, case, a.resource)
