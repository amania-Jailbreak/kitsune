#!/usr/bin/env python3
"""Closed QEMU Ethernet/DNS peer. Never contacts a DNS service or the internet."""
import argparse
import hashlib
import socket
import struct
import subprocess
import time
from pathlib import Path
from check_virtio_net import GUEST, PEER, GIP, PIP, checksum, recv, send, ip_packet

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--qemu", required=True)
p.add_argument("--elf", required=True, type=Path)
p.add_argument("--log", required=True, type=Path)
p.add_argument("--cpu", default="max,pauth-impdef=on")
p.add_argument("--mode", choices=["answer", "nxdomain", "truncated", "no-rng"], default="answer")
a = p.parse_args()

LABEL = b"\x03kit\x04test\0"
QUESTION = LABEL + struct.pack("!HH", 1, 1)
IP = bytes((198, 51, 100, 42))

def dns(query, flags, count, records=b"", id_delta=0):
    txid = (struct.unpack("!H", query[:2])[0] + id_delta) & 65535
    return struct.pack("!HHHHHH", txid, flags, 1, count, 0, 0) + QUESTION + records

def answer(ptr, ip):
    return ptr + struct.pack("!HHIH", 1, 1, 60, 4) + ip

def peer(conn):
    if a.mode == "no-rng":
        conn.settimeout(2)
        try:
            unexpected = recv(conn)
        except TimeoutError:
            return
        raise AssertionError(f"unexpected outgoing traffic length {len(unexpected)}")
    arp = recv(conn)
    assert arp[:42] == (bytes([255]) * 6 + GUEST + bytes.fromhex("08060001080006040001") +
                        GUEST + GIP + bytes(6) + PIP)
    send(conn, GUEST + PEER + bytes.fromhex("08060001080006040002") + PEER + PIP + GUEST + GIP)
    f = recv(conn)
    assert f[:14] == PEER + GUEST + b"\x08\x00"
    assert f[14] == 0x45 and f[23] == 17 and f[26:34] == GIP + PIP
    assert checksum(f[14:34]) == 0
    src, dst, n, csum = struct.unpack("!HHHH", f[34:42])
    assert dst == 53 and 49152 <= src <= 65535 and csum
    assert checksum(GIP + PIP + struct.pack("!BBH", 0, 17, n) + f[34:34+n]) == 0
    query = f[42:34+n]
    assert query[2:12] == struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) and query[12:] == QUESTION
    if a.mode == "nxdomain":
        send(conn, ip_packet(dns(query, 0x8183, 0), True, 53, src))
    elif a.mode == "truncated":
        send(conn, ip_packet(dns(query, 0x8380, 0), True, 53, src))
    else:
        # Reply association, bounded decoder, and owner compression controls;
        # use only benign in-memory test data over a loopback VM peer.
        controls = [
            (54, dns(query, 0x8180, 1, answer(b"\xc0\x0c", bytes((203, 0, 113, 7))))),
            (53, dns(query, 0x8180, 1, answer(b"\xc0\x0c", bytes((203, 0, 113, 8))), 1)),
            (53, dns(query, 0x8180, 1, answer(b"\xc0\xff", bytes((203, 0, 113, 9))))),
            (53, dns(query, 0x8180, 1, answer(b"\xc0\x0c", IP))),
        ]
        for sport, response in controls:
            send(conn, ip_packet(response, True, sport, src))
            time.sleep(0.04)

listener = socket.socket()
with listener:
    listener.bind(("127.0.0.1",0))
    listener.listen(1)
    listener.settimeout(5)
    host, port = listener.getsockname()
    args = [a.qemu, "-machine", "virt,gic-version=2,secure=off,virtualization=off",
            "-cpu", a.cpu, "-smp", "1", "-nographic", "-monitor", "none",
            "-global", "virtio-mmio.force-legacy=false",
            "-netdev", f"socket,id=isolated,connect={host}:{port}",
            "-device", "virtio-net-device,netdev=isolated,mac=52:54:00:12:34:56",
            "-kernel", str(a.elf)]
    if a.mode != "no-rng":
        args += ["-object", "rng-random,id=hostrng,filename=/dev/urandom",
                 "-device", "virtio-rng-device,rng=hostrng"]
    with a.log.open("wb") as log:
        proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
    try:
        conn,_ = listener.accept()
        with conn:
            conn.settimeout(6)
            peer(conn)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

data = a.log.read_bytes()
cases = {"answer": (0, b"198.51.100.42"), "nxdomain": (3, b"kitsune-dns: NXDOMAIN"),
         "truncated": (6, b"kitsune-dns: truncated answer; TCP unavailable"),
         "no-rng": (7, b"kitsune-dns: real entropy unavailable")}
status, output = cases[a.mode]
assert output in data.splitlines(), a.log
assert f"[init] stopped (status {status})".encode() in data, a.log
assert b"0 without a handler, 0 EL0 fault(s)" in data and b"Entering idle loop." in data, a.log
assert b"203.0.113.7" not in data and b"203.0.113.8" not in data and b"203.0.113.9" not in data, a.log
print("PASS", a.cpu, a.mode, hashlib.sha256(a.elf.read_bytes()).hexdigest())
