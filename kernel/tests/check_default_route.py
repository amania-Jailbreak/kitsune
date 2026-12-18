#!/usr/bin/env python3
"""Per-hop IPv4 forwarding proof using only a closed QEMU Ethernet peer."""
import argparse
import hashlib
import socket
import struct
import subprocess
from pathlib import Path
from check_virtio_net import GUEST, GIP, checksum, recv, send

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--qemu", required=True)
p.add_argument("--elf", required=True, type=Path)
p.add_argument("--log", required=True, type=Path)
p.add_argument("--cpu", default="max,pauth-impdef=on")
a = p.parse_args()

GW1 = bytes((192, 0, 2, 1))
GW2 = bytes((192, 0, 2, 254))
UNKNOWN = bytes((192, 0, 2, 253))
LOCAL = bytes((192, 0, 2, 9))
REMOTE = bytes((198, 51, 100, 42))
FIRST = bytes.fromhex("525400010101")
SECOND = bytes.fromhex("525400fefefe")
DIRECT = bytes.fromhex("525400090909")
SPORT, DPORT = 49152, 50002

def expect_arp(conn, hop, mac=None):
    frame = recv(conn)
    expected = (bytes([255])*6 + GUEST + bytes.fromhex("08060001080006040001") +
                GUEST + GIP + bytes(6) + hop)
    assert frame[:42] == expected, frame.hex()
    if mac is not None:
        send(conn, GUEST + mac + bytes.fromhex("08060001080006040002") +
             mac + hop + GUEST + GIP)

def expect_udp(conn, mac, dst, payload):
    f = recv(conn)
    assert f[:14] == mac + GUEST + b"\x08\x00", f.hex()
    assert f[14] == 0x45 and f[23] == 17 and f[26:34] == GIP + dst, f.hex()
    assert checksum(f[14:34]) == 0
    sport, dport, n, c = struct.unpack("!HHHH", f[34:42])
    assert (sport, dport, n) == (SPORT, DPORT, 8 + len(payload))
    assert c and checksum(GIP + dst + struct.pack("!BBH", 0, 17, n) + f[34:34+n]) == 0
    assert f[42:34+n] == payload
    print("Observed IPv4 destination", ".".join(map(str,dst)), "Ethernet next hop", mac.hex(":"))

def reply(conn, mac, ip, payload):
    udp = struct.pack("!HHHH", DPORT, SPORT, 8+len(payload), 0) + payload
    c = checksum(ip + GIP + struct.pack("!BBH", 0, 17, len(udp)) + udp) or 65535
    udp = udp[:6] + struct.pack("!H", c) + udp[8:]
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45,0,20+len(udp),1,0,64,17,0,ip,GIP)
    hdr = hdr[:10] + struct.pack("!H",checksum(hdr)) + hdr[12:]
    send(conn, GUEST + mac + b"\x08\x00" + hdr + udp)

def peer(conn):
    for hop, mac, dst, outbound, inbound in [
        (GW1, FIRST, REMOTE, b"via-first", b"from-first"),
        (LOCAL, DIRECT, LOCAL, b"direct", b"from-local"),
        (GW2, SECOND, REMOTE, b"via-second", b"from-second"),
    ]:
        expect_arp(conn, hop, mac)
        expect_udp(conn, mac, dst, outbound)
        reply(conn, mac, dst, inbound)
    expect_arp(conn, UNKNOWN)
    # No reply: the guest must not transmit a UDP datagram or use a stale MAC.
    conn.settimeout(2)
    try:
        unexpected = recv(conn)
    except TimeoutError:
        return
    raise AssertionError(f"unexpected post-failure traffic: {unexpected.hex()}")

with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    host, port = listener.getsockname()
    cmd = [a.qemu, "-machine", "virt,gic-version=2,secure=off,virtualization=off",
           "-cpu", a.cpu, "-smp", "1", "-nographic", "-monitor", "none",
           "-global", "virtio-mmio.force-legacy=false",
           "-netdev", f"socket,id=isolated,connect={host}:{port}",
           "-device", "virtio-net-device,netdev=isolated,mac=52:54:00:12:34:56", "-kernel", str(a.elf)]
    with a.log.open("wb") as logfile:
        proc = subprocess.Popen(cmd, stdout=logfile, stderr=subprocess.STDOUT)
    try:
        conn, _ = listener.accept()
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
assert b"route: no route, two next hops, connected precedence, unanswered ARP and route removal PASS" in data, a.log
assert b"route: ordinary child read policy and denied mutation PASS" in data, a.log
assert b"route: PID1 real UID0 loses mutation authority when effective UID drops PASS" in data, a.log
assert b"[init] stopped (status 0)" in data and b"0 without a handler, 0 EL0 fault(s)" in data, a.log
assert b"Entering idle loop." in data, a.log
print("PASS", a.cpu, hashlib.sha256(a.elf.read_bytes()).hexdigest())
