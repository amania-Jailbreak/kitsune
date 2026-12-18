#!/usr/bin/env python3
"""Hermetic Ethernet proof: one QEMU virtio-net device, one loopback peer."""
import argparse
import hashlib
import socket
import struct
import subprocess
import time
from pathlib import Path

GUEST = bytes.fromhex("525400123456")
PEER = bytes.fromhex("525400987654")
GIP = bytes((192, 0, 2, 2))
PIP = bytes((192, 0, 2, 1))
PING = b"kitsune-udp-ping"
PONG = b"kitsune-udp-pong"

def checksum(data):
    data += bytes(len(data) % 2)
    n = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while n >> 16:
        n = (n & 65535) + (n >> 16)
    return (~n) & 65535

def exact(sock, n):
    data = b""
    while len(data) < n:
        more = sock.recv(n - len(data))
        if not more:
            raise EOFError("QEMU disconnected")
        data += more
    return data

def recv(sock):
    n = struct.unpack("!I", exact(sock, 4))[0]
    assert 14 <= n <= 65536, n
    return exact(sock, n)

def send(sock, frame):
    frame = frame.ljust(60, b"\0")
    sock.sendall(struct.pack("!I", len(frame)) + frame)

def ip_packet(payload, good, sport=49153, dport=49152, destination=GIP):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = PIP + destination + struct.pack("!BBH", 0, 17, len(udp))
    csum = checksum(pseudo + udp) or 65535
    if not good:
        csum = csum % 65535 + 1
    udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, PIP, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return GUEST + PEER + b"\x08\x00" + ip + udp

def peer(sock, negative):
    arp = recv(sock)
    assert arp[:42] == (b"\xff" * 6 + GUEST + bytes.fromhex("08060001080006040001") +
                        GUEST + GIP + bytes(6) + PIP), arp.hex()
    send(sock, GUEST + PEER + bytes.fromhex("08060001080006040002") + PEER + PIP + GUEST + GIP)
    udp = recv(sock)
    assert udp[:14] == PEER + GUEST + b"\x08\x00", udp.hex()
    assert udp[14] == 0x45 and udp[23] == 17 and udp[26:34] == GIP + PIP
    assert checksum(udp[14:34]) == 0
    sport, dport, n, c = struct.unpack("!HHHH", udp[34:42])
    assert (sport, dport, n) == (49152, 49153, 8 + len(PING))
    assert c and checksum(GIP + PIP + struct.pack("!BBH", 0, 17, n) + udp[34:34+n]) == 0
    assert udp[42:34+n] == PING
    send(sock, ip_packet(PONG, not negative))

def udp_socket_peer(sock):
    arp = recv(sock)
    assert arp[:42] == (bytes([255]) * 6 + GUEST + bytes.fromhex("08060001080006040001") +
                        GUEST + GIP + bytes(6) + PIP), arp.hex()
    send(sock, GUEST + PEER + bytes.fromhex("08060001080006040002") + PEER + PIP + GUEST + GIP)
    udp = recv(sock)
    assert udp[:14] == PEER + GUEST + b"\x08\x00", udp.hex()
    assert udp[14] == 0x45 and udp[23] == 17 and udp[26:34] == GIP + PIP
    assert checksum(udp[14:34]) == 0
    sport, dport, n, c = struct.unpack("!HHHH", udp[34:42])
    assert (sport, dport, n) == (49152, 50000, 8 + len(b"kitsune-guest-udp")), udp.hex()
    assert c and checksum(GIP + PIP + struct.pack("!BBH", 0, 17, n) + udp[34:34+n]) == 0
    assert udp[42:34+n] == b"kitsune-guest-udp"
    for data, good, dst_port, dst_ip in [
        (b"wrong-sum", False, 49152, GIP),
        (b"wrong-ip!", True, 49152, bytes((192, 0, 2, 7))),
        (b"reply-two", True, 49153, GIP),
        (b"reply-one", True, 49152, GIP),
    ]:
        send(sock, ip_packet(data, good, 50000, dst_port, dst_ip))
        time.sleep(0.03)
    sock.settimeout(1)
    try:
        unexpected = recv(sock)
    except TimeoutError:
        return
    raise AssertionError(f"unexpected extra network traffic: {unexpected.hex()}")

def admin_peer(sock):
    for addr in (bytes((192, 0, 2, 2)), bytes((192, 0, 2, 3))):
        req = recv(sock)
        expected = (bytes([255]) * 6 + GUEST + bytes.fromhex("08060001080006040001") +
                    GUEST + addr + bytes(6) + PIP)
        assert req[:42] == expected, req.hex()
        send(sock, GUEST + PEER + bytes.fromhex("08060001080006040002") + PEER + PIP + GUEST + addr)
        print("Observed actual ARP source", ".".join(map(str, addr)))
    sock.settimeout(1)
    try:
        unexpected = recv(sock)
    except TimeoutError:
        return
    raise AssertionError(f"unexpected extra network traffic: {unexpected.hex()}")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--qemu", required=True)
    p.add_argument("--elf", required=True, type=Path)
    p.add_argument("--cpu", default="max,pauth-impdef=on")
    control = p.add_mutually_exclusive_group()
    control.add_argument("--bad-checksum", action="store_true")
    control.add_argument("--admin", action="store_true")
    control.add_argument("--udp-socket", action="store_true")
    p.add_argument("--log", required=True, type=Path)
    a = p.parse_args()
    listener = socket.socket()
    with listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        host, port = listener.getsockname()
        command = [a.qemu, "-machine", "virt,gic-version=2,secure=off,virtualization=off",
                   "-cpu", a.cpu, "-smp", "1", "-nographic", "-monitor", "none",
                   "-global", "virtio-mmio.force-legacy=false",
                   "-netdev", f"socket,id=isolated,connect={host}:{port}",
                   "-device", "virtio-net-device,netdev=isolated,mac=52:54:00:12:34:56",
                   "-kernel", str(a.elf)]
        with a.log.open("wb") as capture:
            proc = subprocess.Popen(command, stdout=capture, stderr=subprocess.STDOUT)
        error = None
        try:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(6)
                if a.udp_socket:
                    udp_socket_peer(conn)
                elif a.admin:
                    admin_peer(conn)
                else:
                    peer(conn, a.bad_checksum)
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.communicate(timeout=2)
        except (OSError, EOFError, AssertionError) as e:
            error = e
            proc.terminate()
            proc.communicate(timeout=2)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        log = a.log.read_bytes()
        if error:
            raise AssertionError(f"peer failed ({error!r}); {a.log}") from error
        assert b"[net] modern virtio-net" in log and b"link=Some(true)" in log, a.log
        assert b"Entering idle loop." in log, a.log
        if a.udp_socket:
            assert b"udp: real socket, bind, route, checksums, demux, truncation and FD lifetime PASS" in log, a.log
            assert b"udp: fork inherited OFD survives child teardown and releases on final close PASS" in log, a.log
            assert b"udp: standard Darwin IPv4 ifreq reads and PID1 configure PASS" in log, a.log
            assert b"udp: child standard ifreq read allowed, writes denied PASS" in log, a.log
            assert b"udp: PID1 configured en0; child datagrams completed PASS" in log, a.log
            assert b"[init] stopped (status 0)" in log, a.log
            print("PASS", a.cpu, "UDP socket", hashlib.sha256(a.elf.read_bytes()).hexdigest())
            return
        if a.admin:
            assert b"ifconfig: ordinary child read allowed, writes refused PASS" in log, a.log
            assert b"ifconfig: real en0 query, readdress, ARP and role denial PASS" in log, a.log
            assert b"[init] stopped (status 0)" in log, a.log
            print("PASS", a.cpu, "IPv4 management", hashlib.sha256(a.elf.read_bytes()).hexdigest())
            return
        assert b"[net] ARP reply" in log, a.log
        assert b"DMA arena quarantined" not in log, a.log
        if a.bad_checksum:
            assert b"[net] NET-1: PASS" not in log and b"[net] NET-1: FAIL Timeout" in log, a.log
        else:
            assert b"[net] NET-1: PASS ARP and UDP request/reply" in log, a.log
        print("PASS", a.cpu, "bad-checksum" if a.bad_checksum else "bidirectional UDP", hashlib.sha256(a.elf.read_bytes()).hexdigest())

if __name__ == "__main__":
    main()
