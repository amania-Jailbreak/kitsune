#!/usr/bin/env python3
"""Closed QEMU Ethernet DHCPv4 peer, no daemon or physical LAN access."""
import argparse
import hashlib
import socket
import struct
import subprocess
from pathlib import Path
from check_virtio_net import GUEST, checksum, recv, send

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--qemu", required=True)
p.add_argument("--elf", required=True, type=Path)
p.add_argument("--log", required=True, type=Path)
p.add_argument("--cpu", default="max,pauth-impdef=on")
p.add_argument("--mode", choices=["lease", "bad-ack", "nak", "no-rng"], default="lease")
a = p.parse_args()

SERVER = bytes((192,0,2,1))
WRONG_SERVER = bytes((192,0,2,9))
MAC_SERVER = bytes.fromhex("525400010101")
MAC_WRONG = bytes.fromhex("525400090909")
LEASE = bytes((192,0,2,20))
WRONG_LEASE = bytes((192,0,2,21))
REMOTE = bytes((198,51,100,42))
MASK = bytes((255,255,255,0))
COOKIE = bytes((99,130,83,99))
ANY = bytes(4)
BCAST = bytes((255,))*4
BCAST_MAC = bytes((255,))*6
CID = b"\x01" + GUEST

def tlv(t, v):
    return bytes((t,len(v))) + v

def options(data):
    fields = {}
    i = 0
    while i < len(data):
        kind = data[i]
        i += 1
        if kind == 0:
            continue
        if kind == 255:
            assert not any(data[i:])
            return fields
        assert i < len(data)
        n = data[i]
        i += 1
        assert i+n <= len(data) and kind not in fields
        fields[kind] = data[i:i+n]
        i += n
    raise AssertionError("DHCP client did not terminate options")

def packet(src_ip, dst_ip, src_mac, dst_mac, sport, dport, payload):
    udp = struct.pack("!HHHH",sport,dport,8+len(payload),0) + payload
    c = checksum(src_ip + dst_ip + struct.pack("!BBH",0,17,len(udp)) + udp) or 65535
    udp = udp[:6] + struct.pack("!H",c) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(udp),1,0,64,17,0,src_ip,dst_ip)
    ip = ip[:10] + struct.pack("!H",checksum(ip)) + ip[12:]
    return dst_mac + src_mac + b"\x08\x00" + ip + udp

def parse_udp(data, src_ip, dst_ip, src_mac, dst_mac, sport, dport):
    assert data[:14] == dst_mac + src_mac + b"\x08\x00"
    assert data[14] == 0x45 and data[23] == 17 and data[26:34] == src_ip + dst_ip
    assert checksum(data[14:34]) == 0
    u_src,u_dst,n,c = struct.unpack("!HHHH",data[34:42])
    assert (u_src,u_dst) == (sport,dport) and c
    assert struct.unpack("!H",data[16:18])[0] == 20+n and 34+n <= len(data)
    udp = data[34:34+n]
    assert checksum(src_ip + dst_ip + struct.pack("!BBH",0,17,n) + udp) == 0
    return udp[8:]

def request(conn, kind, xid=None):
    b = parse_udp(recv(conn), ANY, BCAST, GUEST, BCAST_MAC, 68, 67)
    assert len(b) == 300 and b[:4] == bytes((1,1,6,0)) and b[10:12] == b"\x80\x00"
    assert b[12:28] == bytes(16) and b[28:34] == GUEST and b[236:240] == COOKIE
    if xid is not None:
        assert b[4:8] == xid
    values = options(b[240:])
    assert values[53] == bytes((kind,)) and values[61] == CID and values[55] == bytes((1,3,51))
    if kind == 3:
        assert values[50] == LEASE and values[54] == SERVER
    else:
        assert 50 not in values and 54 not in values
    return b[4:8]

def response(conn, kind, xid, yi=LEASE, chaddr=GUEST, ident=SERVER,
             src_ip=SERVER, src_mac=MAC_SERVER, duplicate=False):
    b = bytearray(240)
    b[:4] = bytes((2,1,6,0))
    b[4:8] = xid
    b[10:12] = b"\x80\x00"
    b[16:20] = yi
    b[28:34] = chaddr
    b[236:240] = COOKIE
    b.extend(tlv(53,bytes((kind,))) + tlv(54,ident) + tlv(61,CID))
    if kind != 6:
        b.extend(tlv(1,MASK) + tlv(3,SERVER) + tlv(51,struct.pack("!I",2)))
    if duplicate:
        b.extend(tlv(1,MASK))
    b.append(255)
    send(conn,packet(src_ip,BCAST,src_mac,BCAST_MAC,67,68,bytes(b).ljust(300,b"\0")))

def no_frames(conn):
    conn.settimeout(1.8)
    try:
        f = recv(conn)
    except TimeoutError:
        return
    raise AssertionError(f"unexpected frame (len {len(f)})")

def wait_invalid(conn):
    # Give the one-buffer IRQ-free receiver time to consume each test frame.
    conn.settimeout(0.04)
    try:
        f = recv(conn)
    except TimeoutError:
        conn.settimeout(6)
        return
    raise AssertionError(f"premature reply to rejected DHCP candidate (len {len(f)})")

def peer(conn):
    if a.mode == "no-rng":
        no_frames(conn)
        return
    xid = request(conn,1)
    for case in (
        {"xid":bytes([xid[0]^1])+xid[1:], "yi":WRONG_LEASE},
        {"chaddr":MAC_WRONG,"yi":WRONG_LEASE,"xid":xid},
        {"ident":WRONG_SERVER,"yi":WRONG_LEASE,"xid":xid},
        {"src_ip":WRONG_SERVER,"yi":WRONG_LEASE,"xid":xid},
        {"duplicate":True,"yi":WRONG_LEASE,"xid":xid},
    ):
        response(conn,2,**case)
        wait_invalid(conn)
    response(conn,2,xid)
    request(conn,3,xid)
    if a.mode == "nak":
        response(conn,6,xid,yi=ANY)
        no_frames(conn)
        return
    response(conn,5,xid,yi=WRONG_LEASE)
    wait_invalid(conn)
    response(conn,5,xid,src_mac=MAC_WRONG)
    wait_invalid(conn)
    if a.mode == "bad-ack":
        no_frames(conn)
        return
    response(conn,5,xid)
    arp = recv(conn)
    assert arp[:42] == (BCAST_MAC + GUEST + bytes.fromhex("08060001080006040001") +
                        GUEST + LEASE + bytes(6) + SERVER)
    send(conn,GUEST+MAC_SERVER+bytes.fromhex("08060001080006040002")+MAC_SERVER+SERVER+GUEST+LEASE)
    assert parse_udp(recv(conn),LEASE,REMOTE,GUEST,MAC_SERVER,49152,50002) == b"assigned-address"
    no_frames(conn)

with socket.socket() as listener:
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
                proc.wait(timeout=4)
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
expected = {"lease": b"dhcp: validated ACK installed leased address and router PASS",
            "bad-ack": b"dhcp: invalid ACK/timeout, configuration unchanged PASS",
            "nak": b"dhcp: matching NAK, configuration unchanged PASS",
            "no-rng": b"dhcp: no trusted RNG, configuration unchanged PASS"}
assert expected[a.mode] in data, a.log
assert b"[init] stopped (status 0)" in data and b"0 without a handler, 0 EL0 fault(s)" in data, a.log
assert b"Entering idle loop." in data, a.log
if a.mode == "lease":
    assert b"dhcp: lease expiration removed address and router PASS" in data, a.log
else:
    assert expected["lease"] not in data, a.log
print("PASS", a.cpu, a.mode, hashlib.sha256(a.elf.read_bytes()).hexdigest())
