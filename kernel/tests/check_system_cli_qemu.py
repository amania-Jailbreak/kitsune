#!/usr/bin/env python3
"""Independent witness for hostname state, PL031 UTC, Mach deadline and host."""
import argparse
import datetime as dt
import hashlib
import socket
import struct
import subprocess
import time
from pathlib import Path
from check_virtio_net import GUEST, PEER, GIP, PIP, checksum, recv, send, ip_packet

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--qemu",required=True)
p.add_argument("--elf",required=True,type=Path)
p.add_argument("--log",required=True,type=Path)
p.add_argument("--cpu",default="max,pauth-impdef=on")
p.add_argument("--mode",choices=["normal","leap","nxdomain"],default="normal")
a=p.parse_args()

LABEL=b"\x03kit\x04test\0"
QUESTION=LABEL+struct.pack("!HH",1,1)
ANSWER_IP=bytes((198,51,100,42))
LEAP=dt.datetime(2000,2,29,12,34,56,tzinfo=dt.timezone.utc)

def dns_peer(conn):
    arp=recv(conn)
    assert arp[:42]==(bytes([255])*6+GUEST+bytes.fromhex("08060001080006040001")+
                      GUEST+GIP+bytes(6)+PIP)
    send(conn,GUEST+PEER+bytes.fromhex("08060001080006040002")+PEER+PIP+GUEST+GIP)
    f=recv(conn)
    assert f[:14]==PEER+GUEST+b"\x08\x00" and f[14]==0x45 and f[23]==17
    assert f[26:34]==GIP+PIP and checksum(f[14:34])==0
    src,dst,n,c=struct.unpack("!HHHH",f[34:42])
    assert dst==53 and 49152<=src<=65535 and c
    assert checksum(GIP+PIP+struct.pack("!BBH",0,17,n)+f[34:34+n])==0
    question=f[42:34+n]
    assert question[2:12]==struct.pack("!HHHHH",0x100,1,0,0,0) and question[12:]==QUESTION
    if a.mode=="nxdomain": reply=question[:2]+struct.pack("!HHHHH",0x8183,1,0,0,0)+QUESTION
    else: reply=(question[:2]+struct.pack("!HHHHH",0x8180,1,1,0,0)+QUESTION+
                 b"\xc0\x0c"+struct.pack("!HHIH",1,1,60,4)+ANSWER_IP)
    send(conn,ip_packet(reply,True,53,src))

with socket.socket() as listener:
    listener.bind(("127.0.0.1",0))
    listener.listen(1)
    listener.settimeout(5)
    host,port=listener.getsockname()
    args=[a.qemu,"-machine","virt,gic-version=2,secure=off,virtualization=off",
          "-cpu",a.cpu,"-smp","1","-nographic","-monitor","none",
          "-global","virtio-mmio.force-legacy=false",
          "-netdev",f"socket,id=isolated,connect={host}:{port}",
          "-device","virtio-net-device,netdev=isolated,mac=52:54:00:12:34:56",
          "-object","rng-random,id=hostrng,filename=/dev/urandom",
          "-device","virtio-rng-device,rng=hostrng","-kernel",str(a.elf)]
    if a.mode=="leap":
        args+=["-rtc","base=2000-02-29T12:34:56,clock=vm"]
    measured_before=int(time.time())
    with a.log.open("wb") as log:
        proc=subprocess.Popen(args,stdout=log,stderr=subprocess.STDOUT)
    try:
        conn,_=listener.accept()
        with conn:
            conn.settimeout(14)
            dns_peer(conn)
            try:proc.wait(timeout=3)
            except subprocess.TimeoutExpired:pass
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    measured_after=int(time.time())

data=a.log.read_bytes()
lines=data.splitlines()
def between(a,b):
    return lines[lines.index(a)+1:lines.index(b)]
assert b"[system-cli] hostname state and UID authorization PASS" in lines
assert b"[system-cli] real date and deadline PASS" in lines
assert b"kitsune" in between(b"[system-cli] hostname default",b"[system-cli] hostname changed")
identity=between(b"[system-cli] hostname changed",b"[system-cli] hostname state and UID authorization PASS")
assert b"vm-proof.test" in identity and b"vm-proof" in identity
assert b"hostname: permission denied" in identity and b"hostname: could not set host name" in identity
first=between(b"[system-cli] first date sample",b"[system-cli] elapsed hardware ticks at frequency")
second=between(b"[system-cli] second date sample",b"[system-cli] real date and deadline PASS")
epoch,=[int(x) for x in first if x.isdigit()]
later,=[int(x) for x in second if x.isdigit()]
iso,=[dt.datetime.strptime(x.decode(),"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
      for x in first if len(x)==20 and x[4:5]==b"-" and x.endswith(b"Z")]
elapsed,freq=[int(x) for x in between(b"[system-cli] elapsed hardware ticks at frequency",
                                      b"[system-cli] second date sample") if x.isdigit()]
assert 1.10<=elapsed/freq<30
assert later>=epoch+1 and epoch<=int(iso.timestamp())<=later
if a.mode=="leap":
    assert iso.date()==LEAP.date() and int(LEAP.timestamp())<=epoch<=later<=int(LEAP.timestamp())+30
else:
    assert measured_before-1<=epoch<=later<=measured_after+1
want_status=3 if a.mode=="nxdomain" else 0
if a.mode=="nxdomain":
    assert b"kitsune-dns: NXDOMAIN" in lines and b"kit.test has address 198.51.100.42" not in lines
else:
    assert b"kit.test has address 198.51.100.42" in lines
assert b"date: unsupported or oversized format" in lines
assert b"usage: sleep SECONDS[.FRACTION]" in lines
assert b"usage: host NAME RESOLVER_IPV4" in lines
assert f"[init] stopped (status {want_status})".encode() in data
assert b"0 without a handler, 0 EL0 fault(s)" in data and b"Entering idle loop." in data
print("PASS",a.cpu,a.mode,"epoch",epoch,"later",later,"ISO",iso.isoformat(),
      "sleep seconds",f"{elapsed/freq:.6f}",hashlib.sha256(a.elf.read_bytes()).hexdigest())
