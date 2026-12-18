#!/usr/bin/env python3
"""Original TCP peer attached only to a localhost QEMU Ethernet socket."""
import argparse
import hashlib
import socket
import struct
import subprocess
from pathlib import Path
from check_virtio_net import GUEST, PEER, GIP, PIP, checksum, recv, send

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--qemu",required=True)
p.add_argument("--elf",required=True,type=Path)
p.add_argument("--log",required=True,type=Path)
p.add_argument("--cpu",default="max,pauth-impdef=on")
p.add_argument("--mode",choices=["fin","reset","refused","timeout","no-rng"],default="fin")
p.add_argument("--timed",action="store_true")
a=p.parse_args()

ACK, SYN, RST, PSH, FIN = 16,2,4,8,1
PORT=50003
SERVER_ISN=0xFFFFFFF8  # positive sequence wraparound in the receive stream
CLIENT=b"client-stream"
SERVER=b"server-stream!"
def add(x,n):
    return (x+n)&0xffffffff

def wire(seq,ack,flags,dport,payload=b"",options=b"",corrupt=False,window=512):
    assert len(options)%4==0
    h=20+len(options)
    t=struct.pack("!HHIIBBHHH",PORT,dport,seq,ack,(h//4)<<4,flags,window,0,0)+options+payload
    c=checksum(PIP+GIP+struct.pack("!BBH",0,6,len(t))+t)
    if corrupt:
        c=(c+1)&0xffff
    t=t[:16]+struct.pack("!H",c)+t[18:]
    ip=struct.pack("!BBHHHBBH4s4s",0x45,0,len(t)+20,0,0x4000,64,6,0,PIP,GIP)
    ip=ip[:10]+struct.pack("!H",checksum(ip))+ip[12:]
    return GUEST+PEER+b"\x08\x00"+ip+t

def tcp(conn):
    f=recv(conn)
    assert f[:14]==PEER+GUEST+b"\x08\x00" and f[14]==0x45 and f[23]==6, f.hex()
    assert f[26:34]==GIP+PIP and checksum(f[14:34])==0
    n=struct.unpack("!H",f[16:18])[0]
    assert 40<=n and 14+n<=len(f)
    data=f[34:14+n]
    assert checksum(GIP+PIP+struct.pack("!BBH",0,6,len(data))+data)==0
    src,dst,seq,ack,off,flags,win,_,urgent=struct.unpack("!HHIIBBHHH",data[:20])
    assert 49152<=src<=65535 and dst==PORT and urgent==0
    h=(off>>4)*4
    assert 20<=h<=len(data)
    return src,seq,ack,flags,win,data[20:h],data[h:]

def idle(conn,seconds=1.5):
    conn.settimeout(seconds)
    try:
        unexpected=recv(conn)
    except TimeoutError:
        conn.settimeout(6)
        return
    raise AssertionError(f"unexpected frame {unexpected.hex()}")

def peer(conn):
    if a.mode=="no-rng":
        idle(conn)
        return
    arp=recv(conn)
    assert arp[:42]==(bytes([255])*6+GUEST+bytes.fromhex("08060001080006040001")+
                      GUEST+GIP+bytes(6)+PIP)
    send(conn,GUEST+PEER+bytes.fromhex("08060001080006040002")+PEER+PIP+GUEST+GIP)
    src,isn,ack,flags,win,opts,body=tcp(conn)
    assert ack==0 and flags==SYN and win==512 and opts==bytes((2,4,2,0)) and not body
    current=add(isn,1)
    if a.mode=="timeout":
        idle(conn)
        return
    if a.mode=="refused":
        send(conn,wire(0,current,RST|ACK,src))
        idle(conn)
        return
    send(conn,wire(SERVER_ISN,add(current,1),SYN|ACK,src))
    idle(conn,0.035)
    send(conn,wire(SERVER_ISN,current,SYN|ACK,src,corrupt=True))
    idle(conn,0.035)
    send(conn,wire(SERVER_ISN,current,SYN|ACK,src,options=bytes((2,4,0,128))))
    peer_seq=add(SERVER_ISN,1)
    sport,seq,ack,flags,win,opts,body=tcp(conn)
    assert (sport,seq,ack,flags,win)==(src,current,peer_seq,ACK,512) and not opts and not body
    sport,seq,ack,flags,win,opts,body=tcp(conn)
    assert (sport,seq,ack,flags)==(src,current,peer_seq,PSH|ACK) and not opts and body==CLIENT
    current=add(current,len(CLIENT))
    # Corrupt data, unacceptable sequence, unacceptable acknowledgment,
    # and a stale reset must leave the stream unchanged.
    for f in (
        wire(peer_seq,current,ACK|PSH,src,b"bad-checksum",corrupt=True),
        wire(add(peer_seq,3),current,ACK|PSH,src,b"bad-sequence"),
        wire(peer_seq,add(current,2),ACK|PSH,src,b"bad-ack"),
        wire(add(peer_seq,1),current,RST|ACK,src),
    ):
        send(conn,f)
        idle(conn,0.035)
    send(conn,wire(peer_seq,current,PSH|ACK,src,SERVER,window=0))
    peer_seq=add(peer_seq,len(SERVER))
    windows=[]
    for _ in range(5):
        sport,seq,ack,flags,win,opts,body=tcp(conn)
        assert (sport,seq,ack)==(src,current,peer_seq) and not opts and not body
        if flags==FIN|ACK:
            break
        assert flags==ACK
        windows.append(win)
    else:
        raise AssertionError("missing FIN")
    assert windows==[512-len(SERVER),512-len(SERVER)+5,512], windows
    current=add(current,1)
    if a.mode=="reset":
        send(conn,wire(peer_seq,current,RST|ACK,src))
        idle(conn)
        return
    send(conn,wire(peer_seq,current,FIN|ACK,src))
    sport,seq,ack,flags,win,opts,body=tcp(conn)
    assert (sport,seq,ack,flags)==(src,current,add(peer_seq,1),ACK) and not opts and not body
    idle(conn)
    print("Observed actual 3-way handshake, bidirectional stream, wrapped sequence and FIN/ACK")

with socket.socket() as listener:
    listener.bind(("127.0.0.1",0))
    listener.listen(1)
    listener.settimeout(5)
    host,port=listener.getsockname()
    cmd=[a.qemu,"-machine","virt,gic-version=2,secure=off,virtualization=off",
         "-cpu",a.cpu,"-smp","1","-nographic","-monitor","none",
         "-global","virtio-mmio.force-legacy=false",
         "-netdev",f"socket,id=isolated,connect={host}:{port}",
         "-device","virtio-net-device,netdev=isolated,mac=52:54:00:12:34:56","-kernel",str(a.elf)]
    if a.mode!="no-rng":
        cmd+=["-object","rng-random,id=hostrng,filename=/dev/urandom",
              "-device","virtio-rng-device,rng=hostrng"]
    with a.log.open("wb") as log:
        proc=subprocess.Popen(cmd,stdout=log,stderr=subprocess.STDOUT)
    try:
        conn,_=listener.accept()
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

data=a.log.read_bytes()
expected={
    "fin":b"tcp: handshake, ordered stream, independent reads, FIN and EOF PASS",
    "reset":b"tcp: in-sequence reset ended the stream; stale reset was ignored PASS",
    "refused":b"tcp: matching SYN reset refused connect PASS",
    "timeout":b"tcp: handshake timeout did not connect PASS",
    "no-rng":b"tcp: no trusted entropy, no wire fallback PASS",
}
if a.timed:
    assert b"tcp-timed: actual connect and data, co-poll pipe, elapsed timeout and alarm EINTR PASS" in data,a.log
    assert b"/bin/probe stopped with status 0" in data,a.log
else:
    assert expected[a.mode] in data and b"tcp: parent observed real child exit PASS" in data,a.log
    assert b"[init] stopped (status 0)" in data,a.log
assert b"0 without a handler, 0 EL0 fault(s)" in data,a.log
assert b"Entering idle loop." in data,a.log
print("PASS",a.cpu,a.mode,hashlib.sha256(a.elf.read_bytes()).hexdigest())
