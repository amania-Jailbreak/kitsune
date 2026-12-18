#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check exact generated mixed-auth Mach-O against decoder, independently.

The signer is a host-only output tracer, not emulated or native PAC. The
guest's own architecture test separately verifies actual PAC.
Usage: check_actual_scale.py decoder.so good-macho late-invalid-macho
"""
from collections import Counter
import ctypes as c
from pathlib import Path
import struct as s
import sys

B, U, I = c.c_uint8, c.c_uint64, c.c_int64
Resolver = c.CFUNCTYPE(U, c.c_void_p, c.c_uint, c.POINTER(B), U, I)
Signer = c.CFUNCTYPE(c.c_int, U, U, c.c_uint, c.POINTER(U))

class Segment(c.Structure):
    _fields_ = [('offset', U), ('file_size', U), ('size', U), ('prot', c.c_uint)]

class Fix(c.Structure):
    _fields_ = [('offset', U), ('value', U)]

class Input(c.Structure):
    _fields_ = [('blob', c.POINTER(B)), ('length', U), ('base', c.POINTER(B)),
                ('preferred_base', U), ('segments', c.POINTER(Segment)),
                ('segment_count', c.c_uint), ('libraries', c.c_uint),
                ('opaque', c.c_void_p), ('resolve', Resolver), ('sign', Signer),
                ('key_mask', c.c_uint)]

def u(d, at, width):
    return int.from_bytes(d[at:at+width], 'little')

def parse(data):
    assert data[:4] == bytes.fromhex('cffaedfe')
    off = 32
    segs = []
    for _ in range(u(data, 16, 4)):
        tag, size = s.unpack_from('<II', data, off)
        assert 8 <= size <= len(data)-off
        if tag == 0x19:
            raw, vm, mem, fp, fs, _, prot = s.unpack_from('<16sQQQQII', data, off+8)
            name = raw.rstrip(b'\0').decode()
            segs.append((name, vm, mem, fp, fs, prot))
        elif tag == 0x80000034:
            a, n = s.unpack_from('<II', data, off+8)
            blob = data[a:a+n]
        off += size
    base = next(vm for name, vm, *_ in segs if name == '__TEXT')
    image = bytearray(max(vm-base+mem for _,vm,mem,_,_,prot in segs if prot))
    for _,vm,_,fp,fs,prot in segs:
        if prot:
            image[vm-base:vm-base+fs] = data[fp:fp+fs]
    version,start,imp,sym,count,fmt,sfmt = s.unpack_from('<7I', blob)
    assert (version,count,fmt,sfmt) == (0,193,1,0)
    records=[]
    for i in range(count):
        v=u(blob,imp+4*i,4)
        at=sym+(v>>9)
        records.append((v&255, blob[at:blob.index(0,at)]))
    assert len(set(records))==193
    assert Counter(x[0] for x in records)=={1:49,2:48,3:48,4:48}
    slots=[]; kinds=Counter(); sections=Counter()
    assert u(blob,start,4)==len(segs)
    for si,(name,vm,mem,fp,fs,prot) in enumerate(segs):
        local=u(blob,start+4+4*si,4)
        if not local: continue
        descriptor=start+local
        sz,pg,fmt,rel,_, pages=s.unpack_from('<IHHQIH',blob,descriptor)
        assert pg==16384 and fmt==12 and rel==vm-base
        for page in range(pages):
            pos=u(blob,descriptor+22+2*page,2)
            if pos==65535:continue
            assert not pos&32768
            for _ in range(pg//8):
                offset=page*pg+pos
                assert pos+8<=pg and pos%8==0 and offset+8<=min(fs,mem)
                loc=vm-base+offset; raw=u(image,loc,8)
                auth, bind, next_=raw>>63,(raw>>62)&1,(raw>>51)&2047
                key=(raw>>49)&3 if auth else None
                div=(raw>>48)&1 if auth else None
                assert not auth or key==0
                kinds[(auth,bind,div)]+=1;sections[name]+=1
                slots.append((loc,raw,fp+offset,auth,bind))
                if not next_:break
                pos+=8*next_
            else:raise AssertionError('unterminated chain')
    assert kinds=={(1,1,1):186,(1,0,0):218,(0,1,None):9,(0,0,None):1030}
    assert sections=={'__DATA_CONST':582,'__DATA':861}
    assert len({x[0] for x in slots})==len(slots)==1443
    return base,blob,segs,image,records,slots

def trial(lib, parsed, expected_status, capacity):
    base,blob,segs,image,records,slots=parsed
    data=bytearray(image); origin=bytes(data)
    backing=(B*len(data)).from_buffer(data); location=c.addressof(backing)
    cb=(B*len(blob)).from_buffer_copy(blob)
    segments=(Segment*len(segs))(*(Segment(vm-base if prot else 0, fs if prot else 0, mem if prot else 0, prot) for _,vm,mem,_,fs,prot in segs))
    lookups=[]; signs=[]; predicted_lookups=[]; predicted_signs=[]
    addresses={(ordinal, name):0x40000000 + 0x100000*ordinal + idx*32
               for idx,(ordinal,name) in enumerate(records)}
    expected=bytearray(data)
    token_base=0x6193000000000000
    for offset,raw,_,auth,bind in slots:
        if bind:
            idx=raw&0xffffff
            ordinal,name=records[idx]
            add=0 if auth else (raw>>32)&((1<<19)-1)
            if add&(1<<18): add-=1<<19
            predicted_lookups.append((ordinal,name,add))
            target=addresses[(ordinal,name)]+add
        else:
            target=location+(raw&((1<<(32 if auth else 43))-1))
        if auth:
            div=(raw>>32)&65535
            mod=((location+offset)&0x0000ffffffffffff)|(div<<48) if (raw>>48)&1 else div
            predicted_signs.append((target,mod,(raw>>49)&3))
            target=token_base+len(predicted_signs)
        s.pack_into('<Q',expected,offset,target)
    @Resolver
    def lookup(_, ordinal, name, size, add):
        symbol=c.string_at(name,size)
        lookups.append((ordinal,symbol,add))
        pointer=addresses.get((ordinal,symbol))
        return 0 if pointer is None else pointer+add
    @Signer
    def trace_sign(target, modifier, key, out):
        signs.append((target,modifier,key))
        out[0]=token_base+len(signs)
        return 1
    arg=Input(cb,len(blob),backing,base,segments,len(segs),4,None,lookup,trace_sign,15)
    workspace=(Fix*(capacity+1))()
    workspace[capacity]=Fix(0x12345678,0xfedcba98)
    result=lib.chain_apply(c.byref(arg),workspace,capacity)
    assert result==expected_status, (capacity,result,expected_status)
    assert (workspace[capacity].offset,workspace[capacity].value)==(0x12345678,0xfedcba98)
    assert lookups==predicted_lookups and len(lookups)==195 and len(set(lookups))>=193
    assert signs==predicted_signs and len(signs)==404
    assert bytes(data)==(bytes(expected) if not result else origin), (result,'image differs')
    print(f'{capacity=} status={result} imports_seen={len(lookups)} auth_observed={len(signs)} '
          f'compared_bytes={len(data)} {"unchanged" if result else "all expected writes, no extra changes"}')

def main():
    lib=c.CDLL(str(Path(sys.argv[1]).resolve()))
    lib.chain_apply.argtypes=[c.POINTER(Input),c.POINTER(Fix),c.c_uint]
    lib.chain_apply.restype=c.c_int
    good,bad=(Path(p).read_bytes() for p in sys.argv[2:])
    g,b=parse(good),parse(bad)
    assert g[-1][:-1]==b[-1][:-1]
    assert g[-1][-1][2]==b[-1][-1][2]
    assert len(good)==len(bad)
    diff=[i for i,(x,y) in enumerate(zip(good,bad)) if x!=y]
    terminal=g[-1][-1][2]
    assert len(diff)==1 and terminal<=diff[0]<terminal+8
    print(f'final slot index {len(g[-1])}, file offset={terminal}, single changed byte={diff[0]}')
    trial(lib,g,0,2048)
    trial(lib,g,0,1443)
    trial(lib,b,1,2048)
    trial(lib,g,1,1442)

if __name__=='__main__':
    main()
