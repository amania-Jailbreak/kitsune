#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Run the original classic fixup transaction against private synthetic fixtures."""

import ctypes as c
import os
from pathlib import Path
import struct
import subprocess
import tempfile

WRAPPER = r"""
#include <setjmp.h>
#include "loader.c"

static ClassicFix cells[CLASSIC_SLOTS + 1];
static jmp_buf trap;
static unsigned code, releases;
static int intact;

i64 ksys(u64 a,u64 b,u64 c,u64 d,u64 e,u64 f,u64 sys) {
    (void)b; (void)c; (void)d; (void)e; (void)f;
    if (sys==SYS_MMAP) {
        cells[CLASSIC_SLOTS].address=27;
        cells[CLASSIC_SLOTS].value=91;
        return (i64)cells;
    }
    if (sys==SYS_MUNMAP && a==(u64)cells) { releases++; return 0; }
    if (sys==SYS_WRITE) return (i64)c;
    if (sys==SYS_EXIT) { code=(unsigned)a; longjmp(trap,1); }
    return -1;
}

int host_classic(byte *base,u64 rlen,u64 blen,u64 llen) {
    const u64 v=0x100000000;
    Image image={.count=3,.text_vm=v,.rebaseoff=0x300,.rebasesize=rlen,
                 .bindoff=0x340,.bindsize=blen,.lazyoff=0x380,.lazysize=llen};
    image.seg[0]=(Segment){v,0x100,0,0x100,5,0};
    image.seg[1]=(Segment){v+0x100,0x100,0x100,0x40,3,0};
    image.seg[2]=(Segment){v+0x300,0x100,0x300,0x100,1,1};
    // Local fixture exports "_one" at +0x20 and "_two" at +0x40.
    static const byte symbols[]={
      1,0,0,0,15,1,0,0,0x20,0,0,0,2,0,0,0,
      6,0,0,0,15,1,0,0,0x40,0,0,0,2,0,0,0,
      0,'_','o','n','e',0,'_','t','w','o',0
    };
    Library library={.file={symbols,sizeof symbols},.mapped=0x400000};
    library.image=(Image){.count=1,.text_vm=0x200000000,
                          .nsyms=2,.stroff=32,.strsize=11};
    library.image.seg[0]=(Segment){0x200000000,0x100,0,0x100,5,0};
    code=0; releases=0;
    memset(cells,0,sizeof cells);
    if (!setjmp(trap)) bind_classic(base,&image,&library);
    intact=cells[CLASSIC_SLOTS].address==27 && cells[CLASSIC_SLOTS].value==91;
    if (!intact || releases!=!code) return -1;
    return code;
}
"""

def octets(*values):
    return bytes(values)


def bind(offset, name, segment=1, ordinal=1):
    return octets(0x70 | segment, offset, 0x40) + name + octets(
        0, 0x10 | ordinal, 0x90, 0)


def run():
    here = Path(__file__).resolve().parent
    target = here.parent.parent / "kernel/target"
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target, prefix="classic-host-") as temporary:
        tmp = Path(temporary)
        (tmp / "abi.h").write_text("#define RT_SYS_MPROTECT 74\n")
        (tmp / "wrapper.c").write_text(WRAPPER)
        library = tmp / "classic.so"
        subprocess.run([os.environ.get("CC", "cc"), "-O2", "-fPIC", "-shared",
                        "-fno-builtin", "-I" + str(tmp), "-I" + str(here / "src"),
                        tmp / "wrapper.c", "-o", library], check=True)
        check = c.CDLL(str(library)).host_classic
        check.argtypes = [c.c_void_p, c.c_ulong, c.c_ulong, c.c_ulong]
        check.restype = c.c_int
        rebase = octets(0x11, 0x21, 0, 0x52, 0, 0, 0)
        eager = bind(24, b"_one")
        lazy = bind(8, b"_one") + bind(16, b"_two") + b"\0\0"
        for name, rb, eg, lz, expected in (
            ("commit/rebase/independent lazy records", rebase, eager, lazy, 0),
            ("late lazy BSS-only destination", rebase, eager,
             bind(8, b"_one") + bind(0x40, b"_two"), 74),
            ("late lazy text destination", rebase, eager,
             bind(8, b"_one") + bind(16, b"_two", segment=0), 74),
            ("late duplicate lazy destination", rebase, eager,
             bind(8, b"_one") + bind(8, b"_two"), 74),
            ("late invalid library ordinal", rebase, eager,
             bind(8, b"_one") + bind(16, b"_two", ordinal=2), 74),
            ("missing distinct lazy symbol", rebase, eager,
             bind(8, b"_one") + bind(16, b"_missing"), 74),
            ("missing DONE after bind", rebase, eager, lazy[:-3], 74),
            ("nonzero rebase padding", rebase[:-1] + b"\x01", eager, lazy, 74),
            ("nonzero eager padding", rebase, eager + b"\0\x01", lazy, 74),
            ("nonzero lazy padding", rebase, eager, lazy + b"\x01", 74),
        ):
            data = bytearray(0x400)
            for offset, stream in ((0x300, rb), (0x340, eg), (0x380, lz)):
                assert len(stream) <= 0x40
                data[offset:offset + len(stream)] = stream
            struct.pack_into("<4Q", data, 0x100, 0x100000020, 0x100000028,
                             0xdecafbad, 0xabcd1234)
            expected_data = bytearray(data)
            backing = (c.c_ubyte * len(data)).from_buffer(data)
            if expected == 0:
                struct.pack_into("<4Q", expected_data, 0x100,
                                 c.addressof(backing)+0x20, 0x400020, 0x400040, 0x400020)
            status = check(backing, len(rb), len(eg), len(lz))
            assert status == expected, (name, expected, status)
            assert data == expected_data, (name, "unexpected modified bytes")
            print(f"{name}: {status}; {'entire image unchanged' if status else 'exact writes only'}")


if __name__ == "__main__":
    run()
